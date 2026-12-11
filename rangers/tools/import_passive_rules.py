"""把公开的被动/高亮/密钥规则包转成 Rangers 的被动规则资产 (TOML)。

支持的规则包（均为可复核的公开资产，转换器保留来源与原始 id 便于比对）:

| 格式 | 来源 | 字段 |
|---|---|---|
| `mingdong` | Burp 插件 MingDong 的 `match_rules.yaml` / `extract_rules.yaml` | `expression` / `regex` / `scope` / `color` |
| `hae` | HaE（Highlighter and Extractor）官方 `Rules.yml` | 分组 + `f_regex` / `s_regex` / `scope` / `color` / `sensitive` |
| `agentleak` | agentleak 默认规则（gitleaks 兼容 TOML） | `id` / `description` / `regex` / `keywords` / `minEntropy` / `severity` |
| `jsf` | jsubfinder `.jsf_signatures.yaml` | `part` / `regex` / `name` |

纪律：
* 转换器**只搬运可静态复核的正则/表达式**，不改语义；
* 无法在 Python 里编译的规则 → **导入期跳过并报告**（不写坏资产）；
* 需要**熵门禁**的规则（gitleaks `minEntropy`）不导入 —— 我们的引擎没有熵计算，
  直接放开会把整段 JS 当成"高熵密钥"（宁可少一条，不可制造噪声）；
* HaE 的二次提取 `s_regex` 不启用（引擎是单段匹配），在 `notes` 里标注。

用法:
    python -m rangers.tools.import_passive_rules --format hae --source <目录或文件> \
        --out references/passive/imported-hae.toml
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path

import yaml

# 各格式默认在同一目录里找的文件（--source 指向文件时直接用该文件）
FORMAT_FILES = {
    "mingdong": ("match_rules.yaml", "extract_rules.yaml", "extract_rules_extended.yaml"),
    "hae": ("HaE-Rules.yml", "Rules.yml"),
    "agentleak": ("agentleak-default.toml", "gitleaks.toml"),
    "jsf": ("jsf_signatures.yaml", ".jsf_signatures.yaml"),
}
ID_PREFIX = {"mingdong": "md", "hae": "hae", "agentleak": "lake", "jsf": "jsf"}
SEVERITIES = ("info", "low", "medium", "high", "critical")
COLOR_SEVERITY = {"red": "high", "orange": "medium", "yellow": "medium",
                  "cyan": "info", "green": "low", "blue": "low", "magenta": "info",
                  "pink": "low", "gray": "info"}
SCOPE_MAP = {"response body": "response", "request body": "request",
             "response": "response", "request": "request",
             "any header": "any", "any": "any"}
CATEGORY_ZH = {"Fingerprint": "指纹", "Sensitive Information": "敏感信息",
               "Maybe Vulnerability": "线索", "Parameter": "参数线索",
               "Basic Information": "基本信息", "Other": "线索"}


class _Skip(Exception):
    pass


def _slug(value: str, limit: int = 40) -> str:
    text = re.sub(r"[^A-Za-z0-9]+", "-", (value or "").lower()).strip("-")
    return text[:limit] or "rule"


def _toml_value(value: str) -> str:
    if "'''" not in value:
        return "'''" + value + "'''"
    return json.dumps(value, ensure_ascii=False)


def _basic(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


# ---- Java/JS 正则 → Python ---------------------------------------------------
_UNICODE_ESC = re.compile(r"\\x\{([0-9a-fA-F]{1,4})\}")
_NAMED_GROUP = re.compile(r"\(\?<([A-Za-z][A-Za-z0-9_]*)>")
_INLINE_FLAGS = re.compile(r"\(\?([aiLmsux]+)\)")
_INLINE_FLAG_OFF = re.compile(r"\(\?-[aiLmsux]+\)")


def python_regex(value: str) -> tuple[str | None, str | None]:
    """Java 正则 → Python 正则；仍无法编译则返回 (None, 原因)。"""
    text = _UNICODE_ESC.sub(lambda m: "\\u" + format(int(m.group(1), 16), "04x"), value)
    text = _NAMED_GROUP.sub(r"(?P<\1>", text)
    text = _INLINE_FLAG_OFF.sub("", text)
    flags = _INLINE_FLAGS.findall(text)
    text = _INLINE_FLAGS.sub("", text)
    if flags:
        text = "(?" + "".join(sorted(set("".join(flags)))) + ")" + text
    try:
        re.compile(text)
    except re.error as exc:
        return None, str(exc)
    return text, None


def _severity(raw) -> str:
    value = str(raw or "").lower()
    if value in SEVERITIES:
        return value
    return COLOR_SEVERITY.get(value, "info")


# ---- 各格式的转换器 ---------------------------------------------------------

def convert_mingdong(data, source: str) -> tuple[list[dict], list[dict]]:
    rules: list[dict] = []
    skipped: list[dict] = []
    items = data.get("rules") if isinstance(data, dict) else None
    if not isinstance(items, list):
        return rules, [{"file": source, "reason": "缺 rules 列表"}]
    for index, raw in enumerate(items, 1):
        if not isinstance(raw, dict):
            skipped.append({"file": source, "reason": "规则不是映射"})
            continue
        name = str(raw.get("name") or "").strip()
        expression = str(raw.get("expression") or "").strip()
        pattern = str(raw.get("regex") or "").strip()
        try:
            if not name:
                raise _Skip("缺 name")
            if not (expression or pattern):
                raise _Skip("既无 expression 也无 regex")
            if expression and pattern:
                raise _Skip("expression 与 regex 同时存在")
            rule = {
                "id": f"{ID_PREFIX['mingdong']}-{index:03d}-{_slug(name)}",
                "name": name,
                "category": CATEGORY_ZH.get(str(raw.get("category") or ""),
                                            str(raw.get("category") or "线索")),
                "severity": _severity(raw.get("color") or ""),
                "scope": SCOPE_MAP.get(str(raw.get("scope") or "").lower(), "any")
                if pattern else "any",
                "enabled": bool(raw.get("enabled", True)),
                "notes": f"source: {source} #{index}; category: {raw.get('category') or '-'}",
            }
            if expression:
                rule["expression"] = expression
            else:
                fixed, error = python_regex(pattern)
                if error:
                    raise _Skip(f"正则无法编译 ({error})") from None
                rule["regex"] = fixed
                if raw.get("caseSensitive"):
                    rule["case_sensitive"] = True
            rules.append(rule)
        except _Skip as exc:
            skipped.append({"file": source, "name": name, "reason": str(exc)})
    return rules, skipped


def convert_hae(data, source: str) -> tuple[list[dict], list[dict]]:
    rules: list[dict] = []
    skipped: list[dict] = []
    groups = data.get("rules") if isinstance(data, dict) else None
    if not isinstance(groups, list):
        return rules, [{"file": source, "reason": "缺 rules 列表"}]
    index = 0
    for group in groups:
        if not isinstance(group, dict):
            continue
        group_name = str(group.get("group") or "线索")
        for raw in group.get("rule") or []:
            if not isinstance(raw, dict):
                continue
            index += 1
            name = str(raw.get("name") or "").strip()
            pattern = str(raw.get("f_regex") or "").strip()
            try:
                if not name:
                    raise _Skip("缺 name")
                if not pattern:
                    raise _Skip("缺 f_regex")
                fixed, error = python_regex(pattern)
                if error:
                    raise _Skip(f"正则无法编译 ({error})") from None
                severity = _severity(raw.get("color"))
                if raw.get("sensitive") and severity in ("info", "low"):
                    severity = "medium"
                notes = (f"source: {source}; group: {group_name}; "
                         f"scope: {raw.get('scope') or '-'}; engine: {raw.get('engine') or '-'}")
                if str(raw.get("s_regex") or "").strip():
                    notes += "; s_regex 二次提取未启用(单段匹配)"
                rules.append({
                    "id": f"{ID_PREFIX['hae']}-{index:03d}-{_slug(name)}",
                    "name": name,
                    "category": CATEGORY_ZH.get(group_name, group_name),
                    "severity": severity,
                    "scope": SCOPE_MAP.get(str(raw.get("scope") or "").lower(), "any"),
                    "enabled": bool(raw.get("loaded", True)),
                    "regex": fixed,
                    "notes": notes,
                })
            except _Skip as exc:
                skipped.append({"file": source, "name": name, "reason": str(exc)})
    return rules, skipped


def convert_agentleak(data, source: str) -> tuple[list[dict], list[dict]]:
    """gitleaks 兼容 TOML；跳过需要熵门禁的规则（引擎没有熵计算）。"""
    rules: list[dict] = []
    skipped: list[dict] = []
    items = data.get("rules") if isinstance(data, dict) else None
    if not isinstance(items, list):
        return rules, [{"file": source, "reason": "缺 [[rules]]"}]
    for index, raw in enumerate(items, 1):
        if not isinstance(raw, dict):
            continue
        name = str(raw.get("description") or raw.get("id") or "").strip()
        pattern = str(raw.get("regex") or "").strip()
        provider = (raw.get("provider") or {}).get("name") if isinstance(raw.get("provider"), dict) else None
        try:
            if not name:
                raise _Skip("缺 description/id")
            if not pattern:
                raise _Skip("缺 regex")
            if raw.get("minEntropy") is not None:
                raise _Skip(f"需要熵门禁 minEntropy={raw['minEntropy']}（引擎未实现, 导入会制造噪声）")
            fixed, error = python_regex(pattern)
            if error:
                raise _Skip(f"正则无法编译 ({error})") from None
            notes = f"source: {source}; id: {raw.get('id') or '-'}"
            if provider:
                notes += f"; provider: {provider}"
            keywords = raw.get("keywords") or []
            if keywords:
                notes += f"; keywords: {','.join(str(k) for k in keywords[:6])}"
            rules.append({
                "id": f"{ID_PREFIX['agentleak']}-{index:03d}-{_slug(str(raw.get('id') or name))}",
                "name": name,
                "category": "敏感信息",
                "severity": _severity(raw.get("severity")),
                "scope": "any",
                "enabled": True,
                "regex": fixed,
                "keywords": [str(k) for k in keywords],
                "notes": notes,
            })
        except _Skip as exc:
            skipped.append({"file": source, "name": name, "reason": str(exc)})
    return rules, skipped


def convert_jsf(data, source: str) -> tuple[list[dict], list[dict]]:
    """jsubfinder 签名：只取 `part: contents`（对响应正文有意义的部分）。"""
    rules: list[dict] = []
    skipped: list[dict] = []
    items = data.get("signatures") if isinstance(data, dict) else None
    if not isinstance(items, list):
        return rules, [{"file": source, "reason": "缺 signatures 列表"}]
    index = 0
    for raw in items:
        if not isinstance(raw, dict):
            continue
        part = str(raw.get("part") or "").lower()
        if part != "contents":
            skipped.append({"file": source, "name": raw.get("name"),
                            "reason": f"part={part or '-'} 不是响应正文（文件/路径类签名不适用）"})
            continue
        index += 1
        name = str(raw.get("name") or "").strip()
        pattern = str(raw.get("regex") or raw.get("match") or "").strip()
        try:
            if not name:
                raise _Skip("缺 name")
            if not pattern:
                raise _Skip("缺 regex/match")
            fixed, error = python_regex(pattern)
            if error:
                raise _Skip(f"正则无法编译 ({error})") from None
            low = name.lower()
            severity = "high" if any(k in low for k in ("private key", "password", "credential",
                                                        "secret", "token")) else "medium"
            rules.append({
                "id": f"{ID_PREFIX['jsf']}-{index:03d}-{_slug(name)}",
                "name": name,
                "category": "敏感信息",
                "severity": severity,
                "scope": "any",
                "enabled": True,
                "regex": fixed,
                "notes": f"source: {source}; part: contents",
            })
        except _Skip as exc:
            skipped.append({"file": source, "name": name, "reason": str(exc)})
    return rules, skipped


CONVERTERS = {
    "mingdong": convert_mingdong,
    "hae": convert_hae,
    "agentleak": convert_agentleak,
    "jsf": convert_jsf,
}


# ---- 渲染 / CLI -------------------------------------------------------------

def _sources(source: Path, fmt: str) -> list[Path]:
    if source.is_file():
        return [source]
    return [source / name for name in FORMAT_FILES[fmt] if (source / name).is_file()]


def _parse(path: Path, fmt: str):
    if fmt == "agentleak":
        with path.open("rb") as fh:
            return tomllib.load(fh)
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def convert(source: Path, fmt: str) -> tuple[str, list[dict], list[dict]]:
    rules: list[dict] = []
    skipped: list[dict] = []
    for path in _sources(source, fmt):
        data = _parse(path, fmt)
        part, miss = CONVERTERS[fmt](data, path.name)
        rules.extend(part)
        skipped.extend(miss)
    header = (f"# 由 tools/import_passive_rules.py 从公开规则包（{fmt}）批量生成。\n"
              "# 请勿手改: 改源规则后重跑导入；手写规则放 rules.toml。\n\n")
    lines = [header]
    for rule in rules:
        lines.append("[[rules]]\n")
        for key in ("id", "name", "category", "severity", "scope"):
            lines.append(f"{key} = {_basic(str(rule[key]))}\n")
        if rule.get("case_sensitive"):
            lines.append("case_sensitive = true\n")
        if not rule["enabled"]:
            lines.append("enabled = false\n")
        if rule.get("expression"):
            lines.append(f"expression = {_toml_value(rule['expression'])}\n")
        else:
            lines.append(f"regex = {_toml_value(rule['regex'])}\n")
        if rule.get("keywords"):
            lines.append("keywords = " + json.dumps(rule["keywords"], ensure_ascii=False) + "\n")
        lines.append(f"notes = {_basic(rule['notes'])}\n\n")
    return "".join(lines), rules, skipped


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="导入公开被动规则包 → Rangers TOML")
    parser.add_argument("--format", default="mingdong", choices=sorted(CONVERTERS))
    parser.add_argument("--source", required=True, help="规则包目录或单个文件")
    parser.add_argument("--out", default="references/passive/imported.toml")
    args = parser.parse_args(argv)
    source = Path(args.source)
    if not source.exists():
        print(f"[FAIL] 源路径不存在: {source}", file=sys.stderr)
        return 1
    text, rules, skipped = convert(source, args.format)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    try:
        tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        print(f"[FAIL] 生成的 TOML 无法解析: {exc}", file=sys.stderr)
        return 1
    print(f"导入 {len(rules)} 条 → {out}")
    if skipped:
        print(f"跳过 {len(skipped)} 条:")
        for item in skipped[:20]:
            print(f"  - {item}")
    by_category: dict[str, int] = {}
    for rule in rules:
        by_category[rule["category"]] = by_category.get(rule["category"], 0) + 1
    print("按类别: " + ", ".join(f"{k}={v}" for k, v in sorted(by_category.items())))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
