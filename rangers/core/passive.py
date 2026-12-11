"""被动检测（passive scan）—— 参考 MingDong/Burp 被动插件的规则驱动形态。

与主动扫描的分工（这一点必须先说清楚，否则又会变成"扫描器乱报"）：

* **被动**只读**已经落库的请求/响应**，不发新包、不改变目标状态 —— 它在流量右侧
  打标签："这条包像 Swagger / 含 JWT / 报了 SQL 语法错误 / 是 sourcemap 线索"。
* **主动**才需要新请求与判定（见 `core/detections.py` / `core/validation.py`）。

规则是可评审资产 `references/passive/rules.toml`，字段刻意保持最小：

```toml
[[rules]]
id = "sourcemap-clue"
name = "Source Map 线索"
category = "信息泄露"
severity = "low"
scope = "response"          # request / response / any
regex = "sourceMappingURL\\s*="
```

匹配语义（多个条件同时给出时取 **AND**）：
* `all_of = [...]`  全部子串都出现
* `any_of = [...]`  任一子串出现
* `regex = "..."`   正则命中（`case_sensitive` 默认 false）
`scope` 决定在"请求原文"还是"响应原文"里找；`any` = 两边都看。

纪律：
* 坏规则**校验期立刻报错**（`validate_rules`），但运行期扫描**绝不让规则错误阻断
  证据落库** —— 捕获异常并记事件，流量照存；
* 扫描有字节上限（`MAX_SCAN_BYTES`），避免大响应拖慢采集；
* 命中落 `passive_hit`（PK = traffic+rule），重复扫描幂等。
"""
from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from rangers.core.frozen import references_dir

RULES_SUBDIR = Path("references") / "passive"
SCOPES = ("request", "response", "any")
SEVERITIES = ("info", "low", "medium", "high", "critical")
MAX_SCAN_BYTES = 24 * 1024
# 大响应只扫"头 + 尾": sourceMappingURL / 版本信息常在 JS 末尾, 只截头部会漏;
# 实测 64KB 正文 × 379 条规则 ≈ 1s/条流量, 24KB 把最坏情况压到 ~0.4s。
SCAN_TAIL_BYTES = 8 * 1024

# 性能补丁: 几条从公开规则包导入的规则在长文本上会**灾难性回溯**
# （典型形态: `(.*?)` + 尾部可选引号 + 大量分支），256KB 上单条就要 100-200ms。
# 两件事, 都不改变"能命中什么"：
#   1) `keywords` 前置过滤 —— 这些规则的正则本身要求其中任一关键字出现, 先做
#      `str.find` 就能挡掉绝大多数文本, 语义安全;
#   2) `(.*?)` 收紧成 `([^"'\r\n]{0,200})` —— 只影响超过 200 字符的值（密钥/口令
#      不可能那么长）, 却消除了回溯。
_PERF_PATCHES: dict[str, dict] = {
    "sensitive field": {
        "keywords": ("key", "secret", "token", "config", "auth", "access", "admin"),
        "subs": (("(.*?)", "([^\"'\\r\\n]{0,200})"),),
        "expensive": True,
    },
    "username field": {
        "keywords": ("user", "name", "account", "creator", "create", "update"),
        "subs": (("(.*?)", "([^\"'\\r\\n]{0,200})"),),
        "expensive": True,
    },
    "password field": {
        "keywords": ("pass", "pwd", "asswd", "assword"),
        "subs": (("(.*?)", "([^\"'\\r\\n]{0,200})"),),
        "expensive": True,
    },
    "leaked credentials": {
        "keywords": ("access_key", "access_token", "secretkey", "accesskey",
                     "secret_key", "apikey", "api_key", "api_secret", "app_secret",
                     "password", "passwd", "amazonaws", "private_key", "token"),
        "expensive": True,
    },
    "email": {"keywords": ("@",), "expensive": True},
    "amazon aws url": {"keywords": ("amazonaws", "s3", "amzn.mws", "ec2-"),
                       "expensive": True},
}


def _apply_perf_patch(rule: dict) -> None:
    """按名称匹配性能补丁（导入 id 含序号, 名称才稳定）。"""
    from re import compile as _re_compile
    patch = _PERF_PATCHES.get(_name_key(str(rule.get("name") or "")))
    if not patch:
        return
    if patch.get("expensive"):
        # 标记为"贵规则": 全文扫描时排在最后, 且受时间预算约束
        rule["expensive"] = True
    if not rule.get("keywords") and patch.get("keywords"):
        rule["keywords"] = list(patch["keywords"])
    pattern = rule.get("regex")
    if pattern and patch.get("subs"):
        for old, new in patch["subs"]:
            if old in pattern:
                pattern = pattern.replace(old, new)
        try:
            _re_compile(pattern)
            rule["regex"] = pattern
        except Exception:  # noqa: BLE001 - 改坏了就用原正则, 不能因性能补丁丢规则
            pass
# 规则是数据资产（导入的现成规则就 200+ 条），上限只用来挡住"目录里堆了上千文件"
# 这种配置错误；单条匹配成本由 MAX_SCAN_BYTES 兜底。
MAX_RULES = 1000
SNIPPET_CHARS = 120

# (目录签名) → 已加载规则；文件变化后自动重载（和 playbooks/detections 的"资产可改"一致）
_CACHE: dict[tuple, list[dict]] = {}


def rules_dir(root: Path | None = None) -> Path:
    return Path(root) if root is not None else references_dir() / "passive"


def _signature(root: Path) -> tuple:
    if not root.is_dir():
        return ("missing",)
    return tuple((p.name, p.stat().st_mtime_ns, p.stat().st_size)
                 for p in sorted(root.glob("*.toml")))


def _load_file(path: Path) -> list[dict]:
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except OSError as exc:
        raise ValueError(f"被动规则读取失败 {path.name}: {exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"被动规则解析失败 {path.name}: {exc}") from exc
    raw = data.get("rules")
    if not isinstance(raw, list) or not raw:
        raise ValueError(f"被动规则缺 [[rules]]: {path.name}")
    rules: list[dict] = []
    for index, item in enumerate(raw, 1):
        if not isinstance(item, dict):
            raise ValueError(f"{path.name} 第 {index} 条规则不是表")
        rule = dict(item)
        rule["_file"] = path.name
        rule["_index"] = index
        rule.setdefault("enabled", True)
        rule.setdefault("scope", "any" if rule.get("expression") else "response")
        rule.setdefault("category", "线索")
        rule.setdefault("severity", "info")
        rule.setdefault("case_sensitive", False)
        rules.append(rule)
    return rules


def load_rules(directory: Path | None = None, *, use_cache: bool = True) -> list[dict]:
    """加载全部被动规则（按目录签名缓存）；无规则目录返回 []。"""
    root = rules_dir(directory)
    signature = (str(root.resolve()), _signature(root))
    if use_cache and signature in _CACHE:
        return list(_CACHE[signature])
    rules: list[dict] = []
    if root.is_dir():
        for path in sorted(root.glob("*.toml")):
            rules.extend(_load_file(path))
    if len(rules) > MAX_RULES:
        raise ValueError(f"被动规则过多: {len(rules)} > {MAX_RULES}")
    for rule in rules:
        _apply_perf_patch(rule)
    _CACHE[signature] = rules
    return list(rules)


def compiled(rule: dict) -> re.Pattern | None:
    pattern = rule.get("regex")
    if not pattern:
        return None
    flags = 0 if rule.get("case_sensitive") else re.IGNORECASE
    return re.compile(pattern, flags)


def validate_rules(directory: Path | None = None) -> list[dict]:
    """资产校验: 返回 [{file, code, message}]; 空列表 = 全过（供 CLI/CI）。"""
    root = rules_dir(directory)
    if not root.is_dir():
        return [{"file": str(root), "code": "missing-dir",
                 "message": f"被动规则目录不存在: {root}"}]
    errors: list[dict] = []
    seen: dict[str, str] = {}
    for path in sorted(root.glob("*.toml")):
        def bad(code: str, message: str) -> None:
            errors.append({"file": path.name, "code": code, "message": message})

        try:
            rules = _load_file(path)
        except ValueError as exc:
            bad("load", str(exc))
            continue
        for rule in rules:
            rule_id = str(rule.get("id") or "").strip()
            if not rule_id:
                bad("id-missing", f"第 {rule['_index']} 条规则缺 id")
            elif rule_id in seen:
                bad("id-duplicate", f"id {rule_id!r} 与 {seen[rule_id]} 重复")
            else:
                seen[rule_id] = path.name
            if not str(rule.get("name") or "").strip():
                bad("name-missing", f"{rule_id or rule['_index']}: 缺 name (UI/备注要显示它)")
            if rule.get("scope") not in SCOPES:
                bad("scope-unknown",
                    f"{rule_id}: scope={rule.get('scope')!r} (允许: {', '.join(SCOPES)})")
            if rule.get("severity") not in SEVERITIES:
                bad("severity-unknown",
                    f"{rule_id}: severity={rule.get('severity')!r} "
                    f"(允许: {', '.join(SEVERITIES)})")
            matchers = [k for k in ("all_of", "any_of", "regex", "expression") if rule.get(k)]
            if not matchers:
                bad("matcher-missing",
                    f"{rule_id}: 至少要有 all_of / any_of / regex / expression 之一")
            elif "expression" in matchers and len(matchers) > 1:
                bad("matcher-conflict",
                    f"{rule_id}: expression 不能与 {sorted(set(matchers) - {'expression'})} 混用"
                    f" (否则后者会被静默忽略)")
            for key in ("all_of", "any_of"):
                value = rule.get(key)
                if value is not None and (not isinstance(value, list) or not value
                                          or not all(isinstance(v, str) and v for v in value)):
                    bad("matcher-shape", f"{rule_id}: {key} 必须是非空字符串数组")
            keywords = rule.get("keywords")
            if keywords is not None and (not isinstance(keywords, list) or not keywords
                                         or not all(isinstance(v, str) and v
                                                    for v in keywords)):
                bad("keywords-shape",
                    f"{rule_id}: keywords 必须是非空字符串数组 (正则前置过滤)")
            if rule.get("regex"):
                try:
                    compiled(rule)
                except re.error as exc:
                    bad("regex-invalid", f"{rule_id}: 正则无法编译: {exc}")
            if rule.get("expression"):
                from rangers.core import passive_expr
                try:
                    passive_expr.parse(str(rule["expression"]))
                except passive_expr.ExprError as exc:
                    bad("expression-invalid", f"{rule_id}: 表达式无法解析: {exc}")
    return errors


# ---- 扫描 -------------------------------------------------------------------

def _response_text(status, headers_json, body: bytes | None) -> str:
    head = f"HTTP/1.1 {status if status is not None else 0}\r\n"
    try:
        headers = json.loads(headers_json or "[]")
        head += "\r\n".join(f"{k}: {v}" for k, v in headers) + "\r\n"
    except Exception:
        pass
    text = (body or b"").decode("utf-8", "replace")
    return head + "\r\n" + text


def _capped(text: str) -> str:
    """大文本 → 头部 + 尾部（保留 sourceMappingURL 这类尾部线索）。"""
    if len(text) <= MAX_SCAN_BYTES:
        return text
    head = MAX_SCAN_BYTES - SCAN_TAIL_BYTES
    return text[:head] + "\n...\n" + text[-SCAN_TAIL_BYTES:]


def scope_text(scope: str, request_text: str, response_text: str,
               full: bool = False) -> str:
    """`full=True` 不截断 —— 仅用于已落盘的 JS 等离线全文分析, 不进采集路径。"""
    cap = (lambda text: text) if full else _capped
    if scope == "request":
        return cap(request_text)
    if scope == "response":
        return cap(response_text)
    return cap(request_text + "\n" + response_text)


def _snippet(text: str, start: int, end: int) -> str:
    left = max(0, start - 30)
    right = min(len(text), max(end, start + 1) + 30)
    return " ".join(text[left:right].split())[:SNIPPET_CHARS]


TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _title(body: bytes) -> str:
    match = TITLE_RE.search(body.decode("utf-8", "replace"))
    if not match:
        return ""
    return " ".join(re.sub(r"<[^>]+>", " ", match.group(1)).split())[:200]


def _mime_family(ctype: str) -> str:
    """content-type → 规则里的 mime_type 词表（script/css/html/json/xml/image/text）。"""
    base = (ctype or "").split(";")[0].strip().lower()
    if not base:
        return ""
    if "javascript" in base or "ecmascript" in base:
        return "script"
    if base.startswith("text/css"):
        return "css"
    if base.startswith("text/html"):
        return "html"
    if "json" in base:
        return "json"
    if "xml" in base:
        return "xml"
    if base.startswith("image/"):
        return "image"
    if base.startswith("text/"):
        return "text"
    return base


def _url_ext(url: str) -> str:
    from urllib.parse import urlsplit
    path = urlsplit(url or "").path
    name = path.rsplit("/", 1)[-1]
    return name.rsplit(".", 1)[1].lower() if "." in name else ""


def request_params(request) -> list[tuple[str, str]]:
    """请求里的全部参数（query / form / JSON 叶子），供 param_name/param_value 规则。

    嵌套 JSON 取**叶子 key**（`{"user":{"id":1}}` → `id`），与
    `core/traffic.register_request` 登记 surface 节点的口径一致。
    """
    if request is None:
        return []
    from urllib.parse import parse_qsl, urlsplit
    out: list[tuple[str, str]] = []
    try:
        for key, value in parse_qsl(urlsplit(request.url).query, keep_blank_values=True):
            out.append((key, value))
    except Exception:
        pass
    body = request.body or b""
    if not body:
        return out
    ctype = (request.header("content-type") or "").lower()
    text = body.decode("utf-8", "replace")
    if "json" in ctype or text.lstrip()[:1] in ("{", "["):
        try:
            data = json.loads(text)
        except (ValueError, TypeError):
            data = None
        if data is not None:
            def walk(node, name):
                if isinstance(node, dict):
                    for key, child in node.items():
                        walk(child, str(key))
                elif isinstance(node, list):
                    for child in node:
                        walk(child, name)
                else:
                    out.append((name, "" if node is None else str(node)))
            walk(data, "")
        return out
    if "form-urlencoded" in ctype or not ctype:
        for key, value in parse_qsl(text, keep_blank_values=True):
            out.append((key, value))
    return out


BINARY_CTYPES = frozenset({
    "image/png", "image/jpeg", "image/gif", "image/webp", "image/x-icon",
    "image/svg+xml", "application/octet-stream", "application/zip",
    "application/x-gzip", "application/pdf", "font/woff2", "video/mp4",
    "audio/mpeg", "multipart/form-data",
})


def _is_binary(headers, body: bytes) -> bool:
    ctype = next((v for k, v in headers if k.lower() == "content-type"), "")
    if ctype.split(";")[0].strip().lower() in BINARY_CTYPES:
        return True
    return b"\x00" in (body or b"")[:512]


def _capped_bytes(body: bytes) -> bytes:
    """先按字节截断再解码 —— 大响应（10MB 级）不必整块 decode。"""
    if len(body) <= MAX_SCAN_BYTES:
        return body
    head = MAX_SCAN_BYTES - SCAN_TAIL_BYTES
    return body[:head] + b"\n...\n" + body[-SCAN_TAIL_BYTES:]


def build_context(request, status, headers, body: bytes,
                  *, request_text: str | None = None,
                  response_text: str | None = None,
                  full: bool = False) -> dict:
    """把一条流量变成规则可用的字段上下文。

    `full=True` 不截断正文（用于已落盘 JS 的离线全量分析）；采集路径必须保持截断，
    否则 379 条规则 × MB 级正文会把落库拖成秒级。
    """
    headers = list(headers or ())
    body = body or b""
    ctype = next((v for k, v in headers if k.lower() == "content-type"), "")
    binary = _is_binary(headers, body)
    if request_text is None:
        request_text = _request_text_from(request)
    if response_text is None:
        response_text = _response_text(status, json.dumps(headers), b"" if binary else body)
    from urllib.parse import urlsplit
    cap = (lambda text: text) if full else _capped
    cap_bytes = (lambda raw: raw) if full else _capped_bytes
    return {
        "request": cap(request_text),
        "response": cap(response_text),
        "resp_body": "" if binary else cap(cap_bytes(body).decode("utf-8", "replace")),
        "resp_header": cap("\r\n".join(f"{k}: {v}" for k, v in headers)),
        "title": "" if binary else _title(cap_bytes(body)),
        "status_code": "" if status is None else str(status),
        "url": (request.url if request is not None else "") or "",
        "url_path": urlsplit(request.url).path if request is not None else "",
        "url_ext": _url_ext(request.url) if request is not None else "",
        "mime_type": _mime_family(ctype),
        "method": ((request.method or "").upper() if request is not None else ""),
    }


def _request_text_from(request) -> str:
    if request is None:
        return ""
    try:
        from rangers.core.requests import render_raw
        return render_raw(request).decode("utf-8", "replace")
    except Exception:
        return f"{request.method} {request.url}"


def _match_text_rule(rule: dict, text: str, lower: str) -> str | None:
    """字面量（all_of/any_of/keywords）走 str.find，只有 regex 才进正则引擎。"""
    if not text:
        return None
    case_sensitive = bool(rule.get("case_sensitive"))
    haystack = text if case_sensitive else lower
    first: tuple[int, int] | None = None

    def require_literal(value: str) -> bool:
        nonlocal first
        needle = value if case_sensitive else value.lower()
        pos = haystack.find(needle)
        if pos < 0:
            return False
        if first is None or pos < first[0]:
            first = (pos, pos + len(needle))
        return True

    for value in (rule.get("all_of") or []):
        if not require_literal(str(value)):
            return None
    any_of = rule.get("any_of") or []
    if any_of:
        positions = [haystack.find(str(v) if case_sensitive else str(v).lower())
                     for v in any_of]
        present = [(pos, len(str(v))) for pos, v in zip(positions, any_of) if pos >= 0]
        if not present:
            return None
        best = min(present, key=lambda item: item[0])
        if first is None or best[0] < first[0]:
            first = (best[0], best[0] + best[1])
    keywords = rule.get("keywords") or []
    if keywords and not any(require_literal(str(k)) for k in keywords):
        return None
    if rule.get("regex"):
        # 编译结果缓存在规则字典上（采集路径每条流量都会跑几百条规则）
        pattern = rule.get("_pattern")
        if pattern is None:
            pattern = compiled(rule)
            rule["_pattern"] = pattern
        match = pattern.search(text)
        if match is None:
            return None
        if first is None or match.start() < first[0]:
            first = (match.start(), match.end())
    if first is None:
        return None
    return _snippet(text, first[0], first[1])


def _expr_evidence(evidence: list, name: str | None, value: str | None) -> str:
    text = evidence[0] if evidence else "表达式命中"
    if name is not None:
        text = f"{text} (参数 {name}={str(value)[:40]})"
    return text[:SNIPPET_CHARS]


def _match_expression_rule(rule: dict, ctx: dict, params: list[tuple[str, str]]) -> str | None:
    from rangers.core import passive_expr
    node = rule.get("_ast")
    if node is None:
        node = passive_expr.parse(rule.get("expression") or "")
        rule["_ast"] = node
    case_sensitive = bool(rule.get("case_sensitive"))
    if passive_expr.fields_of(node) & passive_expr.PARAM_FIELDS:
        if not params:
            return None
        for name, value in params:
            bound = dict(ctx, param_name=str(name),
                         param_value="" if value is None else str(value), _lower={})
            evidence: list = []
            if passive_expr.evaluate(node, bound, case_sensitive=case_sensitive,
                                     evidence=evidence):
                return _expr_evidence(evidence, name, value)
        return None
    evidence = []
    if passive_expr.evaluate(node, ctx, case_sensitive=case_sensitive, evidence=evidence):
        return _expr_evidence(evidence, None, None)
    return None


def _clip(value: str, limit: int = 300) -> str:
    text = " ".join(str(value).split())
    return text[:limit] + ("…" if len(text) > limit else "")


def _collect_text_rule(rule: dict, text: str, lower: str,
                       limit: int = 50) -> list[str] | None:
    """收集规则的全部命中值（详情页「被动扫描」的 # / 信息 表格用）；不命中 None。

    正则优先取捕获组 1（插件规则都把"要展示的信息"包在第一层括号里），
    没有捕获组就取整体匹配；同值去重，最多 limit 条。
    """
    if not text:
        return None
    case_sensitive = bool(rule.get("case_sensitive"))
    haystack = text if case_sensitive else lower

    def present(value: str) -> bool:
        return (value if case_sensitive else value.lower()) in haystack

    if any(not present(str(v)) for v in rule.get("all_of") or []):
        return None
    any_of = [str(v) for v in rule.get("any_of") or []]
    if any_of and not any(present(v) for v in any_of):
        return None
    keywords = [str(k) for k in rule.get("keywords") or []]
    if keywords and not any(present(k) for k in keywords):
        return None
    values: list[str] = []
    if rule.get("regex"):
        pattern = rule.get("_pattern")
        if pattern is None:
            pattern = compiled(rule)
            rule["_pattern"] = pattern
        for match in pattern.finditer(text):
            value = _clip(match.group(1) if match.re.groups else match.group(0))
            if value and value not in values:
                values.append(value)
            if len(values) >= limit:
                break
    else:
        for value in list(rule.get("all_of") or []) + any_of:
            text_value = _clip(str(value))
            if present(str(value)) and text_value not in values:
                values.append(text_value)
    return values or None


def group_hits(hits: list[dict]) -> list[dict]:
    """把命中的规则整理成「被动扫描」分组（按严重度倒序）。"""
    groups = []
    for hit in hits:
        matches = hit.get("matches") or [hit.get("evidence") or ""]
        groups.append({
            "name": hit["name"], "category": hit["category"],
            "severity": hit["severity"], "rule": hit["rule"],
            "matches": matches, "count": len(matches),
        })
    return sorted(groups, key=lambda g: (-SEVERITY_RANK.get(g["severity"], 0), g["name"]))


def match_rule(rule: dict, ctx: dict, params: list[tuple[str, str]] | None,
               text: str, lower: str) -> str | None:
    """规则是否命中这条流量；命中返回证据片段，不命中 None。"""
    if rule.get("expression"):
        return _match_expression_rule(rule, ctx, params or [])
    return _match_text_rule(rule, text, lower)


SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
# 不同规则包对同一件事的措辞不同（"Apache Shiro"/"Shiro"、"SSH Private Key"/
# "Contains a private key"）。去重键做一层轻量归一，避免右侧出现三四个同义备注。
_NAME_NOISE = ("apache ", "amazon ", "contains a ", "contains an ", "potential ",
               "detected ", "possible ", "suspected ")
_NAME_CANON = {"ssh private key": "private key", "pem private key": "private key",
               "cloud accesskey": "cloud access key", "accesskey id": "access key id",
               "json web token": "jwt"}


def _name_key(name: str) -> str:
    text = " ".join((name or "").casefold().split())
    text = re.sub(r"\([^)]*\)", " ", text)          # 去掉 "(PEM: RSA/EC/...)" 这类括注
    text = " ".join(text.split())
    for prefix in _NAME_NOISE:
        while text.startswith(prefix):
            text = text[len(prefix):]
    for source, target in _NAME_CANON.items():
        if text == source or text.endswith(source):
            text = target
    return re.sub(r"[^0-9a-z\u4e00-\u9fff]+", " ", text).strip()


def _hits(rules: list[dict], ctx: dict, params: list[tuple[str, str]],
          collect: bool = False, full: bool = False,
          budget_s: float | None = None,
          stats: dict | None = None) -> list[dict]:
    """跑规则并按**名称归一去重**: 多个规则包里的同义规则只保留严重度最高的一条。

    `budget_s` 只约束标记了 `expensive` 的规则（它们在长文本上会回溯几十到几百 ms）：
    便宜规则永远跑完，贵规则按剩余预算执行，超预算跳过并在 `stats["skipped_expensive"]`
    里如实记录（不静默丢弃）。
    """
    best: dict[str, dict] = {}
    texts: dict[tuple[str, bool], tuple[str, str]] = {}

    def text_for(rule: dict) -> tuple[str, str]:
        """同 scope / 同大小写敏感性只取一次文本与 lower —— 几百条规则共享。"""
        key = (str(rule.get("scope") or "response"), bool(rule.get("case_sensitive")))
        cached = texts.get(key)
        if cached is None:
            raw = scope_text(key[0], ctx.get("request", ""), ctx.get("response", ""),
                             full=full)
            cached = (raw, raw if key[1] else raw.lower())
            texts[key] = cached
        return cached

    if budget_s is not None:
        # 贵规则排最后: 便宜规则不能被它们挤掉
        rules = sorted(rules, key=lambda r: bool(r.get("expensive")))
    deadline = None
    if budget_s is not None:
        import time as _time
        deadline = _time.perf_counter() + max(0.0, budget_s)
    skipped = 0
    for rule in rules:
        if not rule.get("enabled", True):
            continue
        if deadline is not None and rule.get("expensive"):
            import time as _time
            if _time.perf_counter() > deadline:
                skipped += 1
                continue
        values: list[str] | None = None
        if rule.get("expression"):
            snippet = _match_expression_rule(rule, ctx, params)
        else:
            text, lower = text_for(rule)
            if collect:
                values = _collect_text_rule(rule, text, lower)
                snippet = values[0] if values else None
            else:
                snippet = _match_text_rule(rule, text, lower)
        if snippet is None:
            continue
        hit = {"rule": str(rule.get("id")),
               "name": str(rule.get("name") or rule.get("id")),
               "category": str(rule.get("category") or "线索"),
               "severity": str(rule.get("severity") or "info"),
               "scope": str(rule.get("scope") or "response"), "evidence": snippet}
        if collect:
            hit["matches"] = values or [snippet]
        key = _name_key(hit["name"])
        previous = best.get(key)
        if previous is None or SEVERITY_RANK.get(hit["severity"], 0) > \
                SEVERITY_RANK.get(previous["severity"], 0):
            best[key] = hit
    if stats is not None:
        stats["skipped_expensive"] = skipped
    return list(best.values())


def scan_entry(request, status, headers, body: bytes,
               rules: list[dict] | None = None, *, collect: bool = False,
               full: bool = False) -> list[dict]:
    """对一条结构化流量跑规则（不落库）。

    `full=True` 扫完整正文 —— 只给已落盘的 JS/静态资源做离线分析用，别放进采集路径。
    """
    rules = rules if rules is not None else load_rules()
    ctx = build_context(request, status, headers, body, full=full)
    return _hits(rules, ctx, request_params(request), collect=collect, full=full)


def scan_text(url: str, text: str, *, rules: list[dict] | None = None,
              collect: bool = False, scopes: tuple[str, ...] = ("response", "any"),
              budget_s: float | None = 8.0, stats: dict | None = None,
              ) -> list[dict]:
    """对一段"已经是完整文本"的正文跑规则（JS 落盘后的全量离线分析）。

    与 `scan_entry` 的区别:
      · 不构造请求、不做截断, 直接把落盘内容当响应正文;
      · 只跑 `scopes` 里的规则 —— JS 是响应体, `scope=request` 的参数类规则
        (如 "Debug Logic Parameters") 扫它没有任何意义, 只会白白吃 CPU;
      · 默认 8 秒预算约束"贵规则"（回溯型正则）, 超预算跳过并记录, 不静默丢弃。
    """
    rules = rules if rules is not None else load_rules()
    if scopes:
        allowed = set(scopes)
        rules = [r for r in rules if str(r.get("scope") or "response") in allowed]
    from rangers.core.requests import Request
    request = Request("GET", url) if url else None
    ctx = build_context(request, 200, [("Content-Type", "application/javascript")],
                        text.encode("utf-8", "replace"), full=True)
    return _hits(rules, ctx, [], collect=collect, full=True,
                 budget_s=budget_s, stats=stats)


def record_hits(repo, traffic_id: str, hits: list[dict]) -> int:
    """幂等落库（traffic+rule 唯一）；返回新写入条数。"""
    if not hits:
        return 0
    from rangers.core.state import utcnow
    written = 0
    for hit in hits:
        cur = repo.db.execute(
            "INSERT OR IGNORE INTO passive_hit (traffic_id,rule_id,name,category,severity,scope,"
            "evidence,created_at) VALUES (?,?,?,?,?,?,?,?)",
            (traffic_id, hit["rule"], hit["name"], hit["category"], hit["severity"],
             hit["scope"], hit.get("evidence"), utcnow()))
        written += cur.rowcount
    repo.db.commit()
    return written


def _row(repo, traffic_id: str):
    return repo.db.execute(
        "SELECT t.id,t.status,s.request_json,s.response_headers_json,s.response_body "
        "FROM traffic t JOIN request_snapshot s ON s.traffic_id=t.id WHERE t.id=?",
        (traffic_id,)).fetchone()


def scan_traffic(repo, traffic_id: str, rules: list[dict] | None = None) -> list[dict]:
    """扫描单条已落库流量（无快照时返回 []）。"""
    row = _row(repo, traffic_id)
    if row is None:
        return []
    from rangers.core.requests import Request
    try:
        request = Request.from_dict(json.loads(row["request_json"]))
    except Exception:
        request = None
    try:
        headers = json.loads(row["response_headers_json"] or "[]")
    except Exception:
        headers = []
    body = bytes(row["response_body"]) if row["response_body"] is not None else b""
    return scan_entry(request, row["status"], headers, body, rules)


def scan_and_record(repo, traffic_id: str, rules: list[dict] | None = None) -> int:
    """采集后的自动备注入口（由 `core/traffic.persist_exchange` 调用）。

    运行期**不让规则错误阻断证据落库**: 异常记事件后返回 0。
    """
    try:
        hits = scan_traffic(repo, traffic_id, rules)
        return record_hits(repo, traffic_id, hits)
    except Exception as exc:  # noqa: BLE001 - 采集优先, 规则问题只记录
        try:
            repo.add_event("passive.failed", {"traffic": traffic_id, "error": repr(exc)[:200]})
        except Exception:
            pass
        return 0


def scan_all(repo, *, limit: int = 5000, rules: list[dict] | None = None) -> dict:
    """对历史流量补扫（老工作区/规则更新后用）；返回本次新增命中统计。"""
    rules = rules if rules is not None else load_rules()
    rows = repo.db.execute(
        "SELECT t.id,t.status,s.request_json,s.response_headers_json,s.response_body "
        "FROM traffic t JOIN request_snapshot s ON s.traffic_id=t.id "
        "ORDER BY t.id DESC LIMIT ?", (max(1, int(limit)),)).fetchall()
    by_rule: dict[str, int] = {}
    written = 0
    from rangers.core.requests import Request
    for row in rows:
        try:
            request = Request.from_dict(json.loads(row["request_json"]))
        except Exception:
            request = None
        try:
            headers = json.loads(row["response_headers_json"] or "[]")
        except Exception:
            headers = []
        body = bytes(row["response_body"]) if row["response_body"] is not None else b""
        hits = scan_entry(request, row["status"], headers, body, rules)
        written += record_hits(repo, row["id"], hits)
        for hit in hits:
            by_rule[hit["rule"]] = by_rule.get(hit["rule"], 0) + 1
    repo.add_event("passive.scan", {"traffic": len(rows), "written": written})
    return {"traffic": len(rows), "written": written, "by_rule": by_rule}


def hits_for(repo, traffic_id: str) -> list[dict]:
    rows = repo.db.execute(
        "SELECT rule_id,name,category,severity,scope,evidence,created_at FROM passive_hit "
        "WHERE traffic_id=? ORDER BY severity DESC, rule_id", (traffic_id,)).fetchall()
    return [{"rule": r["rule_id"], "name": r["name"], "category": r["category"],
             "severity": r["severity"], "scope": r["scope"], "evidence": r["evidence"],
             "created_at": r["created_at"]} for r in rows]


def labels_for(repo, traffic_ids: list[str]) -> dict[str, list[dict]]:
    """批量取"备注"（HTTP 历史列表右侧显示的就是它）：名称 + 严重度（决定颜色）。"""
    if not traffic_ids:
        return {}
    placeholders = ",".join("?" for _ in traffic_ids)
    rows = repo.db.execute(
        f"SELECT traffic_id,name,category,severity FROM passive_hit "
        f"WHERE traffic_id IN ({placeholders}) ORDER BY severity DESC, name",
        tuple(traffic_ids)).fetchall()
    out: dict[str, list[dict]] = {}
    for row in rows:
        out.setdefault(row["traffic_id"], []).append(
            {"name": row["name"], "category": row["category"], "severity": row["severity"]})
    return out


def summary(repo, *, limit: int = 200) -> list[dict]:
    """按规则聚合（投影/报告用）：规则、类别、严重度、命中数。"""
    rows = repo.db.execute(
        "SELECT rule_id,name,category,severity,COUNT(*) AS n FROM passive_hit "
        "GROUP BY rule_id,name,category,severity ORDER BY n DESC, rule_id LIMIT ?",
        (max(1, int(limit)),)).fetchall()
    return [{"rule": r["rule_id"], "name": r["name"], "category": r["category"],
             "severity": r["severity"], "count": r["n"]} for r in rows]


def index(directory: Path | None = None) -> list[dict]:
    """规则清单（CLI `passive list`）。"""
    return [{"id": str(rule.get("id")), "name": str(rule.get("name") or ""),
             "category": str(rule.get("category")), "severity": str(rule.get("severity")),
             "scope": str(rule.get("scope")), "enabled": bool(rule.get("enabled", True))}
            for rule in load_rules(directory)]
