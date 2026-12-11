"""小程序包内容分析: API 域名清单 + 硬编码密钥提取 (密钥模式共用 tools/secrets)。"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

from rangers.tools.secrets import mask_value, scan_secrets

URL_RE = re.compile(r"https?://[A-Za-z0-9_.\-]+(?::\d{1,5})?(?:/[^\s\"'`<>{}\\]*)?")

# 微信/腾讯官方域名 — 不是业务 API, 过滤
OFFICIAL_SUFFIXES = (
    ".weixin.qq.com", ".wechat.com", ".servicewechat.com",
    ".wx.qlogo.cn", ".qlogo.cn", ".qq.com", ".tencent.com",
    ".weixinbridge.com", ".wx.qq.com", ".weixin.com",
)

SCAN_EXTS = {".js", ".json", ".wxml", ".wxss", ".ts", ".html"}
SKIP_DIRS = {"node_modules", "miniprogram_npm", "__MACOSX"}


def _mask(value: str) -> str:
    return mask_value(value)


def extract_apis(text_by_file: dict[str, str]) -> list[dict]:
    """扫全部文本文件 → 非官方 https API 域名清单 (含样本 URL 与出处)。"""
    hosts: dict[str, dict] = {}
    for rel, text in text_by_file.items():
        for m in URL_RE.finditer(text):
            url = m.group(0).rstrip(".,);]'\"")
            host = url.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0].lower()
            if not host or host.endswith(OFFICIAL_SUFFIXES):
                continue
            if host in ("localhost", "127.0.0.1", "0.0.0.0"):
                continue
            entry = hosts.setdefault(host, {"host": host, "sample": url,
                                            "files": Counter(), "count": 0})
            entry["count"] += 1
            entry["files"][rel] += 1
    out = []
    for host in sorted(hosts, key=lambda h: -hosts[h]["count"]):
        e = hosts[host]
        out.append({
            "host": host, "sample": e["sample"], "count": e["count"],
            "files": sorted(e["files"], key=lambda f: -e["files"][f])[:5],
        })
    return out


def extract_secrets(text_by_file: dict[str, str]) -> list[dict]:
    """扫硬编码密钥/凭证 (共用 tools/secrets); wx-appid 常见, 只保留前 5 个。"""
    found = scan_secrets(text_by_file)
    appids = [s for s in found if s["kind"] == "wx-appid"][:5]
    return [s for s in found if s["kind"] != "wx-appid"] + appids


def extract_pages(unpack_dir: Path) -> dict:
    """读 app.json / app-config.json → 页面/分包/标题概要。"""
    info: dict = {}
    for cand in ("app.json", "app-config.json"):
        p = unpack_dir / cand
        if not p.is_file():
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        except (json.JSONDecodeError, OSError):
            continue
        info.setdefault("pages", data.get("pages") or [])
        if data.get("subPackages") or data.get("subpackages"):
            info["subpackages"] = [
                sp.get("root") for sp in (data.get("subPackages") or data.get("subpackages") or [])
            ]
        window = data.get("window") or {}
        if window.get("navigationBarTitleText"):
            info.setdefault("title", window["navigationBarTitleText"])
        break
    return info


def analyze_tree(unpack_dir: Path, progress=None) -> dict:
    """对解包目录做全量扫描, 返回分析结果。progress(阶段名) 用于总览流水线实时显示。"""
    text_by_file: dict[str, str] = {}
    file_count = 0
    for p in sorted(unpack_dir.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in SCAN_EXTS:
            continue
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        file_count += 1
        try:
            text_by_file[p.relative_to(unpack_dir).as_posix()] = \
                p.read_text(encoding="utf-8", errors="replace")[:400_000]
        except OSError:
            continue
    apis = extract_apis(text_by_file)
    if progress is not None:
        try:
            progress("secrets")
        except Exception:
            pass
    return {
        "scanned_files": file_count,
        "pages_info": extract_pages(unpack_dir),
        "apis": apis,
        "secrets": extract_secrets(text_by_file),
    }


def write_report(out_dir: Path, name: str, result: dict) -> Path:
    """落盘 api.json / secrets.json / report.md, 返回报告路径。"""
    (out_dir / "api.json").write_text(
        json.dumps(result["apis"], ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "secrets.json").write_text(
        json.dumps(result["secrets"], ensure_ascii=False, indent=2), encoding="utf-8")

    pages_info = result.get("pages_info") or {}
    lines = [
        f"# 小程序分析报告 — {name}",
        "",
        f"- 扫描文件数: {result['scanned_files']}",
        f"- 页面数: {len(pages_info.get('pages') or [])}",
        f"- 非官方 API 域名: {len(result['apis'])}",
        f"- 硬编码密钥: {len(result['secrets'])}",
    ]
    if pages_info.get("title"):
        lines.append(f"- 小程序标题: {pages_info['title']}")
    if pages_info.get("subpackages"):
        lines.append(f"- 分包: {', '.join(pages_info['subpackages'])}")
    lines += ["", "## API 域名清单", ""]
    if result["apis"]:
        lines += ["| 域名 | 出现次数 | 样本 | 出处文件 |", "|---|---|---|---|"]
        for a in result["apis"]:
            files = ", ".join(a["files"][:3])
            lines.append(f"| {a['host']} | {a['count']} | {a['sample'][:80]} | {files} |")
    else:
        lines.append("(未发现非官方 API 域名)")
    lines += ["", "## 硬编码密钥", ""]
    if result["secrets"]:
        lines += ["| 类型 | 值 (脱敏) | 文件 |", "|---|---|---|"]
        for s in result["secrets"]:
            lines.append(f"| {s['label']} | {s['value']} | {s['file']} |")
    else:
        lines.append("(未发现硬编码密钥)")
    lines += ["", "## 后续动作", "",
              "- 对 API 域名逐个确认授权后: `rangers init https://<域名>` 开工作区测试。",
              "- 密钥逐个验证可用性 (演示/蜜罐包常含占位 key, 有效性需实测)。"]
    report = out_dir / "report.md"
    report.write_text("\n".join(lines), encoding="utf-8")
    return report
