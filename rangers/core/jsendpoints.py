"""JS 端点提取: 比"两条正则"多走几步。

母项目 上游平台 的做法值得抄: 模板参数归一化、结构化路由、baseURL 合并、方法归属。
这里做成不依赖框架的纯函数, jsanalyze 与小程序分析共用。
"""
from __future__ import annotations

import re

# ${id} / {id} → :id (同一个接口不要因为变量名不同变成两条)
_TEMPLATE = re.compile(r"\$\{[^}]{1,40}\}|\{[^}]{1,40}\}")
_QUOTED = re.compile(r"""["'`](/[^"'`\s]{2,160})["'`]""")
_STRUCT = re.compile(r"""(?i)\b(?:url|path|api|endpoint|route)\s*[:=]\s*["'`]([^"'`]{2,160})["'`]""")
_BASE = re.compile(r"""(?i)\b(?:baseurl|base_url|host|api_host)\s*[:=]\s*["'`]([^"'`]{4,160})["'`]""")
_METHOD_NEAR = re.compile(r"""(?i)\b(?:method|type)\s*[:=]\s*["'`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["'`]""")
_AXIOS = re.compile(r"""(?i)\baxios\s*\.\s*(get|post|put|patch|delete)\s*\(\s*["'`]([^"'`]{2,160})["'`]""")
# 拼接式路径: "/api/authc/users/" + e + "/authority" (很常见, 只抓引号会只剩前缀)
_CONCAT = re.compile(
    r"""["'`]([^"'`]{2,120}/)["'`]\s*\+\s*[A-Za-z_$][\w$.]*"""
    r"""(?:\s*\+\s*["'`]([^"'`]{0,80})["'`])?""")

_STATIC = re.compile(r"\.(?:png|jpe?g|gif|svg|webp|css|js|json|woff2?|ttf|ico|map|wxml|wxss|html)$", re.I)
_SKIP_PREFIX = ("/pages/", "/static/", "/assets/", "/img/", "/images/", "/fonts/")


def _norm(path: str) -> str:
    """`/api/user/${id}` → `/api/user/:id`; `{id}` 同理。"""
    def repl(match: re.Match) -> str:
        name = match.group(0).strip("${} ").strip()
        return ":" + re.sub(r"[^A-Za-z0-9_]", "", name) or ":id"
    out = _TEMPLATE.sub(repl, path)
    return re.sub(r":{2,}", ":", out)


def _looks_like_api(path: str) -> bool:
    if not path.startswith("/") or len(path) > 160:
        return False
    if _STATIC.search(path):
        return False
    if path.startswith(_SKIP_PREFIX):
        return False
    if path in ("/", ""):
        return False
    # 至少两段 (/a/b), 或带常见 API 前缀
    segments = [s for s in path.split("?")[0].split("/") if s]
    return len(segments) >= 2 or path.startswith(("/api", "/v1", "/v2"))


def _method_near(text: str, index: int) -> str | None:
    # 方法可能写在 url 前 (axios.post(url)) 也可能在后 ({url, method:'POST'}), 两边都看
    window = text[max(0, index - 120):index + 160]
    match = _METHOD_NEAR.search(window)
    return match.group(1).upper() if match else None


def extract_endpoints(text: str) -> list[dict]:
    """→ [{path, method}]，去重后按 path 排序。"""
    if not text:
        return []
    found: dict[str, dict] = {}

    def add(path: str, method: str | None = None) -> None:
        path = _norm(path.split("?")[0].split("#")[0])
        if not _looks_like_api(path):
            return
        key = path.lower()
        entry = found.get(key)
        if entry is None:
            found[key] = {"path": path, "method": method}
        elif method and not entry["method"]:
            entry["method"] = method

    for match in _CONCAT.finditer(text):
        suffix = match.group(2) or ""
        add(match.group(1) + ":id" + suffix, _method_near(text, match.start()))

    for match in _QUOTED.finditer(text):
        tail = text[match.end():match.end() + 4].lstrip()
        if tail.startswith("+"):
            continue          # 这是拼接的前缀, 不是完整路径, 别登记成假路由
        add(match.group(1), _method_near(text, match.start()))
    for match in _STRUCT.finditer(text):
        add(match.group(1), _method_near(text, match.start()))
    for match in _AXIOS.finditer(text):
        add(match.group(2), match.group(1).upper())

    # baseURL 合并: 只拼根相对路径, 避免把 /api/x 拼成 https://host/api/api/x
    bases = []
    for match in _BASE.finditer(text):
        base = match.group(1).rstrip("/")
        if base.startswith(("http://", "https://")) or (base.startswith("/") and not _STATIC.search(base)):
            bases.append(base)
    from urllib.parse import urlsplit

    for base in bases[:3]:
        prefix = urlsplit(base).path.rstrip("/") if base.startswith("http") else base
        if not prefix:
            continue
        for item in list(found.values()):
            path = item["path"]
            if path.startswith(prefix + "/"):
                continue          # 已经带了 base, 别拼成 /prod-api/prod-api/x
            if path.startswith(("/api", "/v1", "/v2", "/admin", "/graphql", "/rest", "/gw")):
                continue          # 已经是完整 API 根, 再加 base 是噪音
            add(prefix + path, item["method"])

    return sorted(found.values(), key=lambda item: item["path"])
