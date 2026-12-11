"""细节级暴露检查 —— source map / 源码泄漏（参考 MingDong 的提取规则思路）。

真实工作中 `.map` 泄露比"扫描器报的洞"更常直接拿到源码。MingDong 把
`sourceMappingURL` 只当**线索**（黄色 Maybe Vulnerability）；这里再往前一步：
不只匹配线索，而是**实际取回并校验**这份 map —— 只有"响应是真的 sourcemap JSON
且含原始源文件"才算证据，避免把注释里的死链/404 当成"源码泄漏"。

纯函数模块（无状态、无网络），便于单测；取回与落库由 `tools/jsanalyze` 负责。
"""
from __future__ import annotations

import json
import re
from urllib.parse import urljoin, urlsplit

# `//# sourceMappingURL=...` / `//@ ...` / CSS 的 `/*# sourceMappingURL=... */`
SOURCE_MAP_RE = re.compile(r"sourceMappingURL\s*=\s*([^\s'\"*,]+)")
# webpack 的 `//# sourceURL=webpack://...` —— 不是外链 map，但同样是"打包未剥离源码"的信号
WEBPACK_SOURCE_URL_RE = re.compile(r"sourceURL\s*=\s*(webpack://[^\s'\"*]+)")

# 这些原始源文件后缀/路径说明"后端/构建产物被暴露"，比纯 .js 更值得报
SENSITIVE_SOURCE_HINTS = (
    ".java", ".php", ".py", ".rb", ".go", ".cs", ".kt", ".scala", ".ts", ".tsx",
    ".vue", ".jsx", ".svelte", "web-inf", "meta-inf", "/src/", "application.properties",
    "application.yml", "application.yaml", ".env",
)


def source_map_refs(js_text: str, js_url: str = "") -> list[dict]:
    """从 JS/CSS 文本里取出 sourceMappingURL 引用。

    返回 `[{"url": 绝对/相对 URL, "inline": bool, "traffic_hint": 原样引用}]`。
    `data:` 内联 map 不产生网络请求，但**本身就是源码泄漏**（解码后即源文件内容）。
    """
    refs: list[dict] = []
    seen: set[str] = set()
    for match in SOURCE_MAP_RE.finditer(js_text):
        raw = match.group(1).strip().rstrip("*/").strip()
        if not raw or raw in seen:
            continue
        seen.add(raw)
        inline = raw.lower().startswith("data:")
        refs.append({"url": raw if inline else urljoin(js_url, raw),
                     "inline": inline, "traffic_hint": raw})
    return refs


def webpack_source_urls(js_text: str) -> list[str]:
    """打包器遗留的 `sourceURL=webpack://...` 信号（不取回，只登记线索）。"""
    return sorted(set(WEBPACK_SOURCE_URL_RE.findall(js_text)))


def looks_like_source_map(text: str) -> bool:
    """响应体是不是一份真 sourcemap（而不是 404 页面/JS/HTML）。

    最低门槛：能解析成对象 且 有 `version` 或 `mappings`，以及 `sources` —— 这三样
    是 source map v3 规范里必有的字段。只看 `"sources"` 字样会被普通 JSON 接口误报。
    """
    body = (text or "").lstrip()
    if not body or body[0] not in "[{":
        return False
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return False
    if not isinstance(data, dict):
        return False
    has_version = "version" in data
    has_mappings = isinstance(data.get("mappings"), str)
    has_sources = isinstance(data.get("sources"), list) and bool(data.get("sources"))
    return has_sources and (has_version or has_mappings)


def sensitive_sources(sources: list, *, limit: int = 8) -> list[str]:
    """从 `sources` 里挑出"暴露后端/构建源码"的路径（去重、限量）。"""
    out: list[str] = []
    for item in sources:
        path = str(item)
        low = path.lower().replace("\\", "/")
        if any(hint in low for hint in SENSITIVE_SOURCE_HINTS) and path not in out:
            out.append(path)
        if len(out) >= limit:
            break
    return out


def map_evidence(text: str, *, url: str = "") -> dict | None:
    """把一份取回的 map 响应变成结构化证据；不是 sourcemap 返回 None。

    `embeds_sources_content=True` 说明 `sourcesContent` 里**直接带原始源码**，这是
    最严重的一档（不用再拼路径就能读到源码）。
    """
    if not looks_like_source_map(text):
        return None
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return None
    sources = [str(s) for s in (data.get("sources") or [])]
    embedded = [str(s) for s in (data.get("sourcesContent") or []) if s]
    return {
        "url": url,
        "file": data.get("file"),
        "source_count": len(sources),
        "sources": sources[:8],
        "sensitive_sources": sensitive_sources(sources),
        "embeds_sources_content": bool(embedded),
        "embedded_count": len(embedded),
    }


def is_static_or_js(url_or_path: str) -> bool:
    """静态/JS 资源判定 —— \"JS 不算未授权\"这条纪律的唯一入口。"""
    from rangers.core.surface import is_static_asset_path
    path = urlsplit(url_or_path).path or url_or_path
    return is_static_asset_path(path)


# "未授权"的伪阳性大户: 登录页/跳转页返回 200, 或静态资源放在 /admin 目录下。
LOGIN_PASSWORD_RE = re.compile(
    r"""type\s*=\s*["']password["']|name\s*=\s*["'](?:password|passwd|pwd)["']""",
    re.IGNORECASE)
LOGIN_WORD_RE = re.compile(r"(?i)(登录|登入|sign\s*in|log\s*in)")
LOGIN_ID_RE = re.compile(r"(?i)(用户名|账号|username|user\s*id|account)")


def is_login_page(text: str) -> bool:
    """是不是登录页（含密码输入框, 或"登录"字样 + 账号字段）。

    只看"登录"两个字会把"你已登录/退出登录"误判, 所以必须有密码框或账号字段托底。
    """
    body = text or ""
    if LOGIN_PASSWORD_RE.search(body):
        return True
    return bool(LOGIN_WORD_RE.search(body) and LOGIN_ID_RE.search(body))


# 匿名 200 还必须"确实是业务数据"才算未授权; 页面壳/空 JSON 不算。
DATA_MARKERS_RE = re.compile(
    r"(?i)(用户管理|系统管理|后台|控制台|admin\s*console|management|dashboard|"
    r"list\s*of\s*users|account\s*list|操作日志|配置中心)")


def is_data_bearing(text: str, content_type: str = "") -> bool:
    """响应是否是"业务数据"（而不是登录页/空壳/跳转页）。

    JSON 不能只看"能解析": `{"code":0,"msg":"ok"}` 这类应答壳不是业务数据。
    要求存在非空的数组/嵌套对象, 或字段数量足够多。
    """
    body = (text or "").strip()
    if not body:
        return False
    ctype = (content_type or "").lower()
    if "json" in ctype:
        try:
            data = json.loads(body)
        except (ValueError, TypeError):
            return False
        if isinstance(data, list):
            return bool(data)
        if isinstance(data, dict):
            return len(data) >= 4 or any(
                isinstance(v, (list, dict)) and v for v in data.values())
        return False
    if "html" in ctype or not ctype:
        return bool(DATA_MARKERS_RE.search(body)) and "<html" in body.lower()
    return False


def decode_data_uri(uri: str) -> str | None:
    """解开 `data:application/json;base64,...` 形式的内联 sourcemap。"""
    import base64
    from urllib.parse import unquote
    head, sep, payload = (uri or "").partition(",")
    if not sep:
        return None
    try:
        if ";base64" in head.lower():
            return base64.b64decode(payload).decode("utf-8", "replace")
        return unquote(payload)
    except (ValueError, UnicodeError):
        return None
