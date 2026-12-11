"""explore 探测层: 存活/标题/服务端指纹输入/JS 提取/敏感路径 (只读 GET, 低危)。"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

import httpx
from rangers.core.jobs import check_job_cancelled

BODY_CAP = 200_000
TITLE_RE = re.compile(r"(?is)<title[^>]*>(.*?)</title>")
SCRIPT_SRC_RE = re.compile(r"""(?is)<script[^>]+src=["']([^"']+)["']""")
LINK_HREF_RE = re.compile(r"""(?is)<link[^>]+href=["']([^"']+\.js[^"']*)["']""")

# 敏感路径 (只 GET, 不爆破): (路径, 标签, 是否高危, 判定函数)
SENSITIVE_PATHS: list[tuple[str, str, bool, object]] = [
    ("/.git/HEAD", "git 仓库泄露", True,
     lambda body: body.lstrip().startswith("ref:")),
    ("/.env", "env 配置泄露", True,
     lambda body: bool(re.search(r"(?m)^[A-Z_]{3,}=", body))
     and any(k in body.upper() for k in ("KEY", "SECRET", "PASSWORD", "TOKEN", "PASS"))),
    ("/actuator/health", "Spring actuator 暴露", True,
     lambda body: '"status"' in body or '"UP"' in body),
    ("/druid/index.html", "Druid 控制台暴露", True,
     lambda body: "druid" in body.lower()),
    ("/phpinfo.php", "phpinfo 暴露", True,
     lambda body: "phpinfo" in body.lower()),
    ("/.DS_Store", ".DS_Store 泄露", True,
     lambda body: bool(body)),
    ("/config.js", "前端配置文件", False,
     lambda body: len(body.strip()) > 30),
    ("/robots.txt", "robots (信息收集)", False,
     lambda body: "user-agent" in body.lower()),
]


def probe_origin(client: httpx.Client, scheme: str, host: str,
                 timeout: float = 10.0) -> dict | None:
    """GET {scheme}://{host}/ 探活; 返回 {url,status,title,server,redirect,headers,body} 或 None。"""
    url = f"{scheme}://{host}/"
    check_job_cancelled()
    try:
        resp = client.get(url, timeout=timeout)
    except (httpx.HTTPError, ValueError):
        return None
    body = resp.text[:BODY_CAP] if resp.text else ""
    title_m = TITLE_RE.search(body)
    return {
        "scheme": scheme,
        "host": host,
        "url": url,
        "status": resp.status_code,
        "title": (title_m.group(1).strip()[:120] if title_m else ""),
        "server": resp.headers.get("server", ""),
        "redirect": resp.headers.get("location", ""),
        "headers": dict(resp.headers),
        "body": body,
    }


def extract_scripts(body: str, base_url: str, *, cap: int = 8) -> list[str]:
    """页面里的同源 <script src> / js link, 绝对 URL, 最多 cap 个。"""
    srcs = SCRIPT_SRC_RE.findall(body) + LINK_HREF_RE.findall(body)
    origin = urlparse(base_url)
    out: list[str] = []
    seen: set[str] = set()
    for src in srcs:
        if src.startswith("//"):
            src = f"{origin.scheme}:{src}"
        if src.startswith("http"):
            u = urlparse(src)
            if u.hostname != origin.hostname:
                continue
            absolute = src
        elif src.startswith("/"):
            absolute = f"{origin.scheme}://{origin.netloc}{src}"
        else:
            absolute = urljoin(base_url, src)
        if absolute not in seen:
            seen.add(absolute)
            out.append(absolute)
        if len(out) >= cap:
            break
    return out


def fetch_js(client: httpx.Client, urls: list[str], *,
              timeout: float = 10.0, cap_bytes: int = 500_000) -> dict[str, str]:
    """抓 JS 文本 {url: content}; 失败跳过。"""
    out: dict[str, str] = {}
    for u in urls:
        check_job_cancelled()
        try:
            resp = client.get(u, timeout=timeout)
        except (httpx.HTTPError, ValueError):
            continue
        if resp.status_code == 200 and resp.text:
            out[u] = resp.text[:cap_bytes]
    return out


def probe_sensitive(client: httpx.Client, origin_url: str, *,
                    timeout: float = 10.0) -> list[dict]:
    """对存活 origin 逐个 GET 敏感路径 (不跟随重定向), 命中判定函数才算暴露。"""
    found: list[dict] = []
    for path, label, dangerous, check in SENSITIVE_PATHS:
        check_job_cancelled()
        url = origin_url.rstrip("/") + path
        try:
            resp = client.get(url, timeout=timeout, follow_redirects=False)
        except (httpx.HTTPError, ValueError):
            continue
        if resp.status_code != 200:
            continue
        body = resp.text[:20_000]
        try:
            hit = bool(check(body))
        except Exception:
            hit = False
        if hit:
            found.append({
                "path": path, "label": label, "dangerous": dangerous,
                "status": resp.status_code,
                "evidence": body.strip()[:120].replace("\n", " "),
            })
    return found
