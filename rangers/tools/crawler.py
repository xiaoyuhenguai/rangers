from __future__ import annotations

import json
import re
from collections import deque
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlparse, urldefrag

import httpx

from rangers.config import RangersConfig
from rangers.core.scope import ScopeGuard
from rangers.core.state import StateRepo
from rangers.tools.http_client import send

LINK_TAGS = {"a": "href", "link": "href", "iframe": "src", "img": "src", "source": "src"}


class PageExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: set[str] = set()
        self.scripts: set[str] = set()
        self.inline_scripts: list[str] = []
        self.comments: list[str] = []
        self.forms: list[dict] = []
        self.metas: list[tuple[str, str]] = []
        self._in_script = False
        self._script_buf: list[str] = []
        self._form: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in LINK_TAGS and a.get(LINK_TAGS[tag]):
            self.links.add(a[LINK_TAGS[tag]])
        elif tag == "script":
            if a.get("src"):
                self.scripts.add(a["src"])
            else:
                self._in_script = True
                self._script_buf = []
        elif tag == "form":
            self._form = {"action": a.get("action") or "", "method": (a.get("method") or "GET").upper(), "fields": [], "values": [], "enctype": a.get("enctype", "application/x-www-form-urlencoded")}
        elif tag in ("input", "select", "textarea") and self._form is not None:
            name = a.get("name")
            if name:
                self._form["fields"].append(name)
                self._form["values"].append((name, a.get("value") or ""))
        elif tag == "meta":
            name = a.get("name") or a.get("property") or ""
            if name and a.get("content"):
                self.metas.append((name.lower(), a["content"]))

    def handle_endtag(self, tag):
        if tag == "script" and self._in_script:
            self._in_script = False
            content = "".join(self._script_buf)
            if content.strip():
                self.inline_scripts.append(content)
        elif tag == "form" and self._form is not None:
            if self._form["fields"] or self._form["action"]:
                self.forms.append(self._form)
            self._form = None

    def handle_data(self, data):
        if self._in_script:
            self._script_buf.append(data)

    def handle_comment(self, data):
        if data.strip():
            self.comments.append(data.strip()[:500])


@dataclass
class CrawlResult:
    visited: int = 0
    blocked: int = 0
    errors: int = 0
    new_nodes: int = 0
    forms: int = 0
    sitemap_urls: int = 0
    blocked_urls: list = field(default_factory=list)

    @property
    def total(self) -> int:
        return self.visited + self.blocked + self.errors


def _normalize(url: str) -> str | None:
    url, _frag = urldefrag(url)
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    port = parsed.port
    if (parsed.scheme == "http" and port == 80) or (parsed.scheme == "https" and port == 443):
        netloc = parsed.hostname.lower()
        url = url.replace(f":{port}", "", 1) if f":{port}" in url.split("?", 1)[0] else url
    if not urlparse(url).path and not urlparse(url).query:
        url = url.rstrip("/") + "/"
    return url


def _origin(url: str) -> tuple[str, str, int]:
    p = urlparse(url)
    return (p.scheme, (p.hostname or "").lower(), p.port or (443 if p.scheme == "https" else 80))


def _node_id_for_route(url: str, method: str = "GET") -> str:
    p = urlparse(url)
    path = p.path or "/"
    query = f"?{p.query}" if p.query else ""
    return f"route:{p.hostname.lower()}:{method}:{path}{query}"


def crawl(
    repo: StateRepo,
    ws: Path,
    cfg: RangersConfig,
    start_url: str,
    *,
    max_pages: int = 30,
    max_depth: int = 3,
    guard: ScopeGuard | None = None,
    client: httpx.Client | None = None,
    purpose: str = "crawl",
) -> CrawlResult:
    guard = guard or ScopeGuard(repo, cfg.runtime.dangerous_path_regex,
                                           enforce=cfg.runtime.scope_enforce)
    result = CrawlResult()
    start_origin = _origin(start_url)
    queue: deque[tuple[str, int]] = deque([(start_url, 0)])
    seen: set[str] = set()

    def enqueue(url: str, depth: int) -> None:
        norm = _normalize(url)
        if norm is None or norm in seen or len(seen) > max_pages * 8:
            return
        if _origin(norm) != start_origin:
            return
        if depth > max_depth:
            return
        seen.add(norm)
        queue.append((norm, depth))

    def register(url: str) -> None:
        p = urlparse(url)
        route_id = _node_id_for_route(url)
        if repo.add_surface_node(route_id, "route", method="GET", url=url,
                                 attrs={"path": p.path or "/", "query": p.query}):
            result.new_nodes += 1
        for name in (p.query.split("&") if p.query else []):
            key = name.split("=", 1)[0]
            if key:
                repo.add_surface_node(f"param:{p.hostname.lower()}:GET:{p.path}:{key}", "parameter",
                                      url=url, attrs={"name": key, "in": "query"})
                repo.add_surface_edge(route_id, f"param:{p.hostname.lower()}:GET:{p.path}:{key}", "param")

    while queue and result.visited < max_pages:
        url, depth = queue.popleft()
        res = send(repo, ws, cfg, "GET", url, purpose=purpose, guard=guard, client=client)
        if res.get("blocked"):
            result.blocked += 1
            result.blocked_urls.append({"url": url, "reason": res["reason"]})
            continue
        if res.get("error"):
            result.errors += 1
            continue

        register(url)
        from rangers.core.traffic import load_request, register_request
        register_request(repo, load_request(repo, res["traffic_id"]), res["traffic_id"])
        result.visited += 1
        status = res["status"]
        ctype = (res["headers"].get("content-type") or "").lower()

        if status in (301, 302, 303, 307, 308):
            loc = res["headers"].get("location")
            if loc:
                enqueue(urljoin(url, loc), depth)
            continue
        if status != 200 or "html" not in ctype:
            continue

        extractor = PageExtractor()
        try:
            extractor.feed(res["text"][:1_000_000])
        except Exception:
            pass

        for script_src in extractor.scripts:
            absu = urljoin(url, script_src)
            sp = urlparse(absu)
            if sp.scheme in ("http", "https"):
                repo.add_surface_node(f"file:{sp.hostname.lower()}:{sp.path}", "file", url=absu,
                                      attrs={"type": "js"})
                repo.add_surface_edge(_node_id_for_route(url), f"file:{sp.hostname.lower()}:{sp.path}", "script")
            enqueue(absu, depth + 1)

        for idx, content in enumerate(extractor.inline_scripts):
            if len(content) < 20:
                continue
            js_dir = ws / "traffic" / "js-inline"
            js_dir.mkdir(parents=True, exist_ok=True)
            name = f"{urlparse(url).hostname}-{abs(hash(url)) % 10000}-{idx}.js"
            (js_dir / name).write_text(content, encoding="utf-8")
            repo.add_surface_node(f"file:inline:{name}", "file", url=str((js_dir / name).relative_to(ws)),
                                  attrs={"type": "js", "inline": True})

        for link in extractor.links:
            enqueue(urljoin(url, link), depth + 1)

        for form in extractor.forms:
            action = urljoin(url, form["action"] or "/")
            fp = urlparse(action)
            if _origin(action) != start_origin:
                continue
            method = form["method"] if form["method"] in ("GET", "POST") else "GET"
            form_route = f"route:{fp.hostname.lower()}:{method}:{fp.path or '/'}"
            from rangers.core.requests import Request
            from urllib.parse import urlencode
            encoded = urlencode(form["values"])
            template = Request(method, action + (("&" if fp.query else "?") + encoded if method == "GET" else ""),
                               (("Content-Type", form["enctype"]),) if method == "POST" else (),
                               encoded.encode("ascii") if method == "POST" and form["enctype"] == "application/x-www-form-urlencoded" else (b"" if method == "GET" else None))
            repo.add_surface_node(form_route, "route", method=method, url=action,
                                  attrs={"path": fp.path or "/", "form": True, "source_traffic": res["traffic_id"], "request_template": template.as_dict()})
            repo.add_surface_edge(_node_id_for_route(url), form_route, "form")
            for f_name in form["fields"]:
                pid = f"param:{fp.hostname.lower()}:{method}:{fp.path}:{f_name}"
                repo.add_surface_node(pid, "parameter", method=method, url=action,
                    attrs={"name": f_name, "in": "form" if method == "POST" else "query", "parent": form_route,
                           "value": next(v for k, v in form["values"] if k == f_name)})
                repo.add_surface_edge(form_route, pid, "param")
            result.forms += 1

    # 覆盖台账只登记**真正的攻击点**: 静态资源不是攻击点 (其中的密钥由 jsanalyze
    # 单独记为 secret 节点)。给静态路由建 coverage 行会让它永远 untested 并锁死
    # 报告门禁 —— planner 按同一规则跳过它, 两边规则必须一致 (core/surface.py)。
    from rangers.core.surface import is_static_asset_path
    for node in repo.list_surface_nodes(kind="route"):
        if is_static_asset_path(json.loads(node["attrs_json"] or "{}").get("path")):
            continue
        if repo.get_coverage(node["id"]) is None:
            repo.set_coverage(node["id"], "untested")
    for node in repo.list_surface_nodes(kind="parameter"):
        if repo.get_coverage(node["id"]) is None:
            repo.set_coverage(node["id"], "untested")
    return result


def fetch_robots_sitemaps(repo: StateRepo, ws: Path, cfg: RangersConfig, base_url: str,
                          *, guard: ScopeGuard | None = None,
                          client: httpx.Client | None = None) -> list[str]:
    """Fetch robots.txt, return sitemap URLs declared in it."""
    guard = guard or ScopeGuard(repo, cfg.runtime.dangerous_path_regex,
                                           enforce=cfg.runtime.scope_enforce)
    res = send(repo, ws, cfg, "GET", urljoin(base_url, "/robots.txt"), purpose="robots",
               guard=guard, client=client, trusted=0)
    if res.get("blocked") or res.get("error") or res.get("status") != 200:
        return []
    sitemaps = []
    for line in res["text"].splitlines():
        if line.lower().startswith("sitemap:"):
            sitemap = line.split(":", 1)[1].strip()
            if sitemap.startswith("http"):
                sitemaps.append(sitemap)
    return sitemaps


SITEMAP_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>")


def fetch_sitemap(repo: StateRepo, ws: Path, cfg: RangersConfig, sitemap_url: str,
                  *, guard: ScopeGuard | None = None, client: httpx.Client | None = None,
                  max_urls: int = 200) -> list[str]:
    guard = guard or ScopeGuard(repo, cfg.runtime.dangerous_path_regex,
                                           enforce=cfg.runtime.scope_enforce)
    res = send(repo, ws, cfg, "GET", sitemap_url, purpose="sitemap",
               guard=guard, client=client, trusted=0)
    if res.get("blocked") or res.get("error") or res.get("status") != 200:
        return []
    return SITEMAP_LOC_RE.findall(res["text"])[:max_urls]
