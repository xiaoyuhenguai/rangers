from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlparse

import httpx

from rangers.config import RangersConfig
from rangers.core.scope import ScopeGuard
from rangers.core.state import StateRepo
from rangers.tools.http_client import send

# JS 落盘上限: 真实站点的打包文件常见 2-6MB; 再大就按上限截断并标注,
# 避免一次分析吃满内存/时间 (全量正则 × 379 条规则是 O(文件大小))。
MAX_SAVED_JS_BYTES = 8 * 1024 * 1024
# 全量被动扫描上限: 超过则不跑 379 条规则 (会卡死), 只保留 jsanalyze 自己的正则。
MAX_FULL_SCAN_BYTES = 2 * 1024 * 1024

URL_RE = re.compile(r"""["'](https?://[^"'\s>]{4,200})["']""")
API_PATH_RE = re.compile(r"""["'](/(?:api|v\d|graphql|rest|services?|gw|gateway)/[^"'\s]{2,120})["']""")
ROUTE_PATH_RE = re.compile(r"""path\s*[:=]\s*["'](/[A-Za-z0-9_\-./:{}]{1,80})["']""")

SECRET_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("aliyun-access-key-id", re.compile(r"\bLTAI[A-Za-z0-9]{12,24}\b")),
    ("aws-access-key-id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,60}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b")),
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("jdbc-url", re.compile(r"jdbc:[a-z0-9]+://[^\s\"'<>]+")),
    ("amqp-url", re.compile(r"amqp://[^\s\"'<>]+")),
    ("redis-url", re.compile(r"redis://[^\s\"'<>]+")),
    ("generic-secret-assign", re.compile(
        r"""["']?(?:accessKey|secretKey|access_key|secret_key|appSecret|app_secret|apiKey|api_key|apicert)["']?\s*[:=]\s*["']([A-Za-z0-9+/=_\-]{16,64})["']""")),
    ("map-key", re.compile(r'\b(?:高德|amap|baidu|tencent)[^a-z]{0,8}(?:key|地图key)["\']?\s*[:=]\s*["\']([A-Za-z0-9]{24,40})["\']', re.IGNORECASE)),
]

DOM_SINK_RES = [
    ("innerhtml", re.compile(r"\.innerHTML\s*=")),
    ("document-write", re.compile(r"document\.write\s*\(")),
    ("eval", re.compile(r"\beval\s*\(")),
    ("new-function", re.compile(r"new\s+Function\s*\(")),
    ("settimeout-string", re.compile(r"setTimeout\s*\(\s*['\"]")),
    ("postmessage-wildcard", re.compile(r"postMessage\s*\([^)]*,\s*['\"]\*['\"]")),
]

TOKEN_STORAGE_RES = [
    ("localStorage-token", re.compile(r"localStorage\.setItem\s*\(\s*['\"][^'\"]*token[^'\"]*['\"]", re.IGNORECASE)),
    ("sessionStorage-token", re.compile(r"sessionStorage\.setItem\s*\(\s*['\"][^'\"]*token[^'\"]*['\"]", re.IGNORECASE)),
]


def analyze_js(content: str, url: str = "") -> dict:
    from rangers.core.exposure import source_map_refs, webpack_source_urls

    from rangers.core.jsendpoints import extract_endpoints

    urls = sorted(set(URL_RE.findall(content)))
    endpoints = extract_endpoints(content)
    api_paths = [item["path"] for item in endpoints]
    # 保留旧的 route 正则兜底 (有些框架只在 path 字段里写前端路由)
    routes = sorted(set(ROUTE_PATH_RE.findall(content)) - set(api_paths))
    secrets = []
    for label, rx in SECRET_PATTERNS:
        for m in rx.finditer(content):
            value = m.group(1) if m.groups() else m.group(0)
            secrets.append({"kind": label, "value": value[:120], "url": url})
    sinks = [label for label, rx in DOM_SINK_RES if rx.search(content)]
    storage = [label for label, rx in TOKEN_STORAGE_RES if rx.search(content)]
    return {
        "urls": urls, "endpoints": endpoints, "api_paths": api_paths, "routes": routes,
        "secrets": secrets, "dom_sinks": sinks, "token_storage": storage,
        # sourceMap 线索: 只登记引用, 真实是否可取回由 chase() 的 _verify_source_maps 判定
        "source_maps": source_map_refs(content, url),
        "webpack_sources": webpack_source_urls(content),
    }


def _record(repo: StateRepo, ws: Path, url: str, result: dict, node_id: str) -> None:
    p = urlparse(url)
    host = p.hostname.lower()
    # 关键: JS 里写的是 POST，就不能登记成 GET —— 否则计划只给 auth，写接口永远
    # 不会被当成"状态变更"来测 (真实漏测: POST /api/authc/users/{id}/roles)。
    for endpoint in result.get("endpoints") or []:
        path = endpoint["path"]
        method = (endpoint.get("method") or "GET").upper()
        attrs = {"path": path, "discovered_by": "js"}
        if not endpoint.get("method"):
            attrs["method_unknown"] = True      # 方法没写死 → 计划按"可能写"处理
        repo.add_surface_node(f"route:{host}:{method}:{path}", "route", method=method,
                              url=None, attrs=attrs)
    # 前端路由 (pages/*) 与端点分开登记, 统一 GET
    for path in result.get("routes") or []:
        repo.add_surface_node(f"route:{host}:GET:{path}", "route", method="GET", url=None,
                              attrs={"path": path, "discovered_by": "js", "frontend": True})
    for secret in result["secrets"]:
        evidence_dir = ws / "evidence" / "js-secret"
        evidence_dir.mkdir(parents=True, exist_ok=True)
        log = evidence_dir / "secrets.jsonl"
        with log.open("a", encoding="utf-8") as fh:
            import json as _json
            fh.write(_json.dumps({"url": url, "node": node_id, **secret}, ensure_ascii=False) + "\n")
        repo.add_blackboard("secret", f"JS 硬编码敏感信息: {secret['kind']} @ {url}", author="jsanalyze")
    if result["dom_sinks"]:
        repo.add_surface_node(f"jssink:{node_id}", "file-surface", url=url,
                              attrs={"sinks": result["dom_sinks"], "type": "jsSignal"})


def analyze_workspace(repo: StateRepo, ws: Path, *, max_files: int = 60) -> dict:
    """Analyze all JS file nodes (inline + fetched) recorded in surface."""
    analyzed = 0
    findings = {"secrets": 0, "api_paths": 0, "sinks": 0}
    for node in repo.list_surface_nodes(kind="file")[:max_files]:
        attrs_url = node["url"] or ""
        if node["attrs_json"] and '"inline": true' in node["attrs_json"].replace("'", '"'):
            path = ws / attrs_url
            if path.is_file():
                content = path.read_text(encoding="utf-8", errors="replace")
            else:
                continue
        elif attrs_url.startswith("http"):
            continue
        else:
            path = ws / attrs_url if attrs_url else None
            if path and path.is_file():
                content = path.read_text(encoding="utf-8", errors="replace")
            else:
                continue
        result = analyze_js(content, attrs_url)
        _record(repo, ws, attrs_url, result, node["id"])
        save_js(ws, attrs_url, content)
        analyzed += 1
        findings["secrets"] += len(result["secrets"])
        findings["api_paths"] += len(result["api_paths"]) + len(result["routes"])
        findings["sinks"] += len(result["dom_sinks"])
    repo.add_event("js.analyze", {"files": analyzed, **findings})
    return {"files": analyzed, **findings}


def rescan_saved(repo: StateRepo, ws: Path, *, rules: list[dict] | None = None,
                 limit: int = 200) -> dict:
    """对**已落盘的 JS** 重跑全部被动规则（规则更新/新导入规则包后用）。

    不需要重新爬: `evidence/js/` 里就是原文; 按 surface 节点记录的 url 反查流量,
    把命中重新挂到对应请求上, 这样列表右侧的备注会跟着更新。
    """
    directory = Path(ws) / "evidence" / "js"
    if not directory.is_dir():
        return {"files": 0, "hits": 0, "written": 0, "skipped_expensive": 0}
    # local 相对路径 → url（chase 时写入 surface attrs）
    by_local: dict[str, str] = {}
    for node in repo.list_surface_nodes(kind="file"):
        try:
            attrs = json.loads(node["attrs_json"] or "{}")
        except (ValueError, TypeError):
            continue
        if attrs.get("local"):
            by_local[str(attrs["local"])] = node["url"] or ""
    files = hits_total = written_total = skipped_total = 0
    for path in sorted(directory.glob("*.js"))[:limit]:
        try:
            rel = str(path.relative_to(Path(ws)))
        except ValueError:
            continue
        url = by_local.get(rel) or ""
        content = path.read_text(encoding="utf-8", errors="replace")
        traffic_id = None
        if url:
            row = repo.db.execute(
                "SELECT id FROM traffic WHERE url=? ORDER BY id DESC LIMIT 1",
                (url,)).fetchone()
            traffic_id = row["id"] if row else None
        out = scan_saved_js(repo, url, content, traffic_id=traffic_id, rules=rules)
        files += 1
        hits_total += out.get("hits") or 0
        written_total += out.get("written") or 0
        skipped_total += out.get("skipped_expensive") or 0
    repo.add_event("js.rescan", {"files": files, "hits": hits_total,
                                 "written": written_total,
                                 "skipped_expensive": skipped_total})
    return {"files": files, "hits": hits_total, "written": written_total,
            "skipped_expensive": skipped_total}


def _verify_source_maps(repo: StateRepo, ws: Path, cfg: RangersConfig, js_url: str,
                        result: dict, *, guard: ScopeGuard, client: httpx.Client) -> int:
    """取回并校验 sourceMappingURL：只有"真是一份含原始源文件的 sourcemap"才算暴露。

    与被动规则的 Source Map 线索分工: 被动规则只打"有引用"的备注; 这里真的发一次
    GET 并用 `core/exposure.map_evidence` 复核 —— 404/HTML/普通 JSON 都不算，避免
    "注释里写了个死链"被报成源码泄露。
    """
    from rangers.core.exposure import decode_data_uri, map_evidence
    confirmed = 0
    for ref in result.get("source_maps") or []:
        text = None
        if ref.get("inline"):
            text = decode_data_uri(ref["url"])
            traffic_id = None
        else:
            res = send(repo, ws, cfg, "GET", ref["url"], purpose="sourcemap-check",
                       guard=guard, client=client)
            if res.get("blocked") or res.get("error") or res.get("status") != 200:
                continue
            text = res["text"]
            traffic_id = res.get("traffic_id")
        evidence = map_evidence(text or "", url=ref["url"])
        if evidence is None:
            continue
        p = urlparse(ref["url"]) if not ref.get("inline") else None
        node_id = f"file:{p.hostname.lower()}:{p.path}" if p else f"file:inline-sourcemap:{js_url}"
        repo.add_surface_node(node_id, "file", url=ref["url"],
                              attrs={"type": "sourcemap", "of": js_url,
                                     "source_count": evidence["source_count"],
                                     "sensitive_sources": evidence["sensitive_sources"],
                                     "embeds_sources_content": evidence["embeds_sources_content"],
                                     "traffic_id": traffic_id})
        repo.add_blackboard(
            "exposure",
            f"Source Map 暴露: {ref['url']} (原始源文件 {evidence['source_count']} 个, "
            f"敏感 {len(evidence['sensitive_sources'])} 个"
            + (", 内联 sourcesContent" if evidence["embeds_sources_content"] else "") + ")",
            author="jsanalyze")
        repo.add_event("js.sourcemap", {"js": js_url, "map": ref["url"],
                                        "traffic": traffic_id, **evidence})
        confirmed += 1
    return confirmed


def _js_local_name(url: str) -> str:
    """URL → 落盘文件名（保留 host/path 结构，便于在本地按站点翻文件）。"""
    import hashlib
    p = urlparse(url)
    host = re.sub(r"[^A-Za-z0-9._-]", "_", (p.hostname or "unknown").lower())
    name = (p.path or "/").strip("/").replace("/", "__") or "index"
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name)[:120]
    if not name.endswith(".js"):
        name += ".js"
    # 同名不同 query（?v=1 / ?v=2）不能互相覆盖
    digest = hashlib.sha1((url or "").encode("utf-8", "replace")).hexdigest()[:8]
    return f"{host}__{digest}__{name}"


def save_js(ws: Path, url: str, content: str) -> tuple[Path, bool]:
    """把 JS 完整落到 `<ws>/evidence/js/`；返回 (路径, 是否被截断)。

    落盘是"离线可复查"的关键: 之后无论重扫、diff 版本、人工审，都有原始文件。
    """
    directory = Path(ws) / "evidence" / "js"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / _js_local_name(url)
    data = content.encode("utf-8", "replace")
    truncated = len(data) > MAX_SAVED_JS_BYTES
    if truncated:
        data = data[:MAX_SAVED_JS_BYTES]
    path.write_bytes(data)
    return path, truncated


def scan_saved_js(repo: StateRepo, url: str, content: str, *,
                  traffic_id: str | None = None,
                  rules: list[dict] | None = None) -> dict:
    """对落盘的 JS 跑**全部被动规则**（不截断），命中挂到该 JS 的流量上。

    这一步补上了采集路径的缺口: 采集时按 24KB 头 + 8KB 尾截断，只能粗打标；
    落盘后这里对完整内容重扫，中间的密钥/内网地址/接口路径不会漏。
    """
    if not content:
        return {"hits": 0, "written": 0, "skipped": "empty"}
    if len(content.encode("utf-8", "replace")) > MAX_FULL_SCAN_BYTES:
        # 超大打包文件: 379 条正则 × MB 级正文会拖死；交给 jsanalyze 自身正则兜底。
        return {"hits": 0, "written": 0,
                "skipped": f"正文超过 {MAX_FULL_SCAN_BYTES // 1024 // 1024}MB,"
                           f" 仅做 jsanalyze 正则与落盘"}
    from rangers.core import passive
    stats: dict = {}
    hits = passive.scan_text(url, content, rules=rules, stats=stats)
    written = 0
    if traffic_id:
        written = passive.record_hits(repo, traffic_id, hits)
    repo.add_event("js.scan", {"url": url, "traffic": traffic_id,
                               "hits": len(hits), "written": written,
                               "skipped_expensive": stats.get("skipped_expensive", 0)})
    return {"hits": len(hits), "written": written,
            "skipped_expensive": stats.get("skipped_expensive", 0)}


def chase(repo: StateRepo, ws: Path, cfg: RangersConfig, *, max_files: int = 30,
          max_depth: int = 2, guard: ScopeGuard | None = None,
          client: httpx.Client | None = None) -> dict:
    """Fetch JS files referenced by surface routes and analyze them (bounded)."""
    guard = guard or ScopeGuard(repo, cfg.runtime.dangerous_path_regex,
                                              enforce=cfg.runtime.scope_enforce)
    fetched = 0
    source_maps = 0
    saved = 0
    deep_hits = 0
    queue: list[tuple[str, int]] = []
    seen: set[str] = set()
    for node in repo.list_surface_nodes(kind="file"):
        url = node["url"] or ""
        if url.startswith("http"):
            queue.append((url, 0))

    while queue and fetched < max_files:
        url, depth = queue.pop(0)
        if url in seen:
            continue
        seen.add(url)
        res = send(repo, ws, cfg, "GET", url, purpose="js-chase", guard=guard, client=client)
        if res.get("blocked") or res.get("error") or res.get("status") != 200:
            continue
        fetched += 1
        content = res["text"]
        p = urlparse(url)
        node_id = f"file:{p.hostname.lower()}:{p.path}"
        local_path, truncated = save_js(ws, url, content)
        saved += 1
        repo.add_surface_node(node_id, "file", url=url,
                              attrs={"type": "js", "fetched": True,
                                     "local": str(local_path.relative_to(Path(ws))),
                                     "bytes": local_path.stat().st_size,
                                     "truncated": truncated})
        result = analyze_js(content, url)
        _record(repo, ws, url, result, node_id)
        # 全文重扫（不截断）: 采集时只看了头尾, 这里补中间的密钥/内网地址/接口
        deep = scan_saved_js(repo, url, content, traffic_id=res.get("traffic_id"))
        deep_hits += deep.get("hits") or 0
        source_maps += _verify_source_maps(repo, ws, cfg, url, result,
                                           guard=guard, client=client)
        if depth < max_depth:
            for u in result["urls"]:
                if u.lower().endswith(".js") or ".js?" in u:
                    queue.append((u, depth + 1))
    repo.add_event("js.chase", {"fetched": fetched, "source_maps": source_maps,
                                "saved": saved, "deep_hits": deep_hits})
    return {"fetched": fetched, "source_maps": source_maps,
            "saved": saved, "deep_hits": deep_hits}
