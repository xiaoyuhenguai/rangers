from __future__ import annotations

import json

from rangers.agents.base import Outcome, RunContext
from rangers.core.scope import ScopeGuard
from rangers.tools import crawler as crawler_mod
from rangers.tools import fingerprint as fingerprint_mod
from rangers.tools import jsanalyze as js_mod
from rangers.tools import mcp_adapter as browser_mcp
from rangers.tools.cve import CveDb, find_vulnify_db


def run_surface(ctx: RunContext) -> Outcome:
    """surface-001: 基线流量 + JS 分析 + 指纹。"""
    run = ctx.repo.get_run()
    if run is None:
        return Outcome("skipped", "无 run 记录")
    target = run["target_url"]
    guard = ScopeGuard(ctx.repo, ctx.cfg.runtime.dangerous_path_regex,
                   enforce=ctx.cfg.runtime.scope_enforce)

    crawled = 0
    if ctx.repo.count_traffic() == 0:
        sitemaps = crawler_mod.fetch_robots_sitemaps(ctx.repo, ctx.ws, ctx.cfg, target, guard=guard)
        seeds = [target]
        for sm in sitemaps[:3]:
            seeds += crawler_mod.fetch_sitemap(ctx.repo, ctx.ws, ctx.cfg, sm, guard=guard)
        result = crawler_mod.crawl(ctx.repo, ctx.ws, ctx.cfg, seeds[0], max_pages=30,
                                   max_depth=3, guard=guard)
        for extra in seeds[1:]:
            if result.visited >= 30:
                break
            r2 = crawler_mod.crawl(ctx.repo, ctx.ws, ctx.cfg, extra,
                                   max_pages=30 - result.visited, max_depth=1, guard=guard)
            result.visited += r2.visited
            result.new_nodes += r2.new_nodes
            result.forms += r2.forms
        crawled = result.visited
        ctx.event("surface.crawl", {"visited": result.visited, "blocked": result.blocked,
                                    "errors": result.errors, "new_nodes": result.new_nodes,
                                    "forms": result.forms})
    else:
        ctx.event("surface.crawl-skipped", {"existing_traffic": ctx.repo.count_traffic()})

    if ctx.repo.count_traffic() == 0:
        return Outcome("skipped", "爬取后仍无任何流量 — 目标不可达或全部被拦截")

    browser_stats = browser_mcp.collect(ctx.repo, ctx.ws, ctx.cfg, target, guard=guard)
    ctx.event("surface.browser-mcp", browser_stats)

    js_chase = js_mod.chase(ctx.repo, ctx.ws, ctx.cfg, max_files=30, guard=guard)
    js_result = js_mod.analyze_workspace(ctx.repo, ctx.ws, max_files=60)
    techs = fingerprint_mod.analyze(ctx.repo, ctx.ws)

    js_routes = sum(1 for n in ctx.repo.list_surface_nodes(kind="route")
                    if '"discovered_by": "js"' in (n["attrs_json"] or ""))
    secrets = sum(1 for b in ctx.repo.list_blackboard() if b["kind"] == "secret")
    sinks = len(ctx.repo.list_surface_nodes(kind="file-surface"))
    return Outcome("done", (
        f"基线流量 {ctx.repo.count_traffic()} 条 (本次爬取 {crawled} 页);"
        f"JS 信号: api 路由 {js_routes} / 密钥 {secrets} / DOM sink {sinks}"
        f" (chase {js_chase['fetched']}, inline {js_result['files']});"
        f"指纹 {len(techs)} 项技术"
    ), {"crawled": crawled, "js_routes": js_routes, "secrets": secrets,
        "sinks": sinks, "technologies": len(techs)})


def run_cve(ctx: RunContext) -> Outcome:
    """cve-001: technology 节点 × CVE 情报 (本地快照优先, 无则联网 CIRCL/NVD)。"""
    db = CveDb()   # 本地库缺失时自动走联网后端 + 本地缓存
    mode = getattr(db, "mode", "online")
    try:
        hits: list[dict] = []
        seen: set[str] = set()
        for node in ctx.repo.list_surface_nodes(kind="technology"):
            attrs = json.loads(node["attrs_json"] or "{}")
            name = attrs.get("name")
            if not name:
                continue
            for h in db.analyze_product(name, attrs.get("version"), limit=10):
                if h.cve_id in seen:
                    continue
                seen.add(h.cve_id)
                hits.append({
                    "cve_id": h.cve_id, "severity": h.severity, "score": h.score,
                    "summary": (h.summary or "")[:300], "public_poc": bool(h.public_poc),
                    "product": name, "version": attrs.get("version"),
                })
    finally:
        db.close()

    ctx.repo.add_event("cve.hits", {"hits": hits[:200], "total": len(hits), "backend": mode})
    poc_hits = [h for h in hits if h["public_poc"]]
    for h in poc_hits[:20]:
        ctx.repo.add_blackboard(
            "cve", f"CVE {h['cve_id']} [{h['severity']}] {h['product']} {h['version'] or ''} "
                   f"— 有公开 PoC,优先验证", author="cve-agent",
        )
    tech_count = len(ctx.repo.list_surface_nodes(kind="technology"))
    if not hits and tech_count == 0:
        return Outcome("done", "无 technology 节点 — 无需 CVE 分析", {"hits": 0, "backend": mode})
    if not hits and mode == "online":
        return Outcome("done",
                       f"联网 CVE 查询无命中 (或网络不可达) — 指纹 {tech_count} 项均无公开 CVE",
                       {"hits": 0, "backend": mode, "note": "可稍后重试/检查出网"})
    return Outcome("done", f"指纹 × CVE 命中 {len(hits)} 个,其中 {len(poc_hits)} 个有公开 PoC"
                           f" (后端: {'本地快照' if mode == 'local' else '联网'})",
                   {"hits": len(hits), "poc": len(poc_hits), "backend": mode})
