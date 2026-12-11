from __future__ import annotations

import json
from pathlib import Path

from rangers.core.state import StateRepo

API_HINTS = ("/api/", "/v1/", "/v2/", "/v3/", "/graphql", "/rest/", "/service", "/gw/", "/gateway/")
ADMIN_HINTS = ("admin", "manage", "login", "console", "dashboard", "backend", "system", "user", "member")


def _attrs(node) -> dict:
    try:
        return json.loads(node["attrs_json"] or "{}")
    except (json.JSONDecodeError, TypeError):
        return {}


def _last_status_by_path(repo: StateRepo) -> dict[str, int | None]:
    status: dict[str, int | None] = {}
    for row in repo.db.execute(
        "SELECT path, status FROM traffic ORDER BY created_at"
    ).fetchall():
        status[row["path"]] = row["status"]
    return status


def _table(headers: list[str], rows: list[list]) -> list[str]:
    if not rows:
        return ["(无)"]
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    for row in rows:
        out.append("| " + " | ".join(str(c) if c is not None else "-" for c in row) + " |")
    return out


def _cve_hits(repo: StateRepo) -> list[dict]:
    rows = repo.db.execute(
        "SELECT payload_json FROM event WHERE kind='cve.hits' ORDER BY created_at"
    ).fetchall()
    hits: list[dict] = []
    seen: set[str] = set()
    for row in rows:
        try:
            payload = json.loads(row["payload_json"])
        except json.JSONDecodeError:
            continue
        for h in payload.get("hits", []):
            if h.get("cve_id") not in seen:
                seen.add(h.get("cve_id"))
                hits.append(h)
    return hits


def testing_directions(repo: StateRepo, routes: list[dict], params: list[dict],
                       cve_hits: list[dict], secrets: list[dict], js_orphans: list[str]) -> list[str]:
    """Deterministic prioritized testing directions."""
    directions: list[str] = []
    if params:
        id_like = [p for p in params if p["name"].lower() in
                   ("id", "uid", "userid", "orderid", "order_id", "docid", "pid", "cid") or
                   p["name"].lower().endswith("id")]
        directions.append(
            f"参数攻击面: {len(params)} 个参数节点 → injection-agent 走注入深度阶梯 (sqli/xss),"
            f"auth-agent 查越权;其中 id 类 {len(id_like)} 个是 IDOR 重点")
    post_routes = [r for r in routes if r["method"] != "GET"]
    if post_routes:
        directions.append(
            f"非 GET 路由 {len(post_routes)} 个 (表单/接口) → auth-agent 认证与匿名访问检查,"
            f"business-agent 业务逻辑 (重复提交/负数金额)")
    if js_orphans:
        directions.append(
            f"JS 发现但无流量的路由 {len(js_orphans)} 个 (orphan) → 先逐一探测确认存在性,"
            f"再进入常规测试;报告不得声称 JS 渲染面已验证")
    if secrets:
        kinds = sorted({s.get("kind", "?") for s in secrets})
        directions.append(
            f"硬编码敏感信息 {len(secrets)} 条 ({', '.join(kinds[:6])}) → poc-agent 优先验证可用性,"
            f"验证通过即 finding (hardcoded-credential)")
    poc_hits = [h for h in cve_hits if h.get("public_poc")]
    if poc_hits:
        directions.append(
            f"CVE 命中且有公开 PoC {len(poc_hits)} 个 → poc-agent 检索适配验证;"
            f"无 PoC 的命中结合版本差异判断可利用性")
    admin_routes = [r for r in routes if any(h in r["path"].lower() for h in ADMIN_HINTS)]
    if admin_routes:
        directions.append(
            f"管理/登录类路径 {len(admin_routes)} 个 → auth-agent 未授权访问 + 默认凭证检查")
    sink_rows = repo.list_surface_nodes(kind="file-surface")
    if sink_rows:
        directions.append(f"DOM sink 信号 {len(sink_rows)} 处 → injection-agent XSS 深度测试 (含 DOM 型)")
    if not directions:
        directions.append("基线流量与指纹已收集,无显式高风险信号 → 进入 plan 生成,按攻击计划逐点执行")
    return directions


def generate(repo: StateRepo, ws: Path) -> Path:
    run = repo.get_run()
    status_by_path = _last_status_by_path(repo)

    routes = []
    for node in repo.list_surface_nodes(kind="route"):
        attrs = _attrs(node)
        path = attrs.get("path") or "/"
        routes.append({
            "id": node["id"],
            "method": node["method"] or "GET",
            "path": path,
            "status": status_by_path.get(path),
            "source": "js" if attrs.get("discovered_by") == "js" else "crawl/import",
            "form": bool(attrs.get("form")),
        })
    routes.sort(key=lambda r: r["path"])

    params = []
    for node in repo.list_surface_nodes(kind="parameter"):
        attrs = _attrs(node)
        params.append({
            "id": node["id"],
            "name": attrs.get("name") or node["id"].rsplit(":", 1)[-1],
            "in": attrs.get("in") or "query",
            "route": node["id"].rsplit(":", 2)[0].replace("param:", "route:") if ":GET:" in node["id"] or ":POST:" in node["id"] else "",
        })

    technologies = []
    for node in repo.list_surface_nodes(kind="technology"):
        attrs = _attrs(node)
        technologies.append({
            "name": attrs.get("name") or node["id"],
            "version": attrs.get("version"),
            "source": attrs.get("source"),
            "confidence": attrs.get("confidence"),
        })

    secrets = []
    secret_log = ws / "evidence" / "js-secret" / "secrets.jsonl"
    if secret_log.is_file():
        for line in secret_log.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                secrets.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    if not secrets:
        for b in repo.list_blackboard(status="active"):
            if b["kind"] == "secret":
                secrets.append({"kind": "secret", "value": b["content"], "url": ""})

    cve_hits = _cve_hits(repo)
    js_orphans = sorted({r["path"] for r in routes if r["source"] == "js" and r["status"] is None})
    js_analyze = repo.db.execute(
        "SELECT payload_json FROM event WHERE kind='js.analyze' ORDER BY id DESC LIMIT 1"
    ).fetchone()

    lines: list[str] = []
    lines.append("# Recon Summary")
    lines.append("")
    lines.append(f"- target: {run['target_url'] if run else '(unknown)'}")
    lines.append(f"- workspace: {ws}")
    lines.append(f"- traffic: {repo.count_traffic()} (trusted {repo.count_traffic(trusted=True)} / "
                 f"untrusted {repo.count_traffic(trusted=False)})")
    lines.append(f"- surface: {json.dumps(repo.surface_stats(), ensure_ascii=False)}")
    if js_analyze:
        try:
            lines.append(f"- js analyze: {js_analyze['payload_json']}")
        except (json.JSONDecodeError, TypeError):
            pass
    lines.append("")

    lines.append("## 目录与路由")
    pages = [r for r in routes if not any(h in r["path"].lower() for h in API_HINTS)]
    lines += _table(
        ["method", "path", "status", "source", "form"],
        [[r["method"], r["path"], r["status"], r["source"], "Y" if r["form"] else ""] for r in pages],
    )
    lines.append("")

    lines.append("## API 端点 (JS/路径信号)")
    apis = [r for r in routes if any(h in r["path"].lower() for h in API_HINTS)]
    lines += _table(
        ["method", "path", "status", "source"],
        [[r["method"], r["path"], r["status"], r["source"]] for r in apis],
    )
    lines.append("")

    lines.append("## 参数攻击点")
    lines += _table(
        ["param", "in", "route"],
        [[p["name"], p["in"], p["route"]] for p in params],
    )
    lines.append("")

    lines.append("## 技术指纹")
    lines += _table(
        ["name", "version", "source", "confidence"],
        [[t["name"], t["version"], t["source"], t["confidence"]] for t in technologies],
    )
    lines.append("")

    lines.append("## CVE 命中")
    lines += _table(
        ["cve", "severity", "score", "poc", "product"],
        [[h.get("cve_id"), h.get("severity"), h.get("score"),
          "Y" if h.get("public_poc") else "", h.get("product")] for h in cve_hits],
    )
    lines.append("")

    lines.append("## 敏感信息")
    lines += _table(
        ["kind", "value", "url"],
        [[s.get("kind"), str(s.get("value", ""))[:80], s.get("url", "")] for s in secrets],
    )
    lines.append("")

    lines.append("## 测试方向 (优先级)")
    for i, d in enumerate(testing_directions(repo, routes, params, cve_hits, secrets, js_orphans), 1):
        lines.append(f"{i}. {d}")
    lines.append("")

    lines.append("## 覆盖统计")
    lines.append(f"`{json.dumps(repo.coverage_summary(), ensure_ascii=False)}`")
    lines.append("")

    lines.append("## 剩余风险声明")
    browser_collect = repo.db.execute(
        "SELECT payload_json FROM event WHERE kind='browser.mcp.collect' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if browser_collect:
        lines.append("- 浏览器 MCP 已补充采集 (JS 渲染面已验证到交互深度上限)。")
    else:
        lines.append("- 浏览器 MCP 未启用 — **JS 渲染面未验证**,报告不得声称覆盖;"
                     "这是残余风险,不是可跳过的检查项。")
    lines.append("- 本摘要基于已采集流量与静态信号;未链接端点可能未被发现 (概率性残留)。")
    lines.append("- untrusted 流量 (导入) 仅作为候选攻击面,以 trusted 探测复核为准。")
    lines.append("")

    reports = ws / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    out = reports / "recon-summary.md"
    out.write_text("\n".join(lines), encoding="utf-8")
    repo.add_event("recon.summary", {"path": str(out.relative_to(ws)),
                                     "routes": len(routes), "params": len(params),
                                     "technologies": len(technologies), "cve_hits": len(cve_hits),
                                     "secrets": len(secrets)})
    return out
