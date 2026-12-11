from __future__ import annotations

import json
from urllib.parse import urlparse

from rangers.agents.base import Outcome, RunContext
from rangers.agents.domain import attrs_of, make_client, make_guard, origin_of
from rangers.core.scope import ScopeGuard
from rangers.tools.http_client import send

MAX_ROUNDS = 3
MAX_ORPHAN_PROBES = 15
PRIVILEGED_HINTS = ("admin", "manage", "console", "dashboard", "backend", "system")

# 资产类型 -> 确定性联想模板 (有界, fresh-agent 拿到即带方向)
IDEA_TEMPLATES: dict[str, list[str]] = {
    "credential": [
        "用泄露凭证尝试云控制台/代码仓库/对象存储登录 (需独立授权后执行)",
        "检查凭证所属服务的公开 API 只读接口,确认权限边界",
    ],
    "unauth-access": [
        "枚举该未授权路径的管理功能,寻找写操作 (新增/删除/导出)",
        "结合目录扫描探测同前缀的隐藏管理端点",
    ],
    "idor-endpoint": [
        "对 IDOR 参数做批量枚举,评估全量数据暴露面 (需授权与限速)",
        "尝试把 ID 换成管理员/内部账号 ID,测试垂直越权",
    ],
    "sqli-point": [
        "SQL 注入点尝试 UNION 拖库与 os_file 读写 (破坏性,仅授权深度评估)",
        "注入点结合报错回显提取表结构与账号哈希",
    ],
    "xss-point": [
        "反射点构造钓鱼链路,评估会话窃取可行性",
        "DOM sink 结合 hash 路由构造存储型利用",
    ],
    "lfi-point": [
        "LFI 尝试读应用配置/数据库凭证,衔接凭证滥用链",
        "结合日志投毒评估 RCE 升级路径",
    ],
}

CLASS_TO_ASSET: dict[str, str] = {
    "hardcoded-credential": "credential",
    "auth": "unauth-access",
    "unauth-access": "unauth-access",
    "idor": "idor-endpoint",
    "sqli": "sqli-point",
    "xss": "xss-point",
    "lfi": "lfi-point",
}


def extract_assets(repo) -> int:
    """从 reproduced/confirmed findings 提取资产弹药 (幂等)。"""
    existing = {(a["kind"], a["value"]) for a in repo.list_assets()}
    added = 0
    for f in repo.list_findings():
        if f["status"] not in ("reproduced", "confirmed"):
            continue
        kind = CLASS_TO_ASSET.get(f["vuln_class"])
        if kind is None:
            continue
        value = _asset_value(repo, f)
        if not value or (kind, value) in existing:
            continue
        repo.add_asset(kind, value, source_finding=f["id"],
                       note=f["title"][:200])
        existing.add((kind, value))
        added += 1
    return added


def _asset_value(repo, finding) -> str:
    node = repo.get_surface_node(finding["node_id"]) if finding["node_id"] else None
    if node is None:
        return finding["title"][:120]
    attrs = attrs_of(node)
    if finding["vuln_class"] == "hardcoded-credential":
        return attrs.get("value") or finding["title"][:120]
    if node["kind"] == "route":
        return attrs.get("path") or (node["url"] or finding["title"][:120])
    if node["kind"] == "parameter":
        return f"{node['url'] or attrs.get('path', '')}#{attrs.get('name', '')}"
    return finding["title"][:120]


def _orphan_js_routes(repo) -> list:
    """JS 发现的路由且无任何流量 — 自由攻击的确定性锚点。"""
    out = []
    for node in repo.list_surface_nodes(kind="route"):
        if '"discovered_by": "js"' not in (node["attrs_json"] or ""):
            continue
        attrs = attrs_of(node)
        path = attrs.get("path") or ""
        row = repo.db.execute(
            "SELECT COUNT(*) AS n FROM traffic WHERE path=?", (path,)
        ).fetchone()
        if row["n"] == 0:
            out.append(node)
    return out


def _test_assets(ctx: RunContext, guard: ScopeGuard, client) -> dict:
    """资产确定性测试: 每个资产必须达到 tested/blocked 终态。"""
    stats = {"tested": 0, "blocked": 0}
    for asset in ctx.repo.list_assets():
        if asset["status"] in ("tested", "blocked"):
            continue
        status, note, evidence = _test_one_asset(ctx, guard, client, asset)
        ctx.repo.update_asset(asset["id"], status=status, note=note, evidence=evidence)
        stats[status] += 1
    return stats


def _test_one_asset(ctx: RunContext, guard: ScopeGuard, client, asset):
    kind = asset["kind"]
    if kind == "credential":
        # 第三方云 API 可用性验证需独立授权,不在自动流程内执行
        return ("blocked", "第三方服务可用性验证需独立授权,未在自动流程内执行", None)

    value = asset["value"]
    if kind == "unauth-access":
        url = _resolve_url(ctx.repo, value)
        res = send(ctx.repo, ctx.ws, ctx.cfg, "GET", url,
                   purpose="domain testing", guard=guard, client=client)
        if res.get("blocked"):
            return ("blocked", f"探测被拦截: {res.get('reason', '')[:80]}", None)
        if res.get("error"):
            return ("blocked", f"请求失败: {res['error'][:80]}", None)
        ok = (res.get("status") or 0) == 200
        return ("tested" if ok else "blocked",
                f"匿名重探 status={res.get('status')}",
                res.get("evidence_dir"))

    # 其余攻击点类资产: 独立重放已在 verification 完成,登记引用即可
    src = ctx.repo.get_finding(asset["source_finding"] or "") if asset["source_finding"] else None
    if src is not None and src["status"] in ("reproduced", "confirmed"):
        return ("tested", "verification 阶段已独立重放复现", None)
    return ("blocked", "来源发现未达 reproduced,无法引用重放证据", None)


def _resolve_url(repo, value: str) -> str:
    if value.startswith("http"):
        return value
    return origin_of(repo) + (value if value.startswith("/") else "/" + value)


def _explore_round(ctx: RunContext, guard: ScopeGuard, client) -> dict:
    """一轮有界探索: 孤儿 JS 路由探测 + 未测覆盖节点收口 + 联想模板落黑板。"""
    round_result = {"probed": 0, "new_findings": 0, "ideas": 0, "orphans": 0}

    for node in _orphan_js_routes(ctx.repo)[:MAX_ORPHAN_PROBES]:
        attrs = attrs_of(node)
        path = attrs.get("path") or "/"
        url = origin_of(ctx.repo) + path
        res = send(ctx.repo, ctx.ws, ctx.cfg, "GET", url,
                   purpose="domain testing", guard=guard, client=client)
        round_result["orphans"] += 1
        if res.get("blocked") or res.get("error"):
            ctx.repo.set_coverage(node["id"], "untested",
                                  f"自由攻击探测失败: {res.get('reason') or res.get('error')}")
            continue
        round_result["probed"] += 1
        status = res.get("status") or 0
        text = res.get("text") or ""
        if status == 200 and any(h in path.lower() for h in PRIVILEGED_HINTS):
            replay = send(ctx.repo, ctx.ws, ctx.cfg, "GET", url,
                          purpose="domain testing", guard=guard, client=client)
            fid = ctx.repo.add_finding(
                f"自由攻击: JS 路由 {path} 未授权访问", "unauth-access",
                severity="medium", node_id=node["id"], role="free-attack-agent",
                evidence=[
                    {"kind": "exchange", "label": "orphan-probe", "url": res.get("url"),
                     "status": res.get("status"), "evidence_dir": res.get("evidence_dir")},
                    {"kind": "exchange", "label": "orphan-replay", "url": replay.get("url"),
                     "status": replay.get("status"), "evidence_dir": replay.get("evidence_dir")},
                    {"kind": "comparison",
                     "baseline": {"expect": "401/403/404"},
                     "probe": {"status": status, "path": path},
                     "verdict": f"JS 孤儿路由 {path} 匿名 200"},
                ],
                detail=f"自由攻击轮发现: JS 引用路由 {path} 无需认证即可访问"
                       f"(status={status}),响应 {len(text)} 字节",
            )
            if fid:
                round_result["new_findings"] += 1
                ctx.repo.set_coverage(node["id"], "tested",
                                      f"自由攻击发现 unauth-access (finding {fid})")
                continue
        ctx.repo.set_coverage(node["id"], "tested",
                              f"自由攻击探测 status={status}")

    for asset in ctx.repo.list_assets():
        for idea in IDEA_TEMPLATES.get(asset["kind"], [])[:2]:
            ctx.repo.add_blackboard("idea", f"[{asset['kind']}] {idea} — 锚点: {asset['value'][:80]}",
                                    author="free-attack-agent")
            round_result["ideas"] += 1

    return round_result


def run_freeattack(ctx: RunContext) -> Outcome:
    """freeattack-001: 资产弹药 + 有界探索循环,直到穷尽。"""
    guard = make_guard(ctx)
    client = make_client(ctx.cfg)
    extracted = extract_assets(ctx.repo)
    total_rounds = 0
    last_round: dict = {}
    try:
        for _ in range(MAX_ROUNDS):
            total_rounds += 1
            last_round = _explore_round(ctx, guard, client)
            asset_stats = _test_assets(ctx, guard, client)
            ctx.event("freeattack.round", {
                "round": total_rounds, **last_round, "assets": asset_stats,
            })
            if last_round["new_findings"] == 0:
                break
    finally:
        client.close()

    assets = ctx.repo.list_assets()
    terminal = sum(1 for a in assets if a["status"] in ("tested", "blocked"))
    if ctx.llm is not None and assets:
        _llm_associate(ctx, assets)

    created = []
    from rangers.core.dag import CLASS_TO_ROLE
    from rangers.tools.payloadgen import mandatory_techniques
    for asset in assets:
        finding = ctx.repo.get_finding(asset["source_finding"]) if asset["source_finding"] else None
        if finding is None or not finding["node_id"]:
            continue
        role = CLASS_TO_ROLE.get(finding["vuln_class"])
        if role is None:
            continue
        item_id = "free-followup-" + asset["id"]
        # 用该类的**强制技术清单**做 followup 深度。不要写占位技术 (如
        # "independent-followup"): completion 要求清单里每项都有 positive/negative,
        # 而没有任何执行器会记录那个占位名 —— 该项会永远无法闭合。
        depth = mandatory_techniques(finding["vuln_class"])
        if ctx.repo.add_plan_item(item_id, finding["node_id"], finding["vuln_class"], depth=depth):
            task_id = "test-" + item_id
            idea = (IDEA_TEMPLATES.get(asset["kind"]) or ["independent follow-up"])[0]
            ctx.repo.add_task(task_id, "domain", role,
                              f"Follow-up on {asset['kind']}: {idea[:120]} "
                              f"[anchor {asset['value'][:60]}]",
                              capability=role.removesuffix("-agent"))
            ctx.repo.db.execute("INSERT OR IGNORE INTO task_plan_link VALUES (?,?)", (task_id, item_id))
            ctx.repo.db.commit()
            created.append(task_id)
    if created:
        for task_id in ("completeness-001", "verification-001", "correlation-001", "report-001"):
            if ctx.repo.get_task(task_id):
                ctx.repo.reopen_task(task_id)
        return Outcome("rework", "New asset directions require executable follow-up tests", {"tasks": created, "rounds": total_rounds})
    from rangers.graph.guards import completeness_gaps
    # 资产的终态是 {tested, blocked} (与 freeattack_gate 同口径): credential 类资产
    # "第三方可用性验证需独立授权"是合法的 blocked, 不是未测试。
    unfinished_assets = [a["id"] for a in assets if a["status"] not in ("tested", "blocked")]
    if completeness_gaps(ctx.repo) or unfinished_assets:
        return Outcome("blocked", "Unresolved plan items or assets remain; exploration is not exhausted",
                       {"rounds": total_rounds, "unfinished_assets": unfinished_assets})

    return Outcome(
        "done",
        f"自由攻击: 提取资产 {extracted} 个 (终态 {terminal}/{len(assets)}),"
        f"迭代 {total_rounds} 轮 (孤儿探测 {last_round.get('orphans', 0)},"
        f"新发现 {last_round.get('new_findings', 0)},联想 {last_round.get('ideas', 0)})",
        {"assets": len(assets), "rounds": total_rounds, **last_round},
    )


def _llm_associate(ctx: RunContext, assets) -> None:
    """Optional LLM free-association: 18 模板方向由资产类型内联,产出落黑板。"""
    from rangers.graph.prompts import system_prompt

    arsenal = "\n".join(f"- [{a['kind']}] {a['value'][:80]} ({a['status']})" for a in assets[:30])
    try:
        text = ctx.llm.invoke(
            system_prompt("free-attack-agent"),
            "资产弹药库如下。请自由联想 3-5 个新的攻击方向 (每条一句话,含前置条件),"
            "返回 JSON 数组 [\"...\"]:\n" + arsenal,
        )
        import json as _json
        ideas = _json.loads(text[text.index("["):text.rindex("]") + 1])
        for idea in ideas if isinstance(ideas, list) else []:
            if isinstance(idea, str) and idea.strip():
                ctx.repo.add_blackboard("idea", f"[llm] {idea.strip()[:300]}",
                                        author="free-attack-agent")
    except Exception as exc:
        ctx.event("freeattack.llm-failed", {"error": repr(exc)})
