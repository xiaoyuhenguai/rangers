from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from rangers.core import dag
from rangers.core.state import StateRepo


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


def _claimed_task(repo: StateRepo):
    """当前正在执行的任务 (status=claimed), 用于按任务聚焦上下文。"""
    for t in repo.list_tasks():
        if t["status"] == "claimed":
            return t
    return None


def _task_focus_nodes(repo: StateRepo, task) -> set[str]:
    """当前任务经 task_plan_link→plan_item 绑定的 node_id 集合 (围绕任务组织上下文的锚点)。"""
    focus: set[str] = set()
    if task is None:
        return focus
    for row in repo.db.execute(
        "SELECT pi.node_id FROM task_plan_link l JOIN plan_item pi ON pi.id=l.item_id "
        "WHERE l.task_id=?", (task["id"],)).fetchall():
        focus.add(row["node_id"])
    return focus


def _ledger_status(repo: StateRepo, node_id: str, vuln_class: str | None = None) -> str:
    rows = repo.list_ledger(node_id, vuln_class)
    if not rows:
        return "untested"
    terminal = {"positive", "negative"}
    for r in reversed(rows):
        if r["result"] in terminal:
            return r["result"]
        if r["result"] in ("suspected", "blocked"):
            return r["result"]
    return "pending"


def _knowledge_block(repo: StateRepo) -> dict:
    """当前角色的知识菜单 + readiness (参考上游实现 把菜单内联进提示词的做法)。

    没有这块, 模型只能凭记忆打 payload —— 本地那份 176KB 独家知识永远读不到。
    """
    try:
        from rangers.core import knowledge as knowledge_mod
    except Exception:
        return {}
    role = knowledge_mod.current_role(repo)
    platform = knowledge_mod.platform_of(repo)
    entries = knowledge_mod.role_knowledge_index(role, platform)
    return {
        "role": role,
        "platform": platform,
        "ready": knowledge_mod.is_role_ready(repo, role, platform),
        "documents": [{"source": e["source"], "title": e["title"],
                       "lines": e["lines"], "sections": e["sections"]} for e in entries],
    }


def _playbooks_block(repo: StateRepo) -> dict:
    """当前角色的 playbook 菜单 (流程模板)。

    与知识菜单互补: 知识回答"原理/payload 是什么", playbook 回答"先做什么、每步要什么证据"。
    资产坏了不静默 —— 在投影里报出来 (playbook 是纪律资产, 缺一条等于少测一类)。
    """
    try:
        from rangers.core import knowledge as knowledge_mod
        from rangers.core import playbooks as playbooks_mod
    except Exception:
        return {}
    role = knowledge_mod.current_role(repo)
    try:
        items = playbooks_mod.match_playbooks(role=role)
    except (ValueError, OSError) as exc:
        return {"role": role, "playbooks": [], "error": str(exc)}
    return {
        "role": role,
        "playbooks": [{"id": p["id"], "name": p.get("name"),
                       "vuln_class": p.get("vuln_class"),
                       "steps": len(p.get("steps") or [])} for p in items],
    }


def _redflags_block(repo: StateRepo) -> dict:
    """反作弊红旗摘要 (无证据/雷同 reason/请求过少/N-A 比例过高)。

    不改判定, 只把可疑工作量显式暴露出来 —— 门禁只认账本, 而账本可以被刷绿。
    """
    try:
        from rangers.core import redflags as redflags_mod
    except Exception:
        return {}
    return redflags_mod.redflag_summary(repo)


def _knowledge_hints_block(technologies: list[dict]) -> list[dict]:
    """按攻击面技术栈命中的知识 (检测到 PHP 就自动装载 PHP 相关技能)。

    与 _knowledge_block (角色菜单) 互补: 菜单是"我这个角色能读什么", 这里是
    "当前技术栈对应哪些攻击方向与可链接攻击" —— 解决"计划靠 LLM 想、容易漏方向"。
    """
    try:
        from rangers.core import knowledge as knowledge_mod
        return knowledge_mod.knowledge_hints(technologies)
    except Exception:
        return []


def _chains_block(repo: StateRepo) -> dict:
    """攻击链提示: 已证实的可链组合 (confirmed) + 近似命中 (hints)。

    已证实的用于收尾关联 (correlation 阶段落库); 近似命中用于**计划阶段提示方向** ——
    现在计划靠 LLM 想, 容易漏掉"先拿 SSRF 再打内网"这类方向。
    """
    try:
        from rangers.graph import guards
    except Exception:
        return {}
    try:
        return {"confirmed": guards.chainable_combinations(repo),
                "hints": guards.chain_hints(repo)}
    except Exception:
        return {}


def _passive_block(repo: StateRepo) -> list[dict]:
    """被动检测的高频备注（Burp 被动插件式线索）—— 只给 top-N, 不淹没投影。"""
    from rangers.core import passive
    try:
        return passive.summary(repo, limit=12)
    except Exception:
        return []


def build_projection(
    repo: StateRepo,
    ws: Path,
    *,
    role: str | None = None,
    route_limit: int = 40,
    param_limit: int = 60,
) -> dict[str, Any]:
    """Deterministic, bounded context projection injected into every agent prompt.

    v2: 围绕「当前认领任务」组织上下文 — 该任务绑定的 plan_item 对应节点
    (及其关联路由/参数) 置顶且不计入截断配额, 其余按上限截断; 渲染保留
    traffic_id 与 ledger 终态, 减少长场景漏测/重复测。
    """
    run = repo.get_run()
    status_by_path = _last_status_by_path(repo)
    task = _claimed_task(repo)
    focus = _task_focus_nodes(repo, task)

    routes = []
    for node in repo.list_surface_nodes(kind="route"):
        attrs = _attrs(node)
        path = attrs.get("path") or node["id"]
        routes.append({
            "id": node["id"],
            "method": node["method"] or "GET",
            "path": path,
            "status": status_by_path.get(path),
            "source": "js" if attrs.get("discovered_by") == "js" else "crawl/import",
            "form": bool(attrs.get("form")),
            "focus": node["id"] in focus,
        })
    routes.sort(key=lambda r: (not r["focus"], r["source"] != "crawl/import", r["path"]))

    params = []
    for node in repo.list_surface_nodes(kind="parameter"):
        attrs = _attrs(node)
        params.append({
            "id": node["id"],
            "name": attrs.get("name") or node["id"].rsplit(":", 1)[-1],
            "in": attrs.get("in") or "query",
            "traffic_id": attrs.get("traffic_id"),
            "parent": attrs.get("parent"),
            "focus": node["id"] in focus,
            "ledger": _ledger_status(repo, node["id"]),
        })
    params.sort(key=lambda p: (not p["focus"], p["id"]))

    technologies = [
        {
            "name": _attrs(n).get("name") or n["id"],
            "version": _attrs(n).get("version"),
            "source": _attrs(n).get("source"),
        }
        for n in repo.list_surface_nodes(kind="technology")
    ]

    findings = [
        {
            "id": f["id"], "title": f["title"], "class": f["vuln_class"],
            "severity": f["severity"], "status": f["status"],
        }
        for f in repo.list_findings()
    ]

    blackboard = [
        {"kind": b["kind"], "content": b["content"], "author": b["author"]}
        for b in repo.list_blackboard(status="active")
    ][:30]

    plan_status: dict[str, int] = {}
    for item in repo.list_plan_items():
        plan_status[item["status"]] = plan_status.get(item["status"], 0) + 1

    return {
        "budget": dict(repo.db.execute("SELECT COUNT(*) AS calls,COALESCE(SUM(COALESCE(actual,reserved)),0) AS tokens FROM model_usage").fetchone()),
        "target": run["target_url"] if run else None,
        "workspace": str(ws),
        "stage": dag.current_stage(repo),
        "current_task": {"id": task["id"], "title": task["title"],
                         "role": task["role"]} if task else None,
        "traffic": {
            "total": repo.count_traffic(),
            "trusted": repo.count_traffic(trusted=True),
            "untrusted": repo.count_traffic(trusted=False),
        },
        "surface": repo.surface_stats(),
        "routes": routes[:route_limit],
        "route_total": len(routes),
        "route_focus_total": sum(1 for r in routes if r["focus"]),
        "params": params[:param_limit],
        "param_total": len(params),
        "param_focus_total": sum(1 for p in params if p["focus"]),
        "technologies": technologies,
        "findings": findings,
        "blackboard": blackboard,
        "coverage": repo.coverage_summary(),
        "plan": plan_status,
        "knowledge": _knowledge_block(repo),
        "knowledge_hints": _knowledge_hints_block(technologies),
        "playbooks": _playbooks_block(repo),
        "redflags": _redflags_block(repo),
        "chains": _chains_block(repo),
        "passive": _passive_block(repo),
        "coverage_weighted": repo.coverage_weighted(),
        "wide_checks": sorted({f"{r['vuln_class']}/{r['technique']}"
                               for r in repo.list_ledger(scope="wide")}),
        "role": role,
    }


def render(proj: dict[str, Any]) -> str:
    """Compact text rendering of a projection for LLM prompts."""
    lines = [
        f"target: {proj.get('target')}",
        f"stage: {proj.get('stage')}",
        f"traffic: {proj['traffic']['total']} (trusted {proj['traffic']['trusted']} / untrusted {proj['traffic']['untrusted']})",
        f"surface: {json.dumps(proj['surface'], ensure_ascii=False)}",
        f"coverage: {json.dumps(proj['coverage'], ensure_ascii=False)}",
    ]
    weighted = proj.get("coverage_weighted") or {}
    if weighted.get("assets"):
        lines.append(f"coverage_weighted: overall={weighted.get('overall', 0):.2f} "
                     f"(加权, tested=1.0 / inapplicable·waived=0.6 / 未闭合=0.0)")
    if proj.get("wide_checks"):
        lines.append(f"deployment-wide 已测 (按 origin 一次, 勿重复): {', '.join(proj['wide_checks'])}")
    flags = proj.get("redflags") or {}
    if flags.get("total"):
        lines.append(f"⚠ 反作弊红旗 {flags['total']} 条 "
                     f"(critical {flags.get('critical', 0)} / warning {flags.get('warning', 0)}):")
        for f in flags.get("flags", []):
            lines.append(f"  [{f['severity']}] {f['code']}: {f['detail'][:160]}")
    cur = proj.get("current_task")
    if cur:
        lines.append(f"current_task: {cur['id']} [{cur['role']}] {cur['title']}")
    if proj.get("plan"):
        lines.append(f"plan: {json.dumps(proj['plan'], ensure_ascii=False)}")
    routes = proj.get("routes") or []
    if routes:
        ft = proj.get("route_focus_total", 0)
        lines.append(f"routes ({proj.get('route_total', len(routes))}, showing {len(routes)}"
                     + (f", {ft} task-focus" if ft else "") + "):")
        for r in routes:
            lines.append(f"  {r['method']} {r['path']} status={r['status']} src={r['source']}"
                         + (" [focus]" if r.get("focus") else "")
                         + (" form" if r.get("form") else ""))
    params = proj.get("params") or []
    if params:
        fp = proj.get("param_focus_total", 0)
        lines.append(f"params ({proj.get('param_total', len(params))}, showing {len(params)}"
                     + (f", {fp} task-focus" if fp else "") + "):")
        for p in params:
            lines.append(f"  {p['name']} (in={p['in']}) ledger={p.get('ledger', '?')}"
                         + (" [focus]" if p.get("focus") else "")
                         + (f" tid={p['traffic_id']}" if p.get("traffic_id") else ""))
    if proj.get("technologies"):
        lines.append("technologies:")
        for t in proj["technologies"]:
            ver = f" {t['version']}" if t["version"] else ""
            lines.append(f"  {t['name']}{ver} [{t.get('source') or '?'}]")
    if proj.get("findings"):
        lines.append("findings:")
        for f in proj["findings"]:
            lines.append(f"  [{f['status']}] {f['id']} {f['title']} ({f['class']})")
    if proj.get("passive"):
        lines.append("被动检测备注 (只读流量, 结论需另行验证):")
        for p in proj["passive"][:10]:
            lines.append(f"  [{p['category']}/{p['severity']}] {p['name']} ×{p['count']}")
    if proj.get("blackboard"):
        lines.append("blackboard (active):")
        for b in proj["blackboard"]:
            lines.append(f"  [{b['kind']}] {b['content'][:120]}")
    chains = proj.get("chains") or {}
    confirmed_chains = chains.get("confirmed") or []
    hints = chains.get("hints") or []
    if confirmed_chains:
        lines.append("已证实的攻击链组合 (correlation 阶段需落库为 attack-path):")
        for c in confirmed_chains:
            lines.append(f"  [{c['rule']}] conf={c.get('confidence', '?')} — {c['impact']}"
                         f" (verify: {'; '.join(c.get('verify_steps', []))[:160]})")
    if hints:
        lines.append("攻击链方向提示 (近似命中, 计划阶段参考):")
        for h in hints:
            lines.append(f"  {h['rule']}: {h['impact']} — 已具备 {', '.join(h.get('have', []))}"
                         f", 还缺 {', '.join(h.get('missing', []))}")
    know = proj.get("knowledge") or {}
    if know.get("documents"):
        state_text = "已加载" if know.get("ready") else "**未准备 (先 knowledge_prepare)**"
        lines.append(f"可用知识 (role={know.get('role')}, {state_text}; "
                     f"用 knowledge_read 三级渐进读取, 勿全量):")
        for doc in know["documents"]:
            lines.append(f"  {doc['source']} — {doc['title']} "
                         f"({doc['lines']} 行, {doc['sections']} 节)")
    hints = proj.get("knowledge_hints") or []
    if hints:
        lines.append("知识命中 (按技术栈自动装载, 计划阶段方向提示):")
        for h in hints:
            lines.append(f"  [{h['matched_tech']}] {h['source']} — {h['when_to_use']}")
            for chain in h.get("chains_with", []):
                lines.append(f"      ↳ 可链 {chain['slug']} ({chain['source']}): {chain['reason']}")
            if h.get("stop_conditions"):
                lines.append(f"      停测条件: {'; '.join(h['stop_conditions'])}")
    plays = proj.get("playbooks") or {}
    if plays.get("error"):
        lines.append(f"playbook 资产有问题 (需修, 否则流程模板不可用): {plays['error']}")
    elif plays.get("playbooks"):
        lines.append(f"可用 playbook (role={plays.get('role')}; 流程模板, "
                     f"用 playbook_read(id) 看步骤与证据判据):")
        for p in plays["playbooks"]:
            lines.append(f"  {p['id']} — {p['name']} [{p['vuln_class']}] ({p['steps']} 步)")
    return "\n".join(lines)
