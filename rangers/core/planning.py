"""攻击计划项的共享读写 (workflow 工具与决策规划 Agent 共用)。

放在 core 层是为了让"确定性 workflow"和"决策 planner Agent"走同一条纪律:
- plan_add 只能添加有执行器、且声明适用面匹配的漏洞类;
- 新计划项会自动建 domain 任务并 reopen 下游闭环任务;
- plan_update 不允许用普通状态绕过"不适用"的证据要求。
"""
from __future__ import annotations

import json

from rangers.core import dag
from rangers.core.completion import complete, item_result

PLAN_STATUSES = ("pending", "tested", "inapplicable", "waived")


def list_plans(repo, status: str | None = None) -> dict:
    if status is not None and status not in PLAN_STATUSES:
        return {"error": f"status 必须是 {PLAN_STATUSES}"}
    rows = repo.list_plan_items(status=status)
    out = [{"id": r["id"], "node": r["node_id"], "class": r["vuln_class"],
            "status": r["status"], "note": (r["note"] or "")[:100]} for r in rows]
    return {"count": len(rows), "items": out[:80]}


def add_plan(repo, node_id: str, vuln_class: str,
             item_id: str | None = None, techniques: list[str] | None = None) -> dict:
    """把(含走查/导入新发现的)节点加入测试计划。item_id/techniques 可省略自动生成。"""
    node = repo.get_surface_node(node_id)
    if node is None:
        return {"error": f"节点 {node_id} 不存在 — 用 list_surface(kind=route/parameter) 取存在的节点 id"}
    role = dag.CLASS_TO_ROLE.get(vuln_class)
    if role is None:
        return {"blocked": True, "reason": "No execution capability for this vulnerability class"}
    from rangers.core import detections
    mismatch = detections.applicable(vuln_class, node)
    if mismatch:
        return {"blocked": True, "reason": f"不适用: {mismatch}",
                "hint": "该类在 references/detections/*.toml 里声明了适用面; "
                        "换一个匹配的攻击点, 或先确认声明是否过期"}
    item_id = item_id or f"{node_id}#{vuln_class}"
    if not techniques:
        try:
            from rangers.tools.payloadgen import mandatory_techniques
            techniques = mandatory_techniques(vuln_class)
        except Exception:
            techniques = []
    if not techniques:
        return {"error": "该漏洞类没有可生成的技术阶梯, 请显式传 techniques"}
    added = repo.add_plan_item(item_id, node_id, vuln_class, depth=techniques)
    if added:
        repo.add_task("plan-test-" + item_id, "domain", role,
                      "Test plan item " + item_id,
                      capability=role.removesuffix("-agent"))
        repo.db.execute("INSERT OR IGNORE INTO task_plan_link VALUES (?,?)",
                        ("plan-test-" + item_id, item_id))
        repo.db.commit()
        for task_id in ("completeness-001", "verification-001", "correlation-001",
                        "freeattack-001", "report-001"):
            task = repo.get_task(task_id)
            if task and task["status"] in dag.TERMINAL_TASK_STATUS:
                repo.reopen_task(task_id)
        repo.add_event("plan.added", {"item": item_id, "node": node_id, "class": vuln_class})
    return {"ok": True, "item_id": item_id, "duplicate": not added,
            "next_stage": dag.current_stage(repo)}


def update_plan(repo, item_id: str, status: str, note: str | None = None) -> dict:
    if status in ("inapplicable", "waived"):
        return {"error": "声明'整个攻击点不适用'或豁免必须走专门入口",
                "hint": "不适用 → applicability_declare(item_id, reason, evidence) "
                        "(需可核查证据引用); 用户豁免 → 由用户执行 rangers waive"}
    if status not in PLAN_STATUSES:
        return {"error": f"status 必须是 {PLAN_STATUSES}"}
    if not repo.update_plan_item(item_id, status=status, note=note):
        return {"error": f"plan 项 {item_id} 不存在"}
    item = repo.get_plan_item(item_id)
    result = item_result(repo, item)
    return {"ok": True, "item_status": result["status"], "reason": result["reason"],
            "hint": ("该项已闭合" if complete(result) else
                     "该项**仍未闭合** — 按上面的 reason 补齐台账/证据; "
                     "确实整体不适用就用 applicability_declare, 测不动就保持 blocked "
                     "并向用户说明缺什么")}


def _attrs(node) -> dict:
    try:
        return json.loads(node["attrs_json"] or "{}")
    except (json.JSONDecodeError, TypeError, KeyError):
        return {}


def plan_context(repo) -> dict:
    """决策规划 Agent 的只读上下文: 阶段/计划/发现/未覆盖的攻击面候选。"""
    from rangers.core import plan as plan_rules

    plans = repo.list_plan_items()
    planned = {(p["node_id"], p["vuln_class"]) for p in plans}
    by_status: dict[str, int] = {}
    for p in plans:
        by_status[p["status"]] = by_status.get(p["status"], 0) + 1

    candidates: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for node in repo.list_surface_nodes(kind="route"):
        items = plan_rules.derive_route_items(node["id"], node["method"])
        for node_id, vuln_class in plan_rules.filter_executable(items):
            key = (node_id, vuln_class)
            if key in planned or key in seen:
                continue
            seen.add(key)
            candidates.append({"node_id": node_id, "vuln_class": vuln_class})
    for node in repo.list_surface_nodes(kind="parameter"):
        name = (_attrs(node).get("name") or "").lower()
        if not name:
            continue
        for node_id, vuln_class in plan_rules.filter_executable(
                plan_rules.derive_param_items(node["id"], name)):
            key = (node_id, vuln_class)
            if key in planned or key in seen:
                continue
            seen.add(key)
            candidates.append({"node_id": node_id, "vuln_class": vuln_class})

    findings = [dict(f) for f in repo.list_findings()]
    return {
        "stage": dag.current_stage(repo),
        "plan_counts": by_status,
        "plan_total": len(plans),
        "findings": {
            "total": len(findings),
            "pending": sum(1 for f in findings if f.get("status") == "candidate"),
            "recent": [{"id": f["id"], "title": (f.get("title") or "")[:120],
                        "class": f.get("vuln_class"), "severity": f.get("severity"),
                        "status": f.get("status")} for f in findings[-10:]],
        },
        "surface": {"counts": repo.surface_stats(), "total": len(repo.list_surface_nodes())},
        "coverage": repo.coverage_summary(),
        "untested_candidates": candidates[:60],
        "candidate_total": len(candidates),
    }


# ---- 计划审计: 找出"没必要/重复/放错地方"的计划项 -------------------------------
#
# 计划阶段是按 route×class 批量铺的, 必然掺进一批没意义的组合 (静态资源上测 SQLi、
# GET 接口上测上传、同一 URL 的重复节点各铺一遍)。这里用确定性规则先筛出来 ——
# 可复核、零模型成本; 决策 Agent 只负责复核与调用 plan_drop, 不靠它"凭感觉删"。

STATIC_SUFFIXES = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg",
                   ".woff", ".woff2", ".ttf", ".map", ".webp", ".mp4")
METHOD_ONLY_POST = {"upload"}          # 上传类只对写请求有意义
URLISH_PARAM = ("url", "uri", "link", "src", "dest", "target", "next", "redirect",
                "callback", "webhook", "host", "domain", "site", "proxy", "fetch")
IDISH_PARAM = ("id", "uid", "userid", "user_id", "no", "code", "key", "token", "sn")


def audit_plans(repo, *, limit: int = 300) -> dict:
    """确定性审计: 返回可疑计划项及规则/理由 (只读, 不删任何东西)。"""
    import json as _json
    from urllib.parse import urlsplit

    nodes = {row["id"]: row for row in repo.list_surface_nodes()}
    seen: set[tuple] = set()
    suspicious: list[dict] = []
    for item in repo.list_plan_items(status="pending"):
        node = nodes.get(item["node_id"])
        if node is None:
            continue
        try:
            attrs = _json.loads(node["attrs_json"] or "{}")
        except (TypeError, ValueError):
            attrs = {}
        path = str(attrs.get("path") or (urlsplit(node["url"] or "").path if node["url"] else ""))
        method = str(attrs.get("method") or node["method"] or "GET").upper()
        name = str(attrs.get("name") or "").lower()
        vc = str(item["vuln_class"]).lower()
        reasons: list[str] = []

        low_path = path.lower().split("?")[0]
        if low_path.endswith(STATIC_SUFFIXES):
            reasons.append("静态资源(js/css/图片/字体)上没有可执行的注入/越权面")
        if vc in METHOD_ONLY_POST and method in ("GET", "HEAD"):
            reasons.append(f"{vc} 需要写请求, 当前是 {method}")
        if vc == "csrf" and method in ("GET", "HEAD"):
            reasons.append("CSRF 只对状态变更请求有意义")
        if vc == "ssrf" and name and not any(tag in name for tag in URLISH_PARAM):
            reasons.append(f"参数 {name!r} 不像 URL 取址类, SSRF 命中概率低")
        if vc in ("idor", "auth") and name and any(tag == name for tag in ("page", "size", "limit", "offset")):
            reasons.append(f"参数 {name!r} 是分页参数, 不承载对象身份")

        key = (method, low_path, vc)
        if key in seen:
            reasons.append("同一 URL×漏洞类的重复计划项(不同节点 id)")
        else:
            seen.add(key)

        if reasons:
            suspicious.append({"item_id": item["id"], "node_id": item["node_id"],
                               "vuln_class": item["vuln_class"], "method": method,
                               "path": path[:160], "reasons": reasons})
        if len(suspicious) >= max(1, min(int(limit or 300), 1000)):
            break
    return {"total_pending": len(repo.list_plan_items(status="pending")),
            "suspicious": suspicious, "count": len(suspicious),
            "hint": "复核后调用 plan_drop(item_ids, reason) 标记为 inapplicable(可追溯, 不删记录)"}


def drop_plans(repo, item_ids: list[str], reason: str, *, limit: int = 50) -> dict:
    """把审计确认无意义的计划项标记 inapplicable; 只动 pending, 不碰已测/已豁免。"""
    reason = str(reason or "").strip()[:200]
    if not reason:
        return {"ok": False, "error": "必须写明移除理由 (会写进 note, 审计可查)"}
    dropped, skipped = [], []
    for item_id in list(item_ids or [])[:limit]:
        item = repo.get_plan_item(str(item_id))
        if item is None or item["status"] != "pending":
            skipped.append(str(item_id))
            continue
        repo.update_plan_item(item["id"], status="inapplicable", note=f"计划审计: {reason}")
        dropped.append(item["id"])
    if dropped:
        repo.add_event("plan.audited", {"dropped": dropped, "reason": reason})
    return {"ok": True, "dropped": dropped, "skipped": skipped, "reason": reason}


def pending_for_role(repo, role: str, limit: int = 12) -> list[dict]:
    """该角色还没测的计划项 —— 派活时塞进 task_next, 免得 agent "忘了要测什么"。"""
    import json

    from rangers.core import dag

    out: list[dict] = []
    for item in repo.list_plan_items():
        if str(item["status"] or "pending") in ("tested", "done", "skipped"):
            continue
        if dag.CLASS_TO_ROLE.get(item["vuln_class"]) != role:
            continue
        out.append({"plan_item": item["id"], "class": item["vuln_class"],
                    "node": item["node_id"],
                    "depth": json.loads(item["depth_json"] or "[]")})
        if len(out) >= limit:
            break
    return out
