from __future__ import annotations

import json

from rangers.agents.base import Outcome, RunContext
from rangers.core.completion import item_result
from rangers.core.dag import CLASS_TO_ROLE
from rangers.core.state import utcnow
from rangers.graph.guards import RETEST_TASK_PREFIX, completeness_gaps


def _unresolved(repo, item) -> list[str]:
    """这条 plan 项还缺哪些技术的终态判定 (error/blocked/suspected)。

    写进复测任务标题: 复测 agent 只看得到标题和 plan 项, 不说清技术名,
    它就会按自己的理解重测别的技术 —— 缺口原地不动, 来回空转。
    """
    rows = repo.list_ledger(item["node_id"], item["vuln_class"])
    latest = {(r["param"], r["technique"]): r for r in rows}
    return [r["technique"] + (f"@{r['param']}" if r["param"] else "")
            for r in latest.values() if r["result"] in ("error", "blocked", "suspected")]


def run_completeness(ctx: RunContext) -> Outcome:
    gaps = completeness_gaps(ctx.repo)
    if not gaps:
        return Outcome("done", "Plan and ledger complete")
    signature = [{"item": i["id"], **item_result(ctx.repo, i)} for i in gaps]
    previous = ctx.repo.list_events(limit=1, kind="completeness.progress")
    last = json.loads(previous[0]["payload_json"]) if previous else {}
    stalled = last.get("stalled", 0) + 1 if last.get("gaps") == signature else 0
    ctx.event("completeness.progress", {"gaps": signature, "stalled": stalled})
    if stalled >= 2:
        blocked = ctx.repo.db.execute(
            "SELECT COUNT(*) FROM task WHERE stage='domain' AND status='blocked'"
        ).fetchone()[0]
        hint = (f"{len(gaps)} 个计划项仍未判定, 连续 {stalled} 次没有进展。")
        if blocked:
            hint += (f"其中 {blocked} 个复测任务已因目标拒绝而停止 — 等目标可用后 "
                     "`rangers reopen` 重新派发, 或 `rangers waive-batch` 关闭测不了的项; "
                     "不要原样重测。")
        return Outcome("blocked", hint + " 未判定项: " + json.dumps(signature), {"gaps": signature})
    # 同一角色的缺口合并成一个复测任务: 一场测评 100+ 缺口时, 一个缺口一个任务会变成
    # 100+ 次"领取→完成", 纯流程开销 (实测 150 个 coverage-* 任务, 300+ 轮)。
    # domain 执行器本来就按 task_plan_link 取该任务的全部计划项, 合并后一次跑完。
    grouped: dict[str, list] = {}
    for item in gaps:
        role = CLASS_TO_ROLE.get(item["vuln_class"]) or "unavailable"
        grouped.setdefault(role, []).append(item)

    tasks = []
    for role, items in grouped.items():
        capability = role.removesuffix("-agent") if role != "unavailable" else "unavailable"
        if len(items) == 1:
            item = items[0]
            task_id = RETEST_TASK_PREFIX + item["id"]
            todo = _unresolved(ctx.repo, item)
            title = f"Retest plan item {item['id']}"
            if todo:
                title += f" — 未判定技术: {', '.join(todo[:4])} (用 record_ledger 给终态)"
            ctx.repo.add_task(task_id, "domain", role, title[:200], capability=capability)
            existing = ctx.repo.get_task(task_id)
            ctx.repo.db.execute("INSERT OR IGNORE INTO task_plan_link VALUES (?,?)",
                                (task_id, item["id"]))
            ctx.repo.db.execute("UPDATE task SET title=? WHERE id=?", (title[:200], task_id))
            ctx.repo.db.commit()
            if existing["status"] in ("done", "skipped"):
                ctx.repo.reopen_task(task_id)
            tasks.append(task_id)
            continue

        task_id = f"{RETEST_TASK_PREFIX}batch-{role}"
        ids = [item["id"] for item in items]
        sample = ", ".join(i.split("#")[-1] for i in ids[:6])
        title = f"Retest {len(ids)} plan items ({role}) — 类: {sample}"
        ctx.repo.add_task(task_id, "domain", role, title[:200], capability=capability)
        existing = ctx.repo.get_task(task_id)
        for item, item_id in zip(items, ids):
            ctx.repo.db.execute("INSERT OR IGNORE INTO task_plan_link VALUES (?,?)",
                                (task_id, item_id))
            # 旧版本留下的单项任务: 同一缺口别再派一次
            ctx.repo.db.execute(
                "UPDATE task SET status='skipped', updated_at=? WHERE id=?"
                " AND status NOT IN ('done','skipped')",
                (utcnow(), RETEST_TASK_PREFIX + item_id))
        ctx.repo.db.execute("UPDATE task SET title=? WHERE id=?", (title[:200], task_id))
        ctx.repo.db.commit()
        if existing["status"] in ("done", "skipped"):
            ctx.repo.reopen_task(task_id)
        tasks.append(task_id)
    ctx.event("completeness.retest-created", {"tasks": tasks, "gaps": signature})
    return Outcome("rework", "Retest tasks created; assessment remains incomplete", {"tasks": tasks, "gaps": signature})
