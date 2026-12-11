"""协作模式角色任务工具: 只允许闭合当前任务。

与 workflow 的 task_complete 区别: 协作模式同阶段多个任务并发执行,
不能要求"必须是 dependency-ordered 的第一个任务"; 但仍然强制:
- 任务必须是当前阶段、已认领;
- 入口/出口门禁与 workflow 完全一致;
- 不允许 Agent 跳过任务。
"""
from __future__ import annotations

from langchain_core.tools import tool

from rangers.core import dag
from rangers.graph.guards import check_entry_gates, check_exit_gates


def make_task_tools(repo, ws, cfg, task_id: str):
    tools = []

    @tool
    def task_status() -> dict:
        """查看当前任务、计划项与工作区阶段。"""
        task = repo.get_task(task_id)
        if task is None:
            return {"error": f"任务不存在: {task_id}"}
        items = [dict(r) for r in repo.db.execute(
            "SELECT pi.id, pi.node_id, pi.vuln_class, pi.status FROM plan_item pi"
            " JOIN task_plan_link l ON l.item_id=pi.id WHERE l.task_id=?"
            " ORDER BY pi.id", (task_id,)).fetchall()]
        return {
            "task": {"id": task["id"], "title": task["title"], "stage": task["stage"],
                     "role": task["role"], "status": task["status"],
                     "summary": (task["summary"] or "")[:300]},
            "plan_items": items[:60],
            "current_stage": dag.current_stage(repo),
        }

    @tool
    def task_complete(summary: str) -> dict:
        """提交当前任务；出口门禁不过时返回原因，任务保持 claimed。"""
        task = repo.get_task(task_id)
        if task is None:
            return {"error": f"任务不存在: {task_id}"}
        if task["status"] != "claimed":
            return {"blocked": True,
                    "reason": f"任务状态是 {task['status']}, 不是 claimed — 不能提交"}
        stage = dag.current_stage(repo)
        if stage != task["stage"]:
            return {"blocked": True,
                    "reason": f"当前阶段 {stage} 与任务阶段 {task['stage']} 不一致"}
        entry = check_entry_gates(task["stage"], repo, ws)
        if entry:
            return {"blocked": True, "reason": f"入口门禁未过: {entry}"}
        exit_reason = check_exit_gates(task_id, repo, ws, role=task["role"])
        if exit_reason:
            return {"blocked": True, "reason": f"出口门禁未过: {exit_reason}",
                    "hint": "任务保持 claimed — 按原因补齐 ledger/证据/覆盖后重新提交；"
                            "无法完成就如实说明阻塞，不要假装完成"}
        repo.complete_task(task_id, "done", summary)
        repo.add_event("collab.task-done", {"task": task_id, "summary": summary[:500]})
        return {"ok": True, "task": task_id, "status": "done",
                "next_stage": dag.current_stage(repo) or "全部闭合"}

    tools.extend([task_status, task_complete])
    task = repo.get_task(task_id)
    # 报告角色需要正式导出工具才能通过 report 出口门禁 (导出仍走同一门禁)。
    if task is not None and "report" in str(task["role"] or ""):
        from rangers.agent_chat.workflow import make_workflow_tools
        tools += [t for t in make_workflow_tools(repo, ws, cfg)
                  if t.name == "report_export"]
    return tools
