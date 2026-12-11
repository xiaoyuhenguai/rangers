from __future__ import annotations

from rangers.core import dag
from rangers.graph.guards import check_entry_gates, check_exit_gates


def require_current(repo, ws, task_id: str, *, claimed=False):
    task = repo.get_task(task_id)
    if task is None:
        raise ValueError(f"Unknown task: {task_id}")
    stage = dag.current_stage(repo)
    pending = dag.ordered_tasks([t for t in repo.list_tasks() if t["stage"] == stage and t["status"] not in dag.TERMINAL_TASK_STATUS], dag.stage_order(repo))
    if not pending or pending[0]["id"] != task_id:
        nxt = pending[0]["id"] if pending else "无 (本阶段已无待办)"
        raise ValueError(f"Task is not the next dependency-ordered task — 当前应执行: {nxt}")
    reason = check_entry_gates(stage, repo, ws)
    if reason:
        raise ValueError(reason)
    if claimed and task["status"] != "claimed":
        raise ValueError("Claim the current task before execution or completion")
    return task


def claim(repo, ws, task_id, actor):
    task = require_current(repo, ws, task_id)
    if not repo.claim_task(task_id, actor):
        raise ValueError("Task cannot be claimed")
    return task


def complete(repo, ws, task_id, summary):
    task = require_current(repo, ws, task_id, claimed=True)
    reason = check_exit_gates(task_id, repo, ws, role=task["role"])
    if reason:
        raise ValueError(reason)
    repo.complete_task(task_id, "done", summary)
