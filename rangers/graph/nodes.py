from __future__ import annotations

from pathlib import Path
from typing import Any

from rangers.agents import CAPABILITY_EXECUTORS
from rangers.agents.base import LlmRunner, RunContext
from rangers.config import RangersConfig
from rangers.core import dag
from rangers.core.state import StateRepo
from rangers.graph.guards import check_entry_gates, check_exit_gates
from rangers.graph.state import GraphState
from rangers.llm.budget import TokenBudget
from rangers.llm.factory import get_model, llm_available

MAX_REWORK = 2


class RangersApp:
    """Binds workspace resources and exposes LangGraph node callables."""

    def __init__(self, repo: StateRepo, ws: Path, cfg: RangersConfig,
                 executors: dict | None = None, max_steps: int = 0):
        """max_steps<=0 表示不限步数 (长流程一口气跑完)。"""
        self.repo = repo
        self.ws = ws
        self.cfg = cfg
        self.executors = executors if executors is not None else CAPABILITY_EXECUTORS
        self.max_steps = max_steps
        self.steps = 0
        self.budget = TokenBudget(repo)
        self.on_event: Any = None  # optional callback(kind, payload)
        self._rework_counts: dict[str, int] = {}
        self._llm_cache = None

    def _build_cache(self):
        if self._llm_cache is None and self.cfg.runtime.llm_cache:
            from rangers.core.cache import SqliteCache, cache_path
            self._llm_cache = SqliteCache(cache_path(self.repo.db_path), namespace="llm")
        return self._llm_cache

    def _emit(self, kind: str, payload: dict) -> None:
        if self.on_event is not None:
            try:
                self.on_event(kind, payload)
            except Exception:
                pass

    # ---- nodes ----

    def supervisor(self, state: GraphState) -> dict:
        stage = dag.current_stage(self.repo)
        if stage is None:
            self._emit("run.finished", {"stage": "all-terminal"})
            return {"stage": "done", "task_id": None, "task_ids": [], "role": None,
                    "halted": None}

        reason = check_entry_gates(stage, self.repo, self.ws)
        if reason is not None:
            self.repo.add_event("gate.blocked", {"stage": stage, "reason": reason})
            self._emit("gate.blocked", {"stage": stage, "reason": reason})
            return {"stage": stage, "halted": f"stage '{stage}' 入口门禁未过: {reason}"}

        tasks = [t for t in self.repo.list_tasks()
                 if t["stage"] == stage and t["status"] not in dag.TERMINAL_TASK_STATUS]
        if not tasks:
            return {"stage": stage, "halted": f"stage '{stage}' 无可认领任务但未闭合"}

        task = dag.ordered_tasks(tasks, dag.stage_order(self.repo))[0]
        self._emit("task.dispatch", {"task": task["id"], "stage": stage, "role": task["role"]})
        return {
            "stage": stage,
            "task_id": task["id"],
            "task_ids": [],
            "role": task["role"],
            "halted": None,
        }

    def worker(self, state: GraphState) -> dict:
        self.steps += 1
        # max_steps<=0 表示不限步数 (长流程一口气跑完); 仅正数才是硬上限
        if self.max_steps and self.max_steps > 0 and self.steps > self.max_steps:
            return {"halted": f"超过最大步数 {self.max_steps}"}

        task_ids = state.get("task_ids") or []
        if task_ids and not state.get("task_id"):
            return self._worker_batch(state, task_ids)

        task_id = state.get("task_id")
        if not task_id:
            return {"halted": "supervisor 未派发任务"}
        result = self._run_one_task(task_id)
        return self._worker_result(state, {task_id: result})

    def _worker_batch(self, state: GraphState, task_ids: list[str]) -> dict:
        results: dict[str, dict] = {}
        for tid in task_ids:
            results[tid] = self._run_one_task(tid)
            if results[tid].get("halted") or results[tid].get("rework"):
                break
        return self._worker_result(state, results)

    def _worker_result(self, state: GraphState, results: dict[str, dict]) -> dict:
        halted = next((r["halted"] for r in results.values() if r.get("halted")), None)
        if halted:
            return {"halted": halted, "task_id": None, "task_ids": []}
        reworks = [(tid, r["rework"]) for tid, r in results.items() if r.get("rework")]
        if reworks:
            tid, reason = reworks[0]
            return {"rework_reason": reason, "rework_count": (state.get("rework_count") or 0) + 1,
                    "task_id": None, "task_ids": [],
                    "last_outcome": {"task": tid, "status": "rework"}}
        outcomes = [{"task": tid, "status": r.get("done", "done"),
                     "summary": r.get("summary", "")} for tid, r in results.items()]
        return {
            "rework_reason": None,
            "rework_count": 0,
            "task_id": None,
            "task_ids": [],
            "last_outcome": outcomes[-1] if len(outcomes) == 1 else {"batch": outcomes},
        }

    def _run_one_task(self, task_id: str):
        """执行单个任务: 认领 → 执行器 → 出口门禁 → 完成/返工。线程安全。"""
        task = self.repo.get_task(task_id)
        if task is None:
            return {"halted": f"task '{task_id}' 不存在"}
        role = task["role"] or "system"
        self.repo.claim_task(task_id, role)

        capability = task["capability"]
        executor = self.executors.get(capability)
        if executor is None:
            return {"halted": f"capability '{capability}' has no executor (task {task_id})"}

        llm = self._build_llm(role)
        ctx = RunContext(repo=self.repo, ws=self.ws, cfg=self.cfg,
                         task_id=task_id, role=role, llm=llm)
        try:
            outcome = executor(ctx)
        except Exception as exc:
            self.repo.add_event("task.error", {"task": task_id, "role": role, "error": repr(exc)})
            self._emit("task.error", {"task": task_id, "error": repr(exc)})
            return {"halted": f"task {task_id} 执行异常: {exc!r}"}

        if outcome.status not in ("done", "skipped"):
            if outcome.status == "rework":
                return {"rework": outcome.summary, "task": task_id}
            return {"halted": outcome.summary, "task": task_id}

        exit_reason = check_exit_gates(task_id, self.repo, self.ws, role=role)
        if exit_reason is not None:
            count = self._rework_counts.get(task_id, 0) + 1
            self._rework_counts[task_id] = count
            if count >= MAX_REWORK:
                return {"halted": f"task {task_id} 出口门禁反复未过: {exit_reason}"}
            self.repo.add_event("task.rework", {"task": task_id, "reason": exit_reason,
                                                "attempt": count})
            self._emit("task.rework", {"task": task_id, "reason": exit_reason, "attempt": count})
            return {"rework": exit_reason, "task": task_id}

        self._rework_counts.pop(task_id, None)
        self.repo.complete_task(task_id, outcome.status, outcome.summary)
        self.repo.add_event("task.done", {"task": task_id, "role": role,
                                          "status": outcome.status,
                                          "summary": outcome.summary[:500]})
        self._emit("task.done", {"task": task_id, "status": outcome.status,
                                 "summary": outcome.summary})
        return {"done": outcome.status, "task": task_id, "summary": outcome.summary}

    def _build_llm(self, role: str) -> LlmRunner | None:
        if getattr(self, "mode", None) == "deterministic":
            return None
        llm_role = role.removesuffix("-agent") or role
        if not llm_available(self.cfg, llm_role):
            return None
        try:
            model = get_model(self.cfg, llm_role)
        except Exception:
            return None
        return LlmRunner(model, self.budget, role, cache=self._build_cache(),
                         cache_ttl=self.cfg.runtime.llm_cache_ttl_seconds)
