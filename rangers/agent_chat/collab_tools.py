"""Agent 协作工具: 委派子 Agent、等待结果、取消、查看意图。

只做"入队/查询/停止", 实际执行由 CollaborativeRunner 的 worker 池完成。
`spawn_agent(wait=False)` 立即返回 intent_id; 需要结果时用 `agent_wait`。
这样单 worker 场景不会因为父 Agent 阻塞等待子 Agent 而死锁。
"""
from __future__ import annotations

import hashlib
import time

from langchain_core.tools import tool

from rangers.core import intents
from rangers.core.agents import get_agent
from rangers.core.collab import CURRENT_INTENT

TERMINAL = {"done", "failed", "stopped"}
MAX_DEPTH = 3


def _wait(db_path, intent_id: str, timeout_seconds: int) -> dict:
    deadline = time.time() + max(1, min(1800, int(timeout_seconds or 300)))
    while time.time() < deadline:
        row = intents.get(db_path, intent_id)
        if row is None:
            return {"status": "missing", "intent_id": intent_id}
        if row["status"] in TERMINAL:
            return {"status": row["status"], "intent_id": intent_id,
                    "result": row.get("result"), "error": row.get("error")}
        time.sleep(0.5)
    row = intents.get(db_path, intent_id) or {}
    return {"status": "timeout", "intent_id": intent_id,
            "current": row.get("status"),
            "hint": "子 Agent 仍在运行; 稍后再调 agent_wait, 不要让父 Agent 卡死"}


def make_collab_tools(repo, ws, cfg):
    db_path = repo.db_path

    @tool
    def spawn_agent(agent_id: str, summary: str, detail: str = "",
                    scope: dict | None = None, wait: bool = False,
                    timeout_seconds: int = 300) -> dict:
        """把一个子任务委派给注册表里的 Agent。

        子任务进入意图队列, 由协作 worker 池执行。默认立即返回 intent_id;
        需要结果时再调 agent_wait (单 worker 下 wait=True 会死锁)。
        `agent_id` 用 /api/agents 里的 id; 内置流程角色 (role:*) 不能直接委派,
        先克隆成自定义 Agent。
        """
        spec = get_agent(agent_id)
        if spec is None:
            raise ValueError(f"Agent 不存在: {agent_id}")
        if not spec.get("enabled", True):
            raise ValueError(f"Agent 已禁用: {agent_id}")
        if spec.get("kind") == "role":
            raise ValueError("流程角色模板不能直接委派; 先克隆成自定义 Agent")
        if not (spec.get("selectable") or spec.get("agent_type") in
                ("worker", "planner", "reporter", "retester")):
            raise ValueError("流程角色模板不能直接委派; 先克隆成自定义 Agent")
        parent = CURRENT_INTENT.get()
        parent_scope = (parent or {}).get("scope") or {}
        depth = int(parent_scope.get("depth") or 0) + 1
        if depth > MAX_DEPTH:
            raise ValueError(f"子 Agent 层级超过 {MAX_DEPTH}; 请把任务拆平")
        merged = dict(scope or {})
        merged.update({"agent_id": agent_id, "depth": depth})
        dedupe = "sub:" + hashlib.sha1(
            f"{agent_id}|{summary}".encode("utf-8")).hexdigest()[:16]
        result = intents.enqueue(
            db_path, kind="subagent", summary=summary, detail=detail, scope=merged,
            priority=55, task_id=(parent or {}).get("task_id"),
            parent_id=(parent or {}).get("id"), dedupe_key=dedupe, created_by="agent")
        out = {"intent_id": result["id"], "deduped": result["deduped"],
               "agent_id": agent_id, "depth": depth}
        if wait:
            out.update(_wait(db_path, result["id"], timeout_seconds))
        return out

    @tool
    def agent_wait(intent_id: str, timeout_seconds: int = 300) -> dict:
        """等待一个意图结束并取回结果 (done/failed/stopped); 超时如实返回。"""
        return _wait(db_path, intent_id, timeout_seconds)

    @tool
    def agent_cancel(intent_id: str, cascade: bool = True) -> dict:
        """停止一个意图; cascade=True 时连同它派生的子意图一起停止。"""
        count = (intents.stop_tree(db_path, intent_id) if cascade
                 else int(intents.stop(db_path, intent_id)))
        return {"ok": count > 0, "stopped": count, "intent_id": intent_id}

    @tool
    def agent_intents(status: str = "", limit: int = 50) -> dict:
        """查看当前任务的意图队列 (可按 pending/claimed/running/done/failed/stopped 过滤)。"""
        rows = intents.list_intents(db_path, status=status or None, limit=limit)
        return {"count": len(rows), "items": [
            {"id": r["id"], "kind": r["kind"], "status": r["status"],
             "summary": (r["summary"] or "")[:200], "parent_id": r.get("parent_id"),
             "claimed_by": r.get("claimed_by"), "attempts": r.get("attempts"),
             "error": r.get("error")}
            for r in rows]}

    return [spawn_agent, agent_wait, agent_cancel, agent_intents]
