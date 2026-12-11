from __future__ import annotations

from pathlib import Path
from typing import Any

from langgraph.graph import END, START, StateGraph

from rangers.config import RangersConfig
from rangers.core.state import StateRepo
from rangers.graph.nodes import RangersApp
from rangers.graph.state import GraphState


def build_app(repo: StateRepo, ws: Path, cfg: RangersConfig,
              executors: dict | None = None, max_steps: int = 0,
              mode: str = "agent", resume: bool = False, model=None) -> RangersApp:
    """max_steps<=0 表示不限制步数 (长任务一口气跑完); 正数才是硬上限。"""
    if mode not in ("agent", "deterministic"):
        raise ValueError("Mode must be agent or deterministic")
    app = RangersApp(repo, ws, cfg, executors=executors, max_steps=max_steps)
    app.mode, app.resume, app.model = mode, resume, model
    return app


def _recursion_limit(max_steps: int) -> int:
    """LangGraph 递归硬顶: 步数不限时给足空间防误伤 (仍需兜底死循环)。"""
    if not max_steps or max_steps <= 0:
        return 20_000
    return max_steps * 2 + 10


def build_graph(app: RangersApp):
    graph = StateGraph(GraphState)
    graph.add_node("supervisor", app.supervisor)
    graph.add_node("worker", app.worker)
    graph.add_edge(START, "supervisor")

    def route_after_supervisor(state: GraphState) -> str:
        if state.get("halted") or not (state.get("task_id") or state.get("task_ids")):
            return "__end__"
        return "worker"

    def route_after_worker(state: GraphState) -> str:
        if state.get("halted"):
            return "__end__"
        return "supervisor"

    graph.add_conditional_edges("supervisor", route_after_supervisor,
                                {"worker": "worker", "__end__": END})
    graph.add_conditional_edges("worker", route_after_worker,
                                {"supervisor": "supervisor", "__end__": END})
    return graph.compile()


def run_workflow(app: RangersApp, *, on_event: Any = None) -> dict:
    """Drive the compiled graph to completion; returns the final state values."""
    app.on_event = on_event
    if getattr(app, "mode", "agent") == "agent":
        import asyncio
        from langchain_core.messages import HumanMessage
        from rangers.agent_chat.graph import build_chat_agent
        from rangers.core.runtime import load_checkpoint
        from rangers.core.dag import current_stage
        graph = build_chat_agent(app.cfg, app.repo, app.ws, model=getattr(app, "model", None), workflow=True)
        messages = load_checkpoint(app.repo) if getattr(app, "resume", False) else []
        if not messages:
            messages = [HumanMessage(content="按顺序执行评估任务，工具提交完成状态；遇到未解决条件时明确暂停。")]
        result = asyncio.run(graph.ainvoke({"messages": messages, "goal_scope": "workflow"},
                                          config={"recursion_limit": _recursion_limit(app.max_steps)}))
        stage = current_stage(app.repo)
        halted = result.get("continuation_reason") if result.get("completion") == "paused" else None
        if stage:
            halted = f"Unresolved stage: {stage}" + (f"; {halted}" if halted else "")
        return {**result, "stage": stage or ("blocked" if halted else "done"),
                "halted": halted}
    graph = build_graph(app)
    from rangers.core.runtime import WorkspaceLease
    with WorkspaceLease(app.repo.db_path):
        final = graph.invoke({"workspace": str(app.ws)}, config={"recursion_limit": _recursion_limit(app.max_steps)})
    return final
