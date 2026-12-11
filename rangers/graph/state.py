from __future__ import annotations

from typing import Annotated, Any, TypedDict

from langgraph.graph.message import add_messages


class GraphState(TypedDict, total=False):
    workspace: str
    stage: str
    task_id: str | None
    task_ids: list[str]
    role: str | None
    projection: dict[str, Any]
    messages: Annotated[list, add_messages]
    pending_approval: dict | None
    rework_reason: str | None
    rework_count: int
    halted: str | None
    last_outcome: dict | None
