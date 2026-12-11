"""tool_calls 与 tool 结果必须成对, 否则厂商直接 400。"""
from __future__ import annotations

from langchain_core.messages import AIMessage, HumanMessage, ToolMessage

from rangers.agent_chat.graph import _compact_messages, _sanitize_tool_pairs


def _pair(i: int):
    return [AIMessage(content="", tool_calls=[{"id": f"c{i}", "name": "t", "args": {}}]),
            ToolMessage(content="ok", tool_call_id=f"c{i}", name="t")]


def test_sanitize_drops_orphan_tool_result():
    messages = [HumanMessage(content="go"),
                AIMessage(content="", tool_calls=[{"id": "c1", "name": "t", "args": {}}]),
                ToolMessage(content="ok", tool_call_id="c1"),
                ToolMessage(content="orphan", tool_call_id="c9")]
    out = _sanitize_tool_pairs(messages)
    assert [m.tool_call_id for m in out if isinstance(m, ToolMessage)] == ["c1"]


def test_sanitize_strips_call_without_result():
    messages = [HumanMessage(content="go"),
                AIMessage(content="", tool_calls=[{"id": "c1", "name": "t", "args": {}},
                                                  {"id": "c2", "name": "t", "args": {}}]),
                ToolMessage(content="ok", tool_call_id="c1")]
    out = _sanitize_tool_pairs(messages)
    ai = next(m for m in out if isinstance(m, AIMessage))
    assert [c["id"] for c in ai.tool_calls] == ["c1"]


def test_compaction_keeps_call_when_result_survives():
    """切点落在 AI 上、它的结果还在尾部时, 不能把 tool_calls 清掉 (否则就是 400 的根因)。"""
    messages = [HumanMessage(content="go")]
    for i in range(20):
        messages.extend(_pair(i))
    out, dropped, _dropped_msgs = _compact_messages(messages, keep=4)
    assert dropped > 0
    ai = next(m for m in out if isinstance(m, AIMessage) and m.tool_calls)
    assert ai.tool_calls, "边界上的 AI 调用被误清空"
    ids = {c["id"] for m in out if isinstance(m, AIMessage) for c in (m.tool_calls or [])}
    assert all(m.tool_call_id in ids for m in out if isinstance(m, ToolMessage))


def test_out_of_lane_tool_is_rejected_not_executed(repo, tmp_path, monkeypatch):
    """车道限制放在执行时(mask, don't remove): 越界工具返回 not_executed, 不真跑。"""
    import asyncio

    from langchain_core.messages import AIMessage, HumanMessage

    import rangers.agent_chat.graph as graph
    from rangers.config import RangersConfig
    from rangers.core.capabilities import AgentProfile
    from tests.test_chat_agent import ScriptedModel

    monkeypatch.setattr("rangers.core.capabilities.lane_for",
                        lambda _repo: AgentProfile(("state",), ("lane: state only",)))
    model = ScriptedModel(script=[
        AIMessage(content="", tool_calls=[{"id": "c1", "name": "http_request",
                                           "args": {"method": "GET", "url": "https://x.test/"}}]),
        AIMessage(content="done"),
    ])
    agent = graph.build_chat_agent(RangersConfig(), repo, tmp_path, model=model, force_test=True)
    out = asyncio.run(agent.ainvoke({"messages": [HumanMessage(content="go")], "goal_scope": "turn"}))
    tool_msgs = [m for m in out["messages"] if isinstance(m, ToolMessage)]
    import json as _json
    got = _json.loads(str(tool_msgs[-1].content)) if tool_msgs else {}
    assert got.get("result") == "not_executed" and "车道" in got.get("reason", ""), got
