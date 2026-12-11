"""子会话: 主上下文只收结论; 子会话里不能再拆子会话。"""
from __future__ import annotations

import asyncio

import pytest
from langchain_core.messages import AIMessage

from rangers.agent_chat import subtask_tools as ST
from rangers.config import RangersConfig
from rangers.core.paths import DB_NAME
from rangers.core.state import StateRepo


@pytest.fixture()
def env(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    repo = StateRepo(ws / DB_NAME)
    yield repo, ws
    repo.close()


def test_run_subtask_returns_only_summary(env, monkeypatch):
    repo, ws = env
    seen = {}

    class FakeChild:
        async def ainvoke(self, state, config=None):
            seen["prompt"] = state["messages"][0].content
            seen["scope"] = state.get("goal_scope")
            return {"messages": [
                AIMessage(content="", tool_calls=[{"id": "c1", "name": "http_request", "args": {}}]),
                AIMessage(content="结论: 3 个接口可匿名访问; 证据 t-1/t-2; 未解决: 无",
                          usage_metadata={"input_tokens": 900, "output_tokens": 40,
                                          "total_tokens": 940}),
            ]}

    seen_kwargs = {}
    monkeypatch.setattr(ST, "SUBTASK_FACTORY",
                        lambda *a, **k: (seen_kwargs.update({"args": a, "kw": k}), FakeChild())[1])
    tool = ST.make_subtask_tools(repo, ws, RangersConfig(), {"id": "auto"}, workflow=True)[0]
    out = asyncio.run(tool.ainvoke({"objective": "枚举 /api 下的接口", "focus": "未授权访问"}))

    assert out["ok"] and out["summary"].startswith("结论: 3 个接口")
    assert out["tool_calls"] == 1 and out["tokens"] == 940
    assert "未授权访问" in seen["prompt"]
    assert seen["scope"] == "turn"                 # 子会话不推进流程/不领任务
    # 子会话必须沿用父会话的提示词模式, 否则前缀不同、缓存白搭
    args = seen_kwargs["args"]
    assert args[4] == 6 and args[5] is True     # steps / workflow(必须与父会话一致)


def test_child_cannot_spawn_grandchild(env, monkeypatch):
    repo, ws = env
    assert ST.make_subtask_tools(repo, ws, RangersConfig(), {"id": "auto"})
    token = ST.SUBTASK_DEPTH.set(1)
    try:
        assert ST.make_subtask_tools(repo, ws, RangersConfig(), {"id": "auto"}) == []
    finally:
        ST.SUBTASK_DEPTH.reset(token)


def test_empty_objective_is_rejected(env):
    repo, ws = env
    tool = ST.make_subtask_tools(repo, ws, RangersConfig(), {"id": "auto"})[0]
    out = asyncio.run(tool.ainvoke({"objective": "  "}))
    assert out["ok"] is False and "objective" in out["error"]


def test_graph_binds_and_runs_subtask(env, monkeypatch):
    """图里真的能调: 父上下文只多一条 tool 结果, 子会话的中间步骤不进来。"""
    import json as _json

    from langchain_core.messages import HumanMessage, ToolMessage

    import rangers.agent_chat.graph as graph
    from tests.test_chat_agent import ScriptedModel

    repo, ws = env

    class FakeChild:
        async def ainvoke(self, state, config=None):
            return {"messages": [AIMessage(content="结论: 2 个未授权接口 (t-9)")]}

    monkeypatch.setattr(ST, "SUBTASK_FACTORY", lambda *a, **k: FakeChild())
    model = ScriptedModel(script=[
        AIMessage(content="", tool_calls=[{"id": "s1", "name": "run_subtask",
                                           "args": {"objective": "枚举 /api"}}]),
        AIMessage(content="已经拿到子会话结论"),
    ] * 3)
    agent = graph.build_chat_agent(RangersConfig(), repo, ws, model=model,
                                   force_test=True, agent={"id": "auto"})
    out = asyncio.run(agent.ainvoke({"messages": [HumanMessage(content="go")],
                                     "goal_scope": "turn"}))
    tool_msgs = [m for m in out["messages"] if isinstance(m, ToolMessage) and m.name == "run_subtask"]
    assert tool_msgs, "run_subtask 没有被调用"
    payload = _json.loads(str(tool_msgs[-1].content))
    assert payload["ok"] and "2 个未授权接口" in payload["summary"]
    assert len(out["messages"]) < 12          # 子会话的历史没有灌进来
