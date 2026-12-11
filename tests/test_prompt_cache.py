"""前缀缓存纪律: 工具定义与系统提示不能因"这一轮走不走流程"而变。

实测: 436 次调用里 56 次前缀整段作废 (34 次工具定义变 + 22 次系统提示变),
约 490 万 token 按全价重算。根因是切模式时重建了 agent 的工具集和系统提示。
"""
from __future__ import annotations

from rangers.agent_chat import graph as graph_mod
from rangers.agent_chat.graph import _system_key_for, build_chat_agent
from rangers.config import RangersConfig
from rangers.core import dag
from rangers.core.capabilities import workspace_profile
from tests.test_chat_agent import ScriptedModel
from tests.test_chat_workflow import flow_env  # noqa: F401  (fixture)


def test_workflow_tools_are_mounted_in_both_modes(monkeypatch, flow_env):
    """流程工具常驻: 切模式不再增删工具 (工具定义在请求第 0 位)。"""
    _, repo, ws, _ = flow_env
    import rangers.agent_chat.workflow as wf

    calls: list[int] = []
    real = wf.make_workflow_tools

    def spy(*args, **kwargs):
        calls.append(1)
        return real(*args, **kwargs)

    monkeypatch.setattr(wf, "make_workflow_tools", spy)
    build_chat_agent(RangersConfig(), repo, ws, model=ScriptedModel(script=[]), workflow=True)
    build_chat_agent(RangersConfig(), repo, ws, model=ScriptedModel(script=[]), workflow=False)
    assert len(calls) == 2


def test_system_key_ignores_mode_and_follows_stage(flow_env):
    """系统提示的缓存键只看阶段, 不看模式; 阶段推进时才变。"""
    _, repo, ws, _ = flow_env
    profile = workspace_profile(ws, repo)
    stage = dag.current_stage(repo)
    key = _system_key_for(repo, profile)
    assert key.startswith(f"{stage}:")            # 键的第一段是阶段
    assert not key.startswith(("workflow:", "chat:"))   # 不是模式

    for task_id, stage, _role, _title in dag.TASK_SPECS:
        if stage == "surface":
            repo.complete_task(task_id, "done", "test setup")
    assert _system_key_for(repo, profile) != key


def test_chat_mode_uses_general_prompt(monkeypatch, flow_env):
    """对话模式用通用提示 (自由探索), 任务模式才用流程提示。

    提示的选择由**工作区**决定 (有没有 mission), 不随每轮切换 —— 所以不影响前缀缓存。
    """
    import asyncio

    from langchain_core.messages import AIMessage, HumanMessage

    _, repo, ws, _ = flow_env
    called: list[int] = []
    real = graph_mod.build_system_prompt

    def spy(*args, **kwargs):
        called.append(1)
        return real(*args, **kwargs)

    monkeypatch.setattr(graph_mod, "build_system_prompt", spy)
    model = ScriptedModel(script=[AIMessage(content="test")] * 4)
    agent = build_chat_agent(RangersConfig(), repo, ws, model=model, workflow=False, mode="chat")
    try:
        asyncio.run(agent.ainvoke({"messages": [HumanMessage(content="看一下状态")]}))
    except Exception:
        pass
    assert called, "对话模式应该走通用提示"
