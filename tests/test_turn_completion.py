"""测试轮的结束判定: 本轮落了候选发现却没验证完, 不能靠自然语言收尾就算完成。

判据刻意只看**本轮动作** (control.turn_gap), 而不是整个工作区的任务/报告缺口 ——
后者是 workflow_gap 的职责, 只适用于用户明确要求走完整流程的场景。
这条边界由 test_single_operation_* 两个用例锁定: 单次操作不该因为工作区还有别的
未完成任务就被判成"没做完", 从而陷入无意义的续跑。
"""
from __future__ import annotations

import asyncio

from langchain_core.messages import AIMessage, HumanMessage

from rangers.agent_chat.control import turn_gap
from rangers.agent_chat.graph import build_chat_agent
from rangers.config import RangersConfig
from tests.test_chat_agent import ScriptedModel, agent_env


def call(name, args, ident):
    return AIMessage(content="", tool_calls=[{"name": name, "args": args, "id": ident}])


def test_turn_gap_ignores_turns_without_verification_work(agent_env):
    repo, _, _ = agent_env
    repo.add_finding("Unverified", "sqli")
    assert turn_gap(repo, [HumanMessage(content="看一下状态"), AIMessage(content="已完成")]) is None


def test_turn_gap_ignores_candidates_not_touched_this_turn(agent_env):
    repo, _, _ = agent_env
    repo.add_finding("Unverified", "sqli")
    messages = [HumanMessage(content="爬首页"),
                call("http_request", {"method": "GET", "url": "http://x/"}, "c1")]
    assert turn_gap(repo, messages) is None


def test_turn_gap_flags_candidate_left_by_this_turn(agent_env):
    repo, _, _ = agent_env
    finding = repo.add_finding("Unverified", "sqli")
    messages = [HumanMessage(content="测一下 q 参数"),
                call("record_finding", {"title": "x", "vuln_class": "sqli", "traffic_ids": []}, "c1"),
                AIMessage(content="检测完成")]
    reason = turn_gap(repo, messages)
    assert reason and finding in reason


def test_turn_gap_scopes_to_latest_user_turn(agent_env):
    """上一轮留下的候选不该拖住新的一轮。"""
    repo, _, _ = agent_env
    repo.add_finding("Unverified", "sqli")
    messages = [HumanMessage(content="测一下"),
                call("record_finding", {"title": "x", "vuln_class": "sqli", "traffic_ids": []}, "c1"),
                AIMessage(content="完成"),
                HumanMessage(content="看一下状态"),
                AIMessage(content="状态如下")]
    assert turn_gap(repo, messages) is None


def test_unverified_candidate_continues_instead_of_ending(agent_env):
    repo, ws, _ = agent_env
    repo.add_finding("Unverified", "sqli")
    model = ScriptedModel(script=[
        AIMessage(content="test"),
        call("record_finding", {"title": "x", "vuln_class": "sqli", "traffic_ids": []}, "c1"),
        AIMessage(content="检测完成"),
        AIMessage(content="仍然完成"),
        AIMessage(content="还是完成"),
    ])
    result = asyncio.run(build_chat_agent(RangersConfig(), repo, ws, model=model).ainvoke(
        {"messages": [HumanMessage(content="测一下 q 参数")]}))
    assert result["completion"] == "paused"
    assert result["continuation_count"] == 2
    assert "候选发现" in result["messages"][-1].content


def test_single_operation_without_candidates_still_answered(agent_env):
    repo, ws, _ = agent_env
    model = ScriptedModel(script=[AIMessage(content="test"), AIMessage(content="状态如下")])
    result = asyncio.run(build_chat_agent(RangersConfig(), repo, ws, model=model).ainvoke(
        {"messages": [HumanMessage(content="看一下状态")]}))
    assert result["completion"] == "answered"