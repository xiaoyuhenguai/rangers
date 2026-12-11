"""任务模式 (mission): 委托书 + 提示注入 + 与对话模式的入口区别。"""
from __future__ import annotations

import asyncio

import pytest
from langchain_core.messages import AIMessage, HumanMessage

from rangers.agent_chat.graph import build_chat_agent, build_task_agent
from rangers.config import RangersConfig
from rangers.core import mission
from rangers.core.state import StateRepo
from tests.test_chat_agent import ScriptedModel
from tests.test_chat_workflow import flow_env  # noqa: F401  (fixture)


@pytest.fixture()
def ws(tmp_path):
    path = tmp_path / "ws"
    path.mkdir()
    return path


def test_mission_roundtrip(ws):
    data = mission.create(ws, objective="找出未授权可读的敏感接口",
                          target="http://target.test/", forbidden=["SQL 注入", "删除数据"],
                          budget_hours=4, deliverable="补天格式报告")
    assert mission.load(ws)["objective"] == data["objective"]
    assert data["forbidden"] == ["SQL 注入", "删除数据"]

    updated = mission.update(ws, status="paused", objective="只测未授权读取")
    assert updated["status"] == "paused" and updated["objective"] == "只测未授权读取"


def test_mission_requires_objective(ws):
    with pytest.raises(ValueError):
        mission.create(ws, objective="   ")


def test_prompt_block_carries_constraints(ws):
    mission.create(ws, objective="只测未授权读取", target="http://t/",
                   forbidden=["SQL 注入"], credentials="qa_admin / 已导入 Cookie",
                   deliverable="报告")
    block = mission.prompt_block(ws)
    assert "只测未授权读取" in block
    assert "禁止项" in block and "SQL 注入" in block
    assert "交付物" in block


def test_forbidden_hit_is_substring_case_insensitive(ws):
    mission.create(ws, objective="x", forbidden=["SQLi"])
    assert mission.forbidden_hit(ws, "跑一下 sqli 扫描") == "SQLi"
    assert mission.forbidden_hit(ws, "测 IDOR") == ""


def _run_text(model, agent, content="开始", scope="workflow"):
    """跑一轮 (可能因脚本回复用完而中断), 收集所有发给模型的消息文本。"""
    try:
        asyncio.run(agent.ainvoke({"messages": [HumanMessage(content=content)],
                                   "goal_scope": scope}))
    except Exception:
        pass
    return "\n".join(str(m.content) for msgs in model.seen for m in msgs)


def test_mission_mode_injects_objective_into_prompt(flow_env):
    _, repo, ws, _ = flow_env
    mission.create(ws, objective="只测未授权读取, 不碰注入", target="http://t/")
    model = ScriptedModel(script=[AIMessage(content="test")] * 4)

    agent = build_task_agent(RangersConfig(), repo, ws, model=model)
    text = _run_text(model, agent)
    assert "只测未授权读取, 不碰注入" in text


def test_chat_mode_does_not_inject_mission(flow_env):
    """对话模式不读委托书 —— 说到哪测到哪, 不按任务目标自己推进。"""
    _, repo, ws, _ = flow_env
    mission.create(ws, objective="这个目标不该出现在对话模式", target="http://t/")
    model = ScriptedModel(script=[AIMessage(content="chat")] * 4)

    agent = build_chat_agent(RangersConfig(), repo, ws, model=model, workflow=False,
                             mode="chat")
    text = _run_text(model, agent, content="只看首页", scope="turn")
    assert "这个目标不该出现在对话模式" not in text


def test_mission_forces_workflow_scope(flow_env):
    """任务模式: 即使调用方没开 workflow, 也会按流程推进 (提示里带 task_next)。"""
    _, repo, ws, _ = flow_env
    mission.create(ws, objective="跑完整评估", target="http://t/")
    model = ScriptedModel(script=[AIMessage(content="test")] * 4)
    agent = build_task_agent(RangersConfig(), repo, ws, model=model, workflow=False)
    text = _run_text(model, agent)
    assert "task_next" in text


def test_acceptance_criteria_and_progress(ws):
    """验收标准: 达成必须带证据; 报告里的 x/y 由它统计。"""
    mission.create(ws, objective="只测未授权读取",
                   acceptance=["匿名 /api/list 返回 200 且含手机号", "越权对照稳定读到别家数据"])
    prog = mission.progress(ws)
    assert prog["total"] == 2 and prog["pending"] == 2

    bad = mission.mark(ws, "c1", True)
    assert bad["ok"] is False and "证据" in bad["error"]

    ok = mission.mark(ws, "c1", True, "t-abc123")
    assert ok["ok"] is True and ok["progress"]["met"] == 1

    mission.mark(ws, "2", False)      # 序号也能定位
    prog = mission.progress(ws)
    assert prog["met"] == 1 and prog["unmet"] == 1

    section = mission.report_section(ws)
    assert "目标达成情况 (1/2)" in section and "❌ 未达成" in section


def test_prompt_block_lists_criteria(ws):
    mission.create(ws, objective="x", acceptance=["A 能读到", "B 能写"])
    block = mission.prompt_block(ws)
    assert "验收标准" in block and "c1. A 能读到" in block


def test_chain_hints_by_class():
    from rangers.core import chain

    assert any("凭据" in hint for hint in chain.hints_for("sqli"))
    assert any("身份" in hint for hint in chain.hints_for("idor"))
    assert chain.hints_for("unknown-class") == []
