"""chat 模式 ReAct agent 端到端 (脚本化 fake LLM, 不需要 api_key)。

验证: agent 图组装正确 → 工具被真实执行 → 证据/流量落库 → 对话闭环。
"""
import asyncio
import json
from urllib.parse import urlparse

import pytest
from langchain_core.language_models.chat_models import BaseChatModel, ChatResult
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.outputs import ChatGeneration
from pydantic import Field

from rangers.agent_chat.graph import build_chat_agent
from rangers.config import RangersConfig
from rangers.core.state import StateRepo


class ScriptedModel(BaseChatModel):
    """按剧本弹消息的假模型: 第一条带 tool_calls, 第二条收尾。"""

    script: list
    seen: list = Field(default_factory=list)   # 每次调用的完整输入, 用于断言提示词结构

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        if not self.script:
            raise AssertionError("script exhausted")
        self.seen.append(list(messages))
        msg = self.script.pop(0)
        return ChatResult(generations=[ChatGeneration(message=msg)])

    def bind_tools(self, tools, **kwargs):
        return self

    @property
    def _llm_type(self) -> str:
        return "scripted"


@pytest.fixture()
def agent_env(target_server, tmp_path):
    ws = tmp_path / "workspace" / "t"
    for sub in ("evidence", "reports", "traffic"):
        (ws / sub).mkdir(parents=True, exist_ok=True)
    repo = StateRepo(ws / "pentest-state.sqlite")
    parsed = urlparse(target_server)
    origin = f"http://{parsed.hostname}:{parsed.port}"
    repo.create_run(origin, platform="web")
    repo.add_scope_origin("http", parsed.hostname, parsed.port)
    return repo, ws, origin


def test_agent_model_binding_uses_registry_spec(agent_env, monkeypatch):
    """Agent 注册表里的 model 字段真正决定构建时使用的模型。"""
    repo, ws, origin = agent_env
    model = ScriptedModel(script=[AIMessage(content="test"), AIMessage(content="ok")])
    captured = {}

    def fake_get_model(cfg, spec):
        captured["spec"] = spec
        return model

    import rangers.llm.factory as factory
    monkeypatch.setattr(factory, "get_model_by_spec", fake_get_model)
    agent = {"id": "model-agent", "name": "模型绑定", "agent_type": "chat", "role": "",
             "tool_groups": ["state", "http"], "allowed_tools": [], "denied_tools": [],
             "skills": [], "mcp_servers": [], "prompt": "", "model": "prov:model-x",
             "max_steps": 0}
    graph = build_chat_agent(RangersConfig(), repo, ws, agent=agent)
    asyncio.run(graph.ainvoke({"messages": [HumanMessage(content="看一下状态")]}))
    assert captured["spec"] == "prov:model-x"


def test_agent_executes_tool_and_lands_evidence(agent_env):
    repo, ws, origin = agent_env
    model = ScriptedModel(script=[
        AIMessage(content="test"),  # 意图路由
        AIMessage(content="", tool_calls=[{
            "name": "http_request", "id": "call_1", "type": "tool_call",
            "args": {"method": "GET", "url": f"{origin}/search?q=1",
                     "purpose": "baseline"},
        }]),
        AIMessage(content="", tool_calls=[{
            "name": "http_request", "id": "call_2", "type": "tool_call",
            "args": {"method": "GET", "url": f"{origin}/search?q=1'",
                     "purpose": "quote mutation"},
        }]),
        AIMessage(content="检测完成: q 参数存在 SQL 注入特征"),
    ])
    agent = build_chat_agent(RangersConfig(), repo, ws, model=model)
    result = asyncio.run(agent.ainvoke(
        {"messages": [HumanMessage(content="测一下 /search 的 q 参数")]}))

    assert result["messages"][-1].content == "检测完成: q 参数存在 SQL 注入特征"
    # 工具真实执行: 2 次请求落 traffic + evidence
    assert repo.count_traffic() == 2
    kinds = [e["kind"] for e in repo.list_events(limit=10)]
    assert "http.probe" in kinds


def test_system_prompt_contains_discipline_and_projection(agent_env):
    repo, ws, origin = agent_env
    from rangers.agent_chat.graph import build_system_prompt

    prompt = build_system_prompt(repo, ws)
    assert origin in prompt
    assert "纪律" in prompt
    assert "record_finding" in prompt
    assert "上方工作区投影已含当前攻击面" in prompt
    assert "先 workspace_status / list_surface" not in prompt


def test_system_prompt_stays_stable_across_tool_steps(agent_env):
    """缓存亲和: 同一轮内 system prompt 冻结; 记录/已加载工具等易变内容只放尾部。

    前缀缓存按"从头开始的最长相同前缀"命中, system 每步一变就整段失效。
    """
    repo, ws, origin = agent_env
    repo.add_finding("Unverified candidate", "sqli")     # 让工作区记录非空
    model = ScriptedModel(script=[
        AIMessage(content="test"),
        AIMessage(content="", tool_calls=[{
            "name": "http_request", "id": "call_1", "type": "tool_call",
            "args": {"method": "GET", "url": f"{origin}/search?q=1", "purpose": "baseline"},
        }]),
        AIMessage(content="", tool_calls=[{
            "name": "http_request", "id": "call_2", "type": "tool_call",
            "args": {"method": "GET", "url": f"{origin}/search?q=1'", "purpose": "mutation"},
        }]),
        AIMessage(content="检测完成"),
    ])
    asyncio.run(build_chat_agent(RangersConfig(), repo, ws, model=model).ainvoke(
        {"messages": [HumanMessage(content="看一下 /search 的响应")]}))

    agent_calls = [c for c in model.seen
                   if c and isinstance(c[0], SystemMessage) and "纪律" in str(c[0].content)]
    assert len(agent_calls) == 3
    assert len({str(c[0].content) for c in agent_calls}) == 1, \
        "同一轮 system prompt 必须冻结, 否则前缀缓存每步都失效"
    assert repo.count_traffic() == 2                 # 中间确实新增了流量
    for call in agent_calls:
        assert "Loaded tools:" not in str(call[0].content)
        assert any(isinstance(m, HumanMessage) and "Workspace records" in str(m.content)
                   for m in call), "工作区记录应作为尾部上下文出现"
        records_at = next(i for i, m in enumerate(call) if "Workspace records" in str(m.content))
        assert records_at > 1, "记录不能紧跟 system (会破坏可缓存前缀)"


def test_worker_runtime_skips_global_checkpoint_and_workspace_lease(agent_env):
    """协作 worker: 不占 workspace 独占 lease, 也不覆盖交互对话的 checkpoint。"""
    from rangers.core.runtime import LeasedGraph, checkpoint

    repo, ws, _ = agent_env
    checkpoint(repo, [HumanMessage(content="交互对话的恢复点")])
    before = [dict(r) for r in repo.db.execute(
        "SELECT position,message_json FROM session_message ORDER BY position").fetchall()]

    model = ScriptedModel(script=[AIMessage(content="test"), AIMessage(content="worker done")])
    graph = build_chat_agent(RangersConfig(), repo, ws, model=model,
                             lease=False, checkpoint_enabled=False)
    assert not isinstance(graph, LeasedGraph)
    asyncio.run(graph.ainvoke({"messages": [HumanMessage(content="执行意图")]}))

    after = [dict(r) for r in repo.db.execute(
        "SELECT position,message_json FROM session_message ORDER BY position").fetchall()]
    assert after == before
    assert repo.db.execute("SELECT COUNT(*) AS n FROM workspace_lease").fetchone()["n"] == 0

    # 默认仍返回独占 lease 的图 (交互模式)
    default_graph = build_chat_agent(RangersConfig(), repo, ws, model=ScriptedModel(script=[]))
    assert isinstance(default_graph, LeasedGraph)


def test_skill_catalog_and_tools_follow_agent_filter(agent_env, monkeypatch, tmp_path):
    from rangers.core import skills
    from rangers.core.sessions import SessionLog

    monkeypatch.setattr(skills, "skills_root", lambda: tmp_path / "skills")
    skills.save_skill("inj", "---\nname: inj\ndescription: 注入套路\nagents: [injection]\n---\n# 用法\n内容\n")
    skills.save_skill("all", "---\nname: all\ndescription: 通用套路\n---\n# 用法\n内容\n")

    repo, ws, _ = agent_env
    model = ScriptedModel(script=[AIMessage(content="test"), AIMessage(content="ok")])
    agent = {"id": "custom", "role": "injection", "agent_type": "worker",
             "tool_groups": ["state", "http"], "skills": []}
    asyncio.run(build_chat_agent(RangersConfig(), repo, ws, model=model,
                                 agent=agent).ainvoke(
        {"messages": [HumanMessage(content="看一下状态")]}))
    system = next(str(c[0].content) for c in model.seen if "纪律" in str(c[0].content))
    assert "inj" in system and "all" in system
    names = {t["function"]["name"] for t in
             [r for r in SessionLog(repo.db_path).read(kind="model.request")
              if r["role"] == "chat"][-1]["tools"]}
    assert {"skill_list", "skill_read"} <= names

    # auth 角色看不到 injection 专属 Skill
    model2 = ScriptedModel(script=[AIMessage(content="test"), AIMessage(content="ok")])
    agent2 = {"id": "custom2", "role": "auth", "agent_type": "worker",
              "tool_groups": ["state"], "skills": []}
    asyncio.run(build_chat_agent(RangersConfig(), repo, ws, model=model2,
                                 agent=agent2).ainvoke(
        {"messages": [HumanMessage(content="看一下状态")]}))
    system2 = next(str(c[0].content) for c in model2.seen if "纪律" in str(c[0].content))
    # 看的是 Skill 目录, 不是整个提示词 (流程提示里本来就会出现 injection 字样)
    assert "注入套路" not in system2 and "通用套路" in system2


def test_agent_blocked_request_flow(agent_env):
    """agent 尝试 scope 外 URL → 工具返回 blocked → agent 汇报。"""
    repo, ws, origin = agent_env
    model = ScriptedModel(script=[
        AIMessage(content="test"),  # 意图路由
        AIMessage(content="", tool_calls=[{
            "name": "http_request", "id": "call_1", "type": "tool_call",
            "args": {"method": "GET", "url": "http://evil.example.com/steal"},
        }]),
        AIMessage(content="该 URL 在 scope 外, 已拦截"),
    ])
    agent = build_chat_agent(RangersConfig(), repo, ws, model=model)
    result = asyncio.run(agent.ainvoke(
        {"messages": [HumanMessage(content="看看这个外部站")]}))

    tool_msgs = [m for m in result["messages"] if getattr(m, "type", "") == "tool"]
    assert tool_msgs and "blocked" in tool_msgs[0].content
    assert repo.count_traffic() == 0


def test_plain_chat_routes_away_from_tools(agent_env):
    """核心回归: 普通交流 → 意图路由 chat → 纯对话回复, 任何工具都不被触发。"""
    repo, ws, origin = agent_env
    model = ScriptedModel(script=[
        AIMessage(content="chat"),  # 意图路由
        AIMessage(content="你好! 我是 Rangers 渗透测试助手, 可以聊天也可以测目标。"),
    ])
    agent = build_chat_agent(RangersConfig(), repo, ws, model=model)
    result = asyncio.run(agent.ainvoke(
        {"messages": [HumanMessage(content="你好, 你能做什么?")]}))

    assert "Rangers" in result["messages"][-1].content
    assert repo.count_traffic() == 0  # 没有发任何请求
    assert not any(getattr(m, "tool_calls", None) for m in result["messages"])
    kinds = [e["kind"] for e in repo.list_events(limit=10)]
    assert "http.probe" not in kinds


def test_explicit_continue_skips_intent_model_call(agent_env):
    repo, ws, _ = agent_env
    model = ScriptedModel(script=[AIMessage(content="Nothing else to do")])
    result = asyncio.run(build_chat_agent(RangersConfig(), repo, ws, model=model).ainvoke(
        {"messages": [HumanMessage(content="继续")] }))

    assert result["messages"][-1].content == "Nothing else to do"
    rows = repo.db.execute("SELECT role FROM model_usage").fetchall()
    assert [row["role"] for row in rows] == ["chat"]


def test_classifier_failure_defaults_to_chat(agent_env):
    """分类器 LLM 异常 → 默认 chat, 不误触发工具。"""
    repo, ws, origin = agent_env

    class BoomModel(ScriptedModel):
        def _generate(self, messages, stop=None, run_manager=None, **kwargs):
            raise RuntimeError("api down")

    model = BoomModel(script=[])
    agent = build_chat_agent(RangersConfig(), repo, ws, model=model)
    with pytest.raises(RuntimeError):
        # 分类失败后进入 chat_reply, 同一个坏模型再抛一次 → 整轮失败但不触发工具
        asyncio.run(agent.ainvoke({"messages": [HumanMessage(content="你好")]}))
    assert repo.count_traffic() == 0


def test_intent_parse_and_active_detection(agent_env):
    from rangers.agent_chat.graph import _has_active_test, _parse_intent

    assert _parse_intent("test") == "test"
    assert _parse_intent("  Chat ") == "chat"
    assert _parse_intent("意图: test") == "test"
    assert _parse_intent("随便什么") == "chat"  # 拿不准 → chat

    # 无历史 → 不活跃
    assert _has_active_test([HumanMessage(content="hi")]) is False
    # 上一轮有工具消息 → 活跃 ("继续" 应路由 test)
    assert _has_active_test([
        HumanMessage(content="测一下"),
        AIMessage(content="", tool_calls=[{"name": "http_request",
                                           "args": {}, "id": "c1"}]),
        ToolMessage(content="{}", tool_call_id="c1"),
        AIMessage(content="done"),
    ]) is True

def test_no_react_step_cap(agent_env):
    """移除步数上限: 单轮内 70 步工具迭代不被截断 (旧 REACT_STEPS=60 会中断)。"""
    import asyncio

    from rangers.agent_chat.graph import build_chat_agent

    repo, ws, origin = agent_env
    steps = 70
    script = [AIMessage(content="test")]
    for i in range(steps):
        script.append(AIMessage(content="", tool_calls=[{
            "name": "workspace_status", "id": f"cap{i}", "type": "tool_call", "args": {}}]))
    script.append(AIMessage(content=f"完成 {steps} 步"))
    agent = build_chat_agent(RangersConfig(), repo, ws, model=ScriptedModel(script=script))
    result = asyncio.run(agent.ainvoke(
        {"messages": [HumanMessage(content="连跑很多步")]},
        config={"recursion_limit": 1500}))
    assert f"完成 {steps} 步" in str(result["messages"][-1].content)
    executed = repo.db.execute("SELECT COUNT(*) c FROM tool_execution").fetchone()["c"]
    assert executed >= steps, executed


def test_empty_reply_triggers_bigger_output_budget():
    """思考吃满额度的空回复必须重试 —— 不能等厂商给 finish_reason=length。"""
    from langchain_core.messages import AIMessage

    from rangers.agent_chat.graph import _needs_output_retry

    empty = AIMessage(content="", response_metadata={"finish_reason": "stop"})
    assert _needs_output_retry(empty, 8192) is True
    assert _needs_output_retry(empty, 16384) is True
    assert _needs_output_retry(empty, 32768) is False        # 已到上限, 不再放大

    ok = AIMessage(content="有正文")
    assert _needs_output_retry(ok, 8192) is False
