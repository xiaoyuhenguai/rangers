import asyncio
import json

from langchain_core.messages import AIMessage, HumanMessage

from rangers.agent_chat.context import remember_context
from rangers.agent_chat.control import discovery_tools, workflow_gap
from rangers.agent_chat.graph import build_chat_agent
from rangers.agent_chat.tools import make_tools
from rangers.config import RangersConfig
from rangers.core.capabilities import profile_for, select_tools
from rangers.core.sessions import SessionLog
from tests.test_chat_agent import ScriptedModel, agent_env
from tests.test_chat_workflow import flow_env


def call(name, args, ident):
    return AIMessage(content="", tool_calls=[{"name": name, "args": args, "id": ident}])


def test_explicit_pause_stops_full_workflow(flow_env):
    _, repo, ws, _ = flow_env
    model = ScriptedModel(script=[AIMessage(content="test"),
        call("agent_pause", {"reason": "Need credentials"}, "pause"), AIMessage(content="Waiting")])
    agent = build_chat_agent(RangersConfig(), repo, ws, model=model, workflow=True)
    result = asyncio.run(agent.ainvoke({"messages": [HumanMessage(content="Run")], "goal_scope": "workflow"}))
    assert result["completion"] == "paused"
    assert result["continuation_count"] == 0
    assert "Need credentials" in result["messages"][-1].content


def test_single_operation_is_not_blocked_by_workspace_tasks(flow_env):
    _, repo, ws, _ = flow_env
    model = ScriptedModel(script=[AIMessage(content="test"), AIMessage(content="Status reviewed")])
    result = asyncio.run(build_chat_agent(RangersConfig(), repo, ws, model=model, workflow=True).ainvoke(
        {"messages": [HumanMessage(content="Review status")]}))
    assert result["completion"] == "answered"
    assert workflow_gap(repo, ws)


def test_discovery_cannot_recover_forbidden_capabilities(agent_env):
    repo, ws, _ = agent_env
    allowed = select_tools(make_tools(repo, ws, RangersConfig()), profile_for("sweep"))
    search, _ = discovery_tools(allowed)
    assert search.invoke({"query": "browser http_request run_script"})["loaded"] == []


def test_tool_schema_is_complete_and_stable_across_invocations(agent_env):
    """工具表从第一轮就完整, 且跨轮次一字不差 (它在请求第 0 位, 增减会作废整段前缀)。"""
    repo, ws, _ = agent_env
    model = ScriptedModel(script=[AIMessage(content="first"), AIMessage(content="second")] * 5)
    agent = build_chat_agent(RangersConfig(), repo, ws, model=model, force_test=True)
    asyncio.run(agent.ainvoke({"messages": [HumanMessage(content="Find browser tools")],
                               "goal_scope": "turn"}))
    asyncio.run(agent.ainvoke({"messages": [HumanMessage(content="Fresh request")],
                               "goal_scope": "turn"}))
    requests = [r for r in SessionLog(repo.db_path).read(kind="model.request")
                if r["role"] == "chat" and r.get("tools")]
    assert len(requests) >= 2
    names = [{t["function"]["name"] for t in r["tools"]} for r in requests]
    assert "browse_snapshot" in names[0]          # 不用 tool_search 才可见
    assert names[0] == names[1]                   # 跨轮次不增不减

    assert len(names[0]) >= 60                     # 一次绑全, 不留"以后补绑"的余地


def test_memory_separates_candidates_attempts_and_identity_secrets(agent_env):
    repo, _, _ = agent_env
    finding_id = repo.add_finding("Unverified", "sqli")
    repo.record_ledger("node", "sqli", "boolean", "negative", note="One trial only")
    repo.db.execute("INSERT INTO http_session(name,identity,cookies_json) VALUES (?,?,?)",
                    ("user-a", "ordinary user", '[{"token":"SECRET"}]'))
    repo.db.execute("INSERT INTO hypothesis_refutation VALUES (?,?,?)", ("hyp", "traffic-1", "No difference"))
    repo.db.commit()
    memory = remember_context(repo, [HumanMessage(content="Check access")])
    assert not memory["verified_facts"]
    assert memory["candidate_findings"][0]["id"] == finding_id
    assert memory["recent_attempts"][0]["result"] == "negative"
    assert memory["refuted_hypotheses"][0]["traffic_id"] == "traffic-1"
    assert memory["identity_refs"][0]["name"] == "user-a"
    assert "SECRET" not in json.dumps(memory)


def test_pause_skips_remaining_calls_in_same_batch(agent_env):
    repo, ws, origin = agent_env
    pause = call("agent_pause", {"reason": "Need approval"}, "pause")
    pause.tool_calls += call("http_request", {"method": "GET", "url": origin}, "after-pause").tool_calls
    model = ScriptedModel(script=[AIMessage(content="test"), pause])
    result = asyncio.run(build_chat_agent(RangersConfig(), repo, ws, model=model).ainvoke(
        {"messages": [HumanMessage(content="Run")]}))
    assert result["completion"] == "paused"
    assert repo.count_traffic() == 0
    assert any("not_executed" in str(m.content) for m in result["messages"])


def test_interrupted_pause_does_not_execute_pending_side_effect(agent_env):
    from langchain_core.messages import ToolMessage
    repo, ws, origin = agent_env
    pause = call("agent_pause", {"reason": "Need approval"}, "paused")
    pause.tool_calls += call("http_request", {"method": "GET", "url": origin}, "pending").tool_calls
    history = [HumanMessage(content="Run"), pause,
               ToolMessage(content='{"paused":true,"reason":"Need approval"}', tool_call_id="paused")]
    result = asyncio.run(build_chat_agent(RangersConfig(), repo, ws, model=ScriptedModel(script=[])).ainvoke(
        {"messages": history}))
    assert result["completion"] == "paused"
    assert repo.count_traffic() == 0


def test_resume_restores_discovered_schemas(agent_env):
    from rangers.core.runtime import load_checkpoint
    repo, ws, _ = agent_env
    first = ScriptedModel(script=[AIMessage(content="test"),
        call("tool_search", {"query": "browse_snapshot"}, "discover"), AIMessage(content="Ready")])
    asyncio.run(build_chat_agent(RangersConfig(), repo, ws, model=first).ainvoke(
        {"messages": [HumanMessage(content="Load browser tools")]}))
    history = load_checkpoint(repo) + [HumanMessage(content="Continue the inspection")]
    second = ScriptedModel(script=[AIMessage(content="test"), AIMessage(content="Resumed")])
    asyncio.run(build_chat_agent(RangersConfig(), repo, ws, model=second).ainvoke({"messages": history}))
    request = SessionLog(repo.db_path).read(kind="model.request")[-1]
    assert "browse_snapshot" in {t["function"]["name"] for t in request["tools"]}


def test_desktop_respects_runtime_pause(agent_env):
    from rangers.desktop.chat_service import ChatSession
    repo, ws, _ = agent_env
    session = ChatSession(repo, ws, RangersConfig(), workflow=True)
    session.auto_drive = True

    class Stream:
        async def astream(self, state, **kwargs):
            assert state["goal_scope"] == "workflow"
            yield "values", {"messages": state["messages"], "completion": "paused"}

    asyncio.run(session._astream(Stream(), [HumanMessage(content="Run")], 0))
    assert not session.auto_drive


def test_full_completion_requires_evidence_and_report(flow_env, monkeypatch):
    _, repo, ws, _ = flow_env
    for task in repo.list_tasks():
        repo.complete_task(task["id"], "done", "setup")
    assert "No attack plan" in workflow_gap(repo, ws)
    monkeypatch.setattr("rangers.graph.guards.final_report_gate", lambda *args: None)
    assert "report" in workflow_gap(repo, ws)
    (ws / "reports" / "butian-submission.json").write_text("{}", encoding="utf-8")
    assert workflow_gap(repo, ws) is None
    model = ScriptedModel(script=[AIMessage(content="test"), AIMessage(content="Complete")])
    result = asyncio.run(build_chat_agent(RangersConfig(), repo, ws, model=model, workflow=True).ainvoke(
        {"messages": [HumanMessage(content="Run")], "goal_scope": "workflow"}))
    assert result["completion"] == "completed"


def test_continue_retains_full_workflow_scope_without_pinning_internal_prompts(flow_env):
    _, repo, ws, _ = flow_env
    history = [HumanMessage(content="走完整流程"), AIMessage(content="Paused"), HumanMessage(content="继续")]
    model = ScriptedModel(script=[AIMessage(content="test")] + [AIMessage(content="Next stage") for _ in range(3)])
    result = asyncio.run(build_chat_agent(RangersConfig(), repo, ws, model=model, workflow=True).ainvoke(
        {"messages": history}))
    assert result["completion"] == "paused"
    assert result["continuation_count"] == 2
    assert [m.content for m in result["messages"] if isinstance(m, HumanMessage)] == ["走完整流程", "继续"]


def test_desktop_error_does_not_restart_auto_drive(agent_env):
    from rangers.desktop.chat_service import ChatSession
    repo, ws, _ = agent_env
    session = ChatSession(repo, ws, RangersConfig(), workflow=True)
    session.auto_drive = True

    class Broken:
        async def astream(self, *args, **kwargs):
            raise RuntimeError("model unavailable")
            yield

    session._agent = Broken()
    session._ensure_agent = lambda: session._agent      # 本用例只验证错误处理, 不重建 agent
    session._run("Run")
    assert not session.auto_drive
    assert "model unavailable" in session.error
