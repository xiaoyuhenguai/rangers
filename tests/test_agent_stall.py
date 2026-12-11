import asyncio
import json

import pytest
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage

from rangers.agent_chat.graph import build_chat_agent
from rangers.agent_chat.stall import decode_result, failure_key, intervention
from rangers.config import RangersConfig
from rangers.core.runtime import checkpoint, load_checkpoint
from rangers.core.sessions import SessionLog
from tests.test_chat_agent import ScriptedModel, agent_env


def call(ident, name="http_request", **args):
    return AIMessage(content="", tool_calls=[{"id": ident, "name": name, "args": args or {
        "method": "GET", "url": "http://outside.invalid/"}}])


def test_repeated_blocked_call_replans_then_pauses_without_reexecution(agent_env):
    repo, ws, _ = agent_env
    model = ScriptedModel(script=[AIMessage(content="test")] + [call(str(i)) for i in range(4)])
    result = asyncio.run(build_chat_agent(RangersConfig(), repo, ws, model=model).ainvoke(
        {"messages": [HumanMessage(content="Test")]}))
    assert result["completion"] == "paused"
    assert repo.db.execute("SELECT COUNT(*) FROM tool_execution").fetchone()[0] == 2
    assert repo.count_traffic() == 0
    events = SessionLog(repo.db_path).read(kind="agent.stall")
    assert [e["action"] for e in events] == ["replan", "pause"]
    assert events[0]["evidence_call_ids"] == ["0", "1"]
    requests = SessionLog(repo.db_path).read(kind="model.request")
    # 改道提醒属于"每步易变"内容, 按缓存亲和设计放在尾部消息 (不再拼进 system)
    texts = [str(m.get("data", {}).get("content", "")) for m in requests[-1]["messages"]]
    assert any("Runtime local replan required" in text for text in texts)
    assert sum(isinstance(m, HumanMessage) for m in result["messages"]) == 1


def test_changed_input_executes_after_replan(agent_env):
    repo, ws, origin = agent_env
    model = ScriptedModel(script=[AIMessage(content="test"), call("a"), call("b"), call("c"),
        call("fixed", method="GET", url=origin), AIMessage(content="Baseline captured")])
    result = asyncio.run(build_chat_agent(RangersConfig(), repo, ws, model=model).ainvoke(
        {"messages": [HumanMessage(content="Inspect the authorized target")]}))
    assert result["completion"] == "answered"
    assert repo.count_traffic() == 1
    assert [e["action"] for e in SessionLog(repo.db_path).read(kind="agent.stall")] == ["replan"]


def test_independent_get_batch_runs_concurrently(agent_env, monkeypatch):
    import threading
    from langchain_core.tools import StructuredTool

    repo, ws, _ = agent_env
    rendezvous = threading.Barrier(2)
    lock = threading.Lock()
    active = 0
    max_active = 0

    def http_request(method: str, url: str) -> dict:
        nonlocal active, max_active
        with lock:
            active += 1
            max_active = max(max_active, active)
        rendezvous.wait(timeout=3)
        with lock:
            active -= 1
        return {"status": 200, "url": url}

    tool = StructuredTool.from_function(
        http_request, name="http_request", description="Scoped test HTTP request")
    monkeypatch.setattr("rangers.agent_chat.tools.make_tools", lambda *_args: [tool])
    batch = call("one", method="GET", url="http://target.test/one")
    batch.tool_calls += call("two", method="GET", url="http://target.test/two").tool_calls
    model = ScriptedModel(script=[AIMessage(content="test"), batch, AIMessage(content="done")])

    result = asyncio.run(build_chat_agent(RangersConfig(), repo, ws, model=model).ainvoke(
        {"messages": [HumanMessage(content="Inspect the authorized target")]}))

    assert result["messages"][-1].content == "done"
    assert max_active == 2
    assert repo.db.execute("SELECT COUNT(*) FROM tool_execution").fetchone()[0] == 2


def test_replan_defers_rest_of_batch_with_paired_results(agent_env):
    repo, ws, origin = agent_env
    batch = call("c")
    batch.tool_calls += call("deferred", method="GET", url=origin).tool_calls
    model = ScriptedModel(script=[AIMessage(content="test"), call("a"), call("b"), batch,
                                 call("d")])
    result = asyncio.run(build_chat_agent(RangersConfig(), repo, ws, model=model).ainvoke(
        {"messages": [HumanMessage(content="Test")]}))
    assert result["completion"] == "paused"
    assert repo.count_traffic() == 0
    answer = next(m for m in result["messages"] if isinstance(m, ToolMessage) and m.tool_call_id == "deferred")
    assert answer.additional_kwargs["rangers_stall_skip"]


@pytest.mark.parametrize("payload", [
    {"result": "negative"}, {"ok": True}, {"status": 500, "body": "error"},
    {"blocked": 2, "errors": ["one URL failed"]}, {"events": []}, {"truncated": True},
    {"ok": True, "error": "non-fatal warning"}, {"result": "negative", "error": "diagnostic"},
])
def test_non_failure_is_not_stall(payload, agent_env):
    repo, _, _ = agent_env
    messages = [HumanMessage(content="Run")]
    for i in range(6):
        messages += [call(str(i)), ToolMessage(content=json.dumps(payload), tool_call_id=str(i))]
    assert intervention(repo, messages, call("next").tool_calls[0]) is None


def test_result_or_operation_change_resets_streak(agent_env):
    repo, _, _ = agent_env
    messages = [HumanMessage(content="Run"), call("a"),
                ToolMessage(content='{"error":"first"}', tool_call_id="a"), call("b"),
                ToolMessage(content='{"error":"second"}', tool_call_id="b")]
    assert intervention(repo, messages, call("c").tool_calls[0]) is None
    messages += [call("read", name="workspace_status", detail=True), ToolMessage(content='{}', tool_call_id="read")]
    assert intervention(repo, messages, call("c").tool_calls[0]) is None


def test_new_user_turn_resets_but_checkpoint_restores_replan(agent_env):
    repo, ws, _ = agent_env
    model = ScriptedModel(script=[AIMessage(content="test"), call("a"), call("b"), call("c"), AIMessage(content="Need input")])
    asyncio.run(build_chat_agent(RangersConfig(), repo, ws, model=model).ainvoke(
        {"messages": [HumanMessage(content="Run")]}))
    history = load_checkpoint(repo)
    decision = intervention(repo, history, call("d").tool_calls[0])
    assert decision["action"] == "pause"
    assert intervention(repo, history + [HumanMessage(content="Retry now")], call("d").tool_calls[0]) is None


def test_raw_full_result_used_instead_of_truncated_preview(agent_env):
    repo, _, _ = agent_env
    history = [HumanMessage(content="Run")]
    for ident in ("a", "b"):
        operation = call(ident)
        repo.db.execute("INSERT INTO tool_execution VALUES (?,?,?,'finished',?)", (
            ident, "http_request", json.dumps(operation.tool_calls[0]["args"]),
            json.dumps({"content": json.dumps({"error": "same failure"}), "execution_id": ident})))
        history += [operation, ToolMessage(content='{"truncated":true}', tool_call_id=ident)]
    repo.db.commit()
    assert intervention(repo, history, call("c").tool_calls[0])["action"] == "replan"
    assert intervention(repo, history, call("a").tool_calls[0]) is None


def test_wrapped_and_malformed_payloads():
    assert failure_key(decode_result('{"content":"{\\"blocked\\":true}","execution_id":"x"}'))[0] == "blocked"
    assert decode_result("not json") == {}


def test_interrupted_batch_does_not_execute_deferred_operations(agent_env):
    repo, ws, origin = agent_env
    history = [HumanMessage(content="Run")]
    for ident in ("a", "b"):
        history += [call(ident), ToolMessage(content='{"blocked":true,"reason":"scope"}', tool_call_id=ident)]
    batch = call("c")
    batch.tool_calls += call("deferred", method="GET", url=origin).tool_calls
    decision = intervention(repo, history, batch.tool_calls[0])
    history += [batch, ToolMessage(content=json.dumps(decision), tool_call_id="c",
                                  additional_kwargs={"rangers_stall": decision})]
    checkpoint(repo, history)
    model = ScriptedModel(script=[call("d")])
    result = asyncio.run(build_chat_agent(RangersConfig(), repo, ws, model=model).ainvoke(
        {"messages": load_checkpoint(repo)}))
    assert result["completion"] == "paused"
    assert repo.count_traffic() == 0
    assert repo.db.execute("SELECT COUNT(*) FROM tool_execution").fetchone()[0] == 0


def test_execution_errors_are_distinct_from_blocked_results(agent_env, monkeypatch):
    from langchain_core.tools import tool
    from rangers.agent_chat import tools
    repo, ws, _ = agent_env

    @tool
    def broken() -> dict:
        """Fail deterministically without side effects."""
        raise ValueError("bad argument")

    monkeypatch.setattr(tools, "make_tools", lambda *args: [broken])
    script = [AIMessage(content="test")]
    script += [AIMessage(content="", tool_calls=[{"name": "broken", "args": {}, "id": str(i)}]) for i in range(4)]
    result = asyncio.run(build_chat_agent(RangersConfig(), repo, ws, model=ScriptedModel(script=script)).ainvoke(
        {"messages": [HumanMessage(content="Run")]}))
    assert result["completion"] == "paused"
    assert SessionLog(repo.db_path).read(kind="agent.stall")[0]["failure_kind"] == "execution_error"
    assert repo.db.execute("SELECT COUNT(*) FROM tool_execution").fetchone()[0] == 2
