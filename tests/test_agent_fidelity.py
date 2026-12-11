import asyncio
import json

import pytest
from langchain_core.messages import AIMessage, AIMessageChunk, HumanMessage, ToolMessage
from langchain_core.tools import StructuredTool

from rangers.agent_chat.graph import _has_active_test, _merge_chunks, _repeat_reminder, build_chat_agent
from rangers.agent_chat.research_tools import make_research_tools
from rangers.agent_chat.tools import _cap
from rangers.config import RangersConfig
from rangers.core.runtime import execute_tool
from rangers.core.sessions import SessionLog
from rangers.core.state import StateRepo
from rangers.llm.deepseek import ChatDeepSeek
from tests.test_chat_agent import ScriptedModel


def call(identifier="c", args=None):
    return {"id": identifier, "name": "workspace_status", "args": args or {}}


def test_reasoning_survives_wire_roundtrip():
    model = ChatDeepSeek(model="deepseek-reasoner", api_key="test", base_url="https://example.test")
    assistant = _merge_chunks([
        AIMessageChunk(content="", additional_kwargs={"reasoning_content": "inspect "}),
        AIMessageChunk(content="", additional_kwargs={"reasoning_content": "evidence"}, tool_calls=[call()],
                       response_metadata={"finish_reason": "tool_calls"}),
    ])
    messages = [HumanMessage(content="inspect"), assistant, ToolMessage(content="ok", tool_call_id="c")]
    payload = model._get_request_payload(messages, max_tokens=8192)
    assert payload["messages"][1]["reasoning_content"] == "inspect evidence"
    assert payload["messages"][1]["content"] == ""
    assert payload["max_tokens"] == 8192
    assert "max_completion_tokens" not in payload
    assert assistant.response_metadata["finish_reason"] == "tool_calls"
    plain = model._get_request_payload([AIMessage(content="done", additional_kwargs={"reasoning_content": "private"})])
    assert "reasoning_content" not in plain["messages"][0]


def test_provider_stream_sends_reasoning_back_over_http():
    import httpx
    bodies = []
    def respond(request):
        bodies.append(json.loads(request.content))
        delta = {"role": "assistant", "content": "", "reasoning_content": "inspect first", "tool_calls": [
            {"index": 0, "id": "c", "type": "function", "function": {"name": "workspace_status", "arguments": "{}"}}]}
        if len(bodies) == 2:
            delta = {"role": "assistant", "content": "done"}
        event = {"id": "response", "object": "chat.completion.chunk", "model": "deepseek-reasoner",
                 "choices": [{"index": 0, "delta": delta, "finish_reason": "tool_calls" if len(bodies) == 1 else "stop"}]}
        return httpx.Response(200, headers={"content-type": "text/event-stream"},
                              text="data: " + json.dumps(event) + "\n\ndata: [DONE]\n\n")
    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
            model = ChatDeepSeek(model="deepseek-reasoner", api_key="test", base_url="https://example.test/v1",
                                http_async_client=client, max_retries=0)
            history = [HumanMessage(content="inspect")]
            first = _merge_chunks([c async for c in model.astream(history, max_tokens=8192)])
            history += [first, ToolMessage(content="ok", tool_call_id="c")]
            second = _merge_chunks([c async for c in model.astream(history, max_tokens=8192)])
            assert second.content == "done"
    asyncio.run(run())
    assert len(bodies) == 2
    assert bodies[1]["messages"][1]["reasoning_content"] == "inspect first"
    assert bodies[1]["max_tokens"] == 8192


def test_large_result_is_recoverable_beyond_preview(tmp_path):
    repo = StateRepo(tmp_path / "state.sqlite")
    try:
        original = _cap({"body": "x" * 14000 + "TAIL_EVIDENCE"})
        def large() -> str:
            """Return a large fixture result."""
            return original
        tool = StructuredTool.from_function(large)
        preview = asyncio.run(execute_tool(repo, tool, {"id": "large-1", "name": "large", "args": {}}))
        data = json.loads(preview.content)
        # 源头控水: 上下文里只留结构摘要 + 回读指针, 原文完整留在库里
        assert data["execution_id"] == "large-1"
        assert data["total_characters"] > 4000 and data["digest"]
        assert len(preview.content) < 2000
        reader = next(t for t in make_research_tools(repo, tmp_path, RangersConfig()) if t.name == "tool_result_read")
        chunks, offset = [], 0
        while offset is not None:
            page = reader.invoke({"execution_id": "large-1", "offset": offset, "limit": 997})
            chunks.append(page["text"])
            offset = page["next_offset"]
        assert "".join(chunks) == original
        found = reader.invoke({"execution_id": "large-1", "query": "TAIL_EVIDENCE"})
        assert found["text"].startswith("TAIL_EVIDENCE")
    finally:
        repo.close()


@pytest.mark.parametrize("response", [
    AIMessage(content="partial", tool_calls=[call()], response_metadata={"finish_reason": "length"}),
    AIMessage(content="", invalid_tool_calls=[{"name": "workspace_status", "args": "{", "id": "c", "error": "invalid"}]),
])
def test_incomplete_response_never_executes_tools(tmp_path, response):
    repo = StateRepo(tmp_path / "state.sqlite")
    try:
        model = ScriptedModel(script=[AIMessage(content="test"), response])
        graph = build_chat_agent(RangersConfig(), repo, tmp_path, model=model)
        with pytest.raises(RuntimeError):
            asyncio.run(graph.ainvoke({"messages": [HumanMessage(content="inspect workspace")]}))
        assert repo.db.execute("SELECT COUNT(*) FROM tool_execution").fetchone()[0] == 0
    finally:
        repo.close()


def test_explicit_continue_keeps_tool_route_without_classifier(tmp_path):
    repo = StateRepo(tmp_path / "state.sqlite")
    try:
        history = [HumanMessage(content="inspect"), AIMessage(content="", tool_calls=[call()]),
                   ToolMessage(content="ok", tool_call_id="c"), AIMessage(content="done"),
                   HumanMessage(content="继续")]
        assert _has_active_test(history)
        model = ScriptedModel(script=[AIMessage(content="continued")])
        graph = build_chat_agent(RangersConfig(), repo, tmp_path, model=model)
        result = asyncio.run(graph.ainvoke({"messages": history}))
        assert result["messages"][-1].content == "continued"
        assert [e["role"] for e in SessionLog(repo.db_path).read(kind="model.request")] == ["chat"]
    finally:
        repo.close()


def test_repeat_advice_is_order_independent_and_turn_scoped():
    history = [AIMessage(content="", tool_calls=[call(str(i), {"a": 1, "b": 2} if i % 2 else {"b": 2, "a": 1})]) for i in range(3)]
    assert "3 consecutive" in _repeat_reminder(history)
    assert not _repeat_reminder(history + [HumanMessage(content="do it again")])


def test_cancelled_model_call_is_not_recorded_as_failure(tmp_path, monkeypatch):
    started = asyncio.Event()
    async def cancel(*args, **kwargs):
        started.set()
        await asyncio.Event().wait()
    monkeypatch.setattr("rangers.agent_chat.graph._collect_model", cancel)
    repo = StateRepo(tmp_path / "state.sqlite")
    try:
        graph = build_chat_agent(RangersConfig(), repo, tmp_path, model=ScriptedModel(script=[]))
        async def stop():
            task = asyncio.create_task(graph.ainvoke({"messages": [HumanMessage(content="hello")]}))
            await asyncio.wait_for(started.wait(), timeout=5)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        asyncio.run(stop())
        row = repo.db.execute("SELECT u.status,d.error FROM model_usage u JOIN model_usage_detail d ON u.id=d.id").fetchone()
        assert row["status"] == "cancelled"
        assert row["error"] is None
    finally:
        repo.close()


def test_thinking_only_response_retries_with_bigger_budget(tmp_path):
    """只有思考、没有正文/工具: 自动翻倍重试 (不能直接报错)。"""
    repo = StateRepo(tmp_path / "state.sqlite")
    try:
        thinking = AIMessage(content="", additional_kwargs={"reasoning_content": "thinking only"})
        model = ScriptedModel(script=[AIMessage(content="test"), thinking,
                                      AIMessage(content="重试后正常")])
        graph = build_chat_agent(RangersConfig(), repo, tmp_path, model=model)
        result = asyncio.run(graph.ainvoke({"messages": [HumanMessage(content="inspect workspace")]}))
        assert result["messages"][-1].content == "重试后正常"
        assert repo.db.execute("SELECT COUNT(*) FROM tool_execution").fetchone()[0] == 0
    finally:
        repo.close()
