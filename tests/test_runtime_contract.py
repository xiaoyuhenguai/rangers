import asyncio
import json
import threading

import pytest
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_core.tools import StructuredTool

from rangers.agent_chat.graph import build_chat_agent
from rangers.config import RangersConfig
from rangers.core.runtime import WorkspaceLease, checkpoint, execute_tool, load_checkpoint
from rangers.core.state import StateRepo
from rangers.graph.build import build_app, run_workflow
from rangers.llm.budget import TokenBudget
from tests.test_chat_agent import ScriptedModel


@pytest.fixture
def repo(tmp_path):
    value = StateRepo(tmp_path / "s.sqlite")
    yield value
    value.close()


def test_workspace_lease_excludes_other_executor(repo):
    with WorkspaceLease(repo.db_path):
        with pytest.raises(RuntimeError, match="active executor"):
            with WorkspaceLease(repo.db_path):
                pass
    with WorkspaceLease(repo.db_path):
        pass


def test_budget_reservation_survives_restart(repo):
    budget = TokenBudget(repo)
    first = budget.reserve("classifier", 30, 20, calls=2, tokens=100)
    budget.settle(first, 40)
    second = TokenBudget(repo).reserve("planner", 30, 30, calls=2, tokens=100)
    with pytest.raises(RuntimeError, match="budget"):
        TokenBudget(repo).reserve("retry", 1, 1, calls=2, tokens=100)
    assert repo.db.execute("SELECT reserved FROM model_usage WHERE id=?", (second,)).fetchone()["reserved"] == 60


def test_turn_budget_resets_limits_without_erasing_workspace_accounting(repo):
    historical = TokenBudget(repo).reserve("old-turn", 20, 10)
    TokenBudget(repo).settle(historical, 25)

    budget = TokenBudget(repo)
    budget.begin_window()
    first = budget.reserve("classifier", 30, 20, calls=1, tokens=100)
    budget.settle(first, 40)
    with pytest.raises(RuntimeError, match="budget"):
        budget.reserve("retry", 1, 1, calls=1, tokens=100)

    assert budget.summary()["calls"] == 2
    assert budget.summary()["actual_tokens"] == 65


def test_chat_turn_budget_allows_checkpointed_followup(repo, tmp_path):
    model = ScriptedModel(script=[
        AIMessage(content="chat"), AIMessage(content="first answer"),
        AIMessage(content="chat"), AIMessage(content="second answer"),
    ])
    cfg = RangersConfig()
    cfg.runtime.budget_enabled = True
    cfg.runtime.budget_scope = "turn"
    cfg.runtime.max_model_calls = 2
    cfg.runtime.max_model_tokens = 100_000
    cfg.runtime.max_output_tokens = 128
    agent = build_chat_agent(cfg, repo, tmp_path, model=model)

    asyncio.run(agent.ainvoke({"messages": [HumanMessage(content="first question")]}))
    history = load_checkpoint(repo) + [HumanMessage(content="second question")]
    asyncio.run(agent.ainvoke({"messages": history}))

    assert repo.db.execute("SELECT COUNT(*) FROM model_usage").fetchone()[0] == 4


def test_history_search_recovers_full_checkpoint_message(repo, tmp_path):
    from rangers.agent_chat.research_tools import make_research_tools

    original = "Earlier user constraint: " + ("important detail " * 40) + "ARCHIVE_MARKER keep this exact rule"
    checkpoint(repo, [HumanMessage(content=original)])
    tool = next(t for t in make_research_tools(repo, tmp_path, RangersConfig())
                if t.name == "history_search")

    result = tool.invoke({"query": "ARCHIVE_MARKER"})

    assert result["matches"][0]["content"] == original
    assert result["checkpoint_messages"] == 1


def test_tool_result_reused_and_unknown_not_repeated(repo):
    calls = []
    def operation(value: int) -> dict:
        """Record a test operation."""
        calls.append(value)
        return {"ok": True}
    tool = StructuredTool.from_function(operation)
    call = {"id": "call1", "name": "operation", "args": {"value": 1}}
    first = asyncio.run(execute_tool(repo, tool, call))
    second = asyncio.run(execute_tool(repo, tool, call))
    assert first.content == second.content and calls == [1]
    repo.db.execute("INSERT INTO tool_execution VALUES ('unknown','operation','{\"value\": 2}','running',NULL)")
    repo.db.commit()
    result = asyncio.run(execute_tool(repo, tool, {"id": "unknown", "name": "operation", "args": {"value": 2}}))
    assert json.loads(result.content)["result"] == "unknown"
    assert calls == [1]


def test_model_wait_boundary_checkpoint_keeps_paired_calls(repo, tmp_path):
    model = ScriptedModel(script=[AIMessage(content="test"), AIMessage(content="", tool_calls=[{
        "name": "workspace_status", "id": "state-1", "args": {}, "type": "tool_call"}]), AIMessage(content="paused")])
    cfg = RangersConfig()
    cfg.runtime.budget_enabled = True  # 断言 model_usage 留档
    agent = build_chat_agent(cfg, repo, tmp_path, model=model)
    result = asyncio.run(agent.ainvoke({"messages": [HumanMessage(content="status")]}))
    stored = load_checkpoint(repo)
    assert any(isinstance(m, AIMessage) and m.tool_calls for m in stored)
    assert any(isinstance(m, ToolMessage) and m.tool_call_id == "state-1" for m in stored)
    assert result["messages"][-1].content == "paused"
    assert repo.db.execute("SELECT COUNT(*) AS n FROM model_usage").fetchone()["n"] == 3


def test_resume_unknown_tool_produces_paired_result_without_execution(repo, tmp_path):
    ai = AIMessage(content="", tool_calls=[{"name": "http_request", "id": "lost", "args": {"method": "POST", "url": "http://t/write"}, "type": "tool_call"}])
    repo.db.execute("INSERT INTO tool_execution VALUES (?,?,?,'running',NULL)",
                    ("lost", "http_request", json.dumps(ai.tool_calls[0]["args"], sort_keys=True)))
    repo.db.commit()
    checkpoint(repo, [HumanMessage(content="run"), ai])
    model = ScriptedModel(script=[AIMessage(content="unknown; paused")])
    agent = build_chat_agent(RangersConfig(), repo, tmp_path, model=model)
    result = asyncio.run(agent.ainvoke({"messages": load_checkpoint(repo)}))
    assert repo.count_traffic() == 0
    tool = next(m for m in result["messages"] if isinstance(m, ToolMessage))
    assert json.loads(tool.content)["result"] == "unknown"


def test_agent_default_does_not_fall_back_without_model(repo, tmp_path, monkeypatch):
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    with pytest.raises((ValueError, RuntimeError)):
        run_workflow(build_app(repo, tmp_path, RangersConfig()))


def test_cancel_sync_tool_retains_lease_until_worker_finishes(repo):
    from rangers.core.runtime import ACTIVE_CANCEL

    started, cancelling, release = (threading.Event() for _ in range(3))
    calls = []

    def operation() -> dict:
        """Simulate a worker with cooperative cleanup."""
        calls.append(1)
        signal = ACTIVE_CANCEL.get()
        started.set()
        if signal.wait(5):
            cancelling.set()
        release.wait(5)
        return {"ok": True}

    tool = StructuredTool.from_function(operation)
    call = {"id": "cancel-sync", "name": "operation", "args": {}}

    async def scenario():
        async def run():
            with WorkspaceLease(repo.db_path):
                return await execute_tool(repo, tool, call)

        task = asyncio.create_task(run())
        try:
            assert await asyncio.to_thread(started.wait, 2)
            task.cancel()
            assert await asyncio.to_thread(cancelling.wait, 2)
            assert not task.done()
            with pytest.raises(RuntimeError, match="active executor"):
                with WorkspaceLease(repo.db_path):
                    pass
        finally:
            release.set()
            with pytest.raises(asyncio.CancelledError):
                await task

    asyncio.run(scenario())
    result = asyncio.run(execute_tool(repo, tool, call))
    assert json.loads(result.content)["ok"]
    assert calls == [1]


def test_desktop_preserves_checkpoint_ahead_of_stream(repo, tmp_path):
    from rangers.core.runtime import LeasedGraph
    from rangers.desktop.chat_service import ChatSession

    saved = [HumanMessage(content="run"), AIMessage(content="", tool_calls=[{
        "id": "saved-call", "name": "workspace_status", "args": {}}]),
        ToolMessage(content="{}", tool_call_id="saved-call")]

    class InterruptedGraph:
        async def astream(self, state, **kwargs):
            yield "values", state
            checkpoint(repo, saved)
            raise RuntimeError("stream interrupted after persistence")

    session = ChatSession(repo, tmp_path, RangersConfig())
    session._ensure_agent = lambda: LeasedGraph(InterruptedGraph(), repo)
    session._run("run")
    restored = ChatSession(repo, tmp_path, RangersConfig())
    assert len(restored.messages) == 3
    assert isinstance(restored.messages[-1], ToolMessage)
    assert restored.messages[-1].tool_call_id == "saved-call"


def test_plain_chat_checkpoint_survives_restart(repo, tmp_path):
    model = ScriptedModel(script=[AIMessage(content="chat"), AIMessage(content="hello")])
    graph = build_chat_agent(RangersConfig(), repo, tmp_path, model=model)
    asyncio.run(graph.ainvoke({"messages": [HumanMessage(content="hi")]}))
    assert [m.content for m in load_checkpoint(repo)] == ["hi", "hello"]


@pytest.mark.parametrize("cancel_task", [False, True])
def test_model_wait_cancellation_preserves_input_and_budget(repo, tmp_path, cancel_task):
    from rangers.core.runtime import ACTIVE_CANCEL

    async def scenario():
        started, stopped = asyncio.Event(), asyncio.Event()
        signals = []

        class WaitingModel(ScriptedModel):
            async def _astream(self, messages, **kwargs):
                signals.append(ACTIVE_CANCEL.get())
                started.set()
                try:
                    await asyncio.Future()
                finally:
                    stopped.set()
                yield

        cfg = RangersConfig()
        cfg.runtime.budget_enabled = True  # 该用例断言 model_usage 留档
        graph = build_chat_agent(cfg, repo, tmp_path, model=WaitingModel(script=[]))
        task = asyncio.create_task(graph.ainvoke({"messages": [HumanMessage(content="hi")]}))
        await asyncio.wait_for(started.wait(), 2)
        if cancel_task:
            task.cancel()
        else:
            signals[0].set()
        with pytest.raises(asyncio.CancelledError if cancel_task else RuntimeError):
            await asyncio.wait_for(task, 2)
        assert stopped.is_set()

    asyncio.run(scenario())
    assert [m.content for m in load_checkpoint(repo)] == ["hi"]
    usage = repo.db.execute("SELECT * FROM model_usage").fetchone()
    assert usage["status"] == ("cancelled" if cancel_task else "unknown")
    assert usage["reserved"] > 0
    with WorkspaceLease(repo.db_path):
        pass


def test_resume_pairs_tool_results_before_new_user_message(repo, tmp_path):
    class StrictModel(ScriptedModel):
        def _generate(self, messages, stop=None, run_manager=None, **kwargs):
            for index, message in enumerate(messages):
                if isinstance(message, AIMessage) and message.tool_calls:
                    following = messages[index + 1:index + 1 + len(message.tool_calls)]
                    assert all(isinstance(m, ToolMessage) for m in following)
                    assert {m.tool_call_id for m in following} == {c["id"] for c in message.tool_calls}
            return super()._generate(messages, stop=stop, run_manager=run_manager, **kwargs)

    pending = AIMessage(content="", tool_calls=[{
        "id": "pending-status", "name": "workspace_status", "args": {}}])
    messages = [HumanMessage(content="status"), pending, HumanMessage(content="continue")]
    graph = build_chat_agent(RangersConfig(), repo, tmp_path,
                             model=StrictModel(script=[AIMessage(content="paused")]))
    result = asyncio.run(graph.ainvoke({"messages": messages}))
    assert isinstance(result["messages"][2], ToolMessage)
    assert result["messages"][3].content == "continue"


def test_desktop_early_stop_closes_stream_and_releases_lease(repo, tmp_path):
    from rangers.core.runtime import ACTIVE_CANCEL, LeasedGraph
    from rangers.desktop.chat_service import ChatSession

    closed = []

    class ValuesGraph:
        async def astream(self, state, **kwargs):
            try:
                yield "values", state
                await asyncio.sleep(30)
            finally:
                assert ACTIVE_CANCEL.get() is not None
                assert repo.db.execute("SELECT 1 FROM workspace_lease WHERE id=1").fetchone()
                closed.append(True)

    async def scenario():
        session = ChatSession(repo, tmp_path, RangersConfig())
        session._stop = True
        await session._astream(LeasedGraph(ValuesGraph(), repo), [HumanMessage(content="run")], 0)
        assert closed == [True]
        assert ACTIVE_CANCEL.get() is None
        with WorkspaceLease(repo.db_path):
            pass

    asyncio.run(scenario())
