import asyncio
import json
import threading
import time

import pytest
from langchain_core.messages import AIMessage, HumanMessage, messages_to_dict

from rangers.agent_chat.graph import build_chat_agent
from rangers.config import RangersConfig
from rangers.core.capabilities import profile_for, select_tools
from rangers.core.jobs import JobManager, check_job_cancelled
from rangers.core.paths import DB_NAME
from rangers.core.runtime import WorkspaceLease, checkpoint, load_checkpoint
from rangers.core.sessions import SessionLog
from rangers.core.state import StateRepo
from rangers.desktop.chat_service import ChatSession
from tests.test_chat_agent import ScriptedModel


@pytest.fixture
def repo(tmp_path):
    value = StateRepo(tmp_path / DB_NAME)
    yield value
    value.close()


def _register_fixture_project(server, monkeypatch, tmp_path) -> None:
    """把临时 workspace 注册成项目 —— /api/tasks/<path>/... 现在要求任务有归属证据
    (已注册项目下的目录, 或带 .rangers-task.json 的 workspace), 否则 404。"""
    monkeypatch.setattr(server, "_load_registry", lambda: {"projects": [
        {"id": "fixture", "name": "fixture", "path": str(tmp_path), "kind": "disk"}]})


def test_sse_broadcast_resume_and_restart(repo, tmp_path, monkeypatch):
    from rangers.desktop import server
    session = ChatSession(repo, tmp_path, RangersConfig())
    first = session._emit({"type": "assistant", "content": "one"})
    second = session._emit({"type": "assistant", "content": "two"})
    monkeypatch.setattr(server, "_apply_path_config", lambda: None)
    monkeypatch.setattr(server.STATE, "session_for", lambda ws: session)
    _register_fixture_project(server, monkeypatch, tmp_path)
    app = server.create_desktop_app()
    route = next(r.endpoint for r in app.routes if r.path.endswith("/chat/stream"))

    async def consume(after=0, header=None):
        response = route(str(tmp_path), after=after, last_event_id=header)
        return "".join([part async for part in response.body_iterator])

    async def both():
        return await asyncio.gather(consume(), consume())

    a, b = asyncio.run(both())
    assert a == b and '"one"' in a and '"two"' in a
    resumed = asyncio.run(consume(header=str(first["seq"])))
    assert '"one"' not in resumed and f'id: {second["seq"]}' in resumed
    restored = ChatSession(repo, tmp_path, RangersConfig())
    assert [e["content"] for e in restored.snapshot()["events"]] == ["one", "two"]
    assert restored._emit({"type": "assistant", "content": "three"})["seq"] > second["seq"]


def test_checkpoint_deltas_preserve_legacy_and_clear(repo, tmp_path):
    original = [HumanMessage(content="legacy")]
    repo.db.execute("INSERT INTO agent_checkpoint VALUES (1,?)", (json.dumps(messages_to_dict(original)),))
    repo.db.commit()
    assert load_checkpoint(repo)[0].content == "legacy"
    checkpoint(repo, original)
    checkpoint(repo, original + [AIMessage(content="reply")])
    events = SessionLog(repo.db_path).read(kind="model.checkpoint")
    assert [(e["start"], len(e["messages"])) for e in events] == [(0, 1), (1, 1)]
    assert [m.content for m in load_checkpoint(repo)] == ["legacy", "reply"]
    checkpoint(repo, [])
    assert load_checkpoint(repo) == []
    from rangers.desktop.chat_service import HISTORY_FILE
    (tmp_path / HISTORY_FILE).write_text(json.dumps([{"role": "user", "content": "stale"}]), encoding="utf-8")
    restored = ChatSession(repo, tmp_path, RangersConfig())
    assert restored.messages == []


def test_retry_restores_saved_parameters_after_restart(repo, tmp_path, monkeypatch):
    from rangers.desktop import server, task_types
    from rangers.core import jobs
    descriptor = {"type_id": "mobile", "form": {"input": "fixture.apk"}}
    SessionLog(repo.db_path).append("job.state", {"state": "failed", "descriptor": descriptor})
    manager = JobManager()
    monkeypatch.setattr(jobs, "JOBS", manager)
    monkeypatch.setattr(server, "_apply_path_config", lambda: None)
    monkeypatch.setattr(server.STATE, "current_cfg", lambda: RangersConfig())
    _register_fixture_project(server, monkeypatch, tmp_path)
    received = []

    def handler(parent, form):
        received.append((parent, form))
        return {"ws": tmp_path, "deferred": {"label": "retry", "work": lambda *args: None}}

    monkeypatch.setitem(task_types._HANDLERS, "mobile", handler)
    app = server.create_desktop_app()
    route = next(r.endpoint for r in app.routes if r.path.endswith("/analysis/retry"))
    assert route(str(tmp_path)) == {"ok": True, "retry_mode": "restart"}
    wait_job(manager, tmp_path)
    assert received == [(tmp_path.parent, {"input": "fixture.apk", "name": tmp_path.name})]
    assert manager.status(tmp_path)["state"] == "done"


def test_usage_is_recorded_without_budget_enforcement(repo, tmp_path):
    cfg = RangersConfig()
    cfg.runtime.max_model_calls = 0
    model = ScriptedModel(script=[AIMessage(content="chat"), AIMessage(content="reply",
        usage_metadata={"input_tokens": 10, "output_tokens": 4, "total_tokens": 14})])
    agent = build_chat_agent(cfg, repo, tmp_path, model=model)
    asyncio.run(agent.ainvoke({"messages": [HumanMessage(content="hello")]}))
    rows = repo.db.execute("SELECT * FROM model_usage").fetchall()
    assert len(rows) == 2 and any(r["actual"] == 14 for r in rows)
    requests = SessionLog(repo.db_path).read(kind="model.request")
    assert len(requests) == 2 and requests[-1]["messages"][-1]["data"]["content"] == "hello"


def test_profiles_trim_tools_without_losing_evidence_access(repo, tmp_path):
    from rangers.agent_chat.tools import make_tools
    tools = make_tools(repo, tmp_path, RangersConfig())
    api = {t.name for t in select_tools(tools, profile_for("apitest"))}
    recon = {t.name for t in select_tools(tools, profile_for("recon"))}
    assert {"http_request", "request_replay", "tool_result_read"} <= api
    assert "browse_click" not in api
    assert {"workspace_status", "knowledge_read", "tool_result_read"} <= recon
    assert "http_request" not in recon and "run_script" not in recon
    assert len(recon) < len(api) < len(tools)


@pytest.mark.parametrize("enabled,explicit,expected", [(False, None, None), (True, None, "http://127.0.0.1:9999"), (True, "http://127.0.0.1:8888", "http://127.0.0.1:8888")])
def test_recon_proxy_modes(monkeypatch, enabled, explicit, expected, tmp_path):
    from rangers.modules.recon import service
    cfg = RangersConfig()
    cfg.proxy.outbound = "http://127.0.0.1:9999"
    monkeypatch.setattr(service, "load_config", lambda: cfg)
    seen = []
    monkeypatch.setattr(service, "_recon_one", lambda *a, **kw: seen.append(kw["proxy"]) or {})
    service.run_recon(["example.test"], tmp_path, proxy=explicit, use_proxy=enabled, engine=object(), client=object())
    assert seen == [expected]


def wait_job(manager, ws):
    deadline = time.monotonic() + 5
    while manager.running(ws) and time.monotonic() < deadline:
        time.sleep(.01)
    assert not manager.running(ws)
    return manager.status(ws)


def test_jobs_cancel_keeps_lease_until_worker_finishes(repo, tmp_path):
    manager = JobManager()
    entered, finish = threading.Event(), threading.Event()

    def work(ws, db, progress):
        progress("probe")
        entered.set()
        assert finish.wait(3)
        check_job_cancelled()

    assert manager.submit(tmp_path, "test", work)
    try:
        assert entered.wait(3)
        assert not manager.submit(tmp_path, "duplicate", work)
        assert manager.cancel(tmp_path)
        with pytest.raises(RuntimeError, match="active executor"):
            with WorkspaceLease(repo.db_path):
                pass
    finally:
        finish.set()
    assert wait_job(manager, tmp_path)["state"] == "cancelled"
    with WorkspaceLease(repo.db_path):
        pass


def test_jobs_limit_queue_and_persist_status(repo, tmp_path):
    manager = JobManager()
    other = tmp_path / "other"
    other.mkdir()
    StateRepo(other / DB_NAME).close()
    entered, finish, second = threading.Event(), threading.Event(), threading.Event()

    def work(ws, db, progress):
        entered.set()
        assert finish.wait(3)

    assert manager.submit(tmp_path, "first", work, max_workers=1)
    try:
        assert entered.wait(3)
        assert manager.submit(other, "second", lambda *a: second.set(), max_workers=1)
        assert manager.status(other)["state"] == "queued"
        assert not second.is_set()
    finally:
        finish.set()
    assert wait_job(manager, tmp_path)["state"] == "done"
    assert wait_job(manager, other)["state"] == "done"
    assert JobManager().status(other)["state"] == "done"


def test_abandoned_job_is_reported_interrupted(repo, tmp_path):
    SessionLog(repo.db_path).append("job.state", {"state": "running", "descriptor": {"type_id": "recon"}})
    assert JobManager().status(tmp_path)["state"] == "interrupted"
