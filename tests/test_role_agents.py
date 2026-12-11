"""自定义执行型 Agent 接管阶段任务 (可插拔 worker)。"""
from __future__ import annotations

import pytest
from langchain_core.messages import AIMessage

from rangers.config import RangersConfig
from rangers.core import agents as agents_mod
from rangers.core import dag
from rangers.core.collab import CollaborativeRunner
from rangers.core.paths import DB_NAME
from rangers.core.state import StateRepo


@pytest.fixture()
def flow(tmp_path, monkeypatch):
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setattr(agents_mod, "store_path", lambda: tmp_path / "agents.json")
    repo = StateRepo(ws / DB_NAME)
    repo.create_run("http://t.example.com")
    repo.add_scope_origin("http", "t.example.com", 80)
    repo.seed_stage_tasks(dag.TASK_SPECS)
    yield repo, ws
    repo.close()


def _worker(agent_id: str, role: str, agent_type: str = "worker"):
    return agents_mod.save_agent({
        "id": agent_id, "name": agent_id, "agent_type": agent_type, "role": role,
        "tool_groups": ["state", "http", "workflow"], "prompt": "接管该阶段任务",
    })


def test_role_agent_resolution_prefers_bound_custom_worker(flow):
    repo, ws = flow
    _worker("inj-worker", "injection")
    _worker("rep-worker", "report", "reporter")
    _worker("chat-inj", "injection", "chat")
    _worker("plan-inj", "injection", "planner")
    runner = CollaborativeRunner(repo, ws, RangersConfig())

    assert runner._role_agent({"role": "injection-agent"})["id"] == "inj-worker"
    assert runner._role_agent({"role": "report-agent"})["id"] == "rep-worker"
    # chat / planner 不接管阶段任务; 内置角色模板也不参与
    assert runner._role_agent({"role": "surface-agent"}) is None
    assert runner._role_agent({"role": ""}) is None


def test_agent_for_role_intent_uses_custom_worker(flow):
    repo, ws = flow
    _worker("inj-worker", "injection")
    runner = CollaborativeRunner(repo, ws, RangersConfig())
    intent = {"kind": "role", "task_id": "injection-001",
              "scope": {"task_id": "injection-001"}}
    agent_id, spec = runner._agent_for_intent(intent)
    assert agent_id == "inj-worker" and spec["role"] == "injection"


def test_run_role_agent_claims_and_requires_task_done(flow, monkeypatch):
    repo, ws = flow
    spec = _worker("inj-worker", "injection")
    runner = CollaborativeRunner(repo, ws, RangersConfig())
    captured = {}

    class FakeGraph:
        async def ainvoke(self, payload):
            captured["prompt"] = payload["messages"][0].content
            repo.complete_task("injection-001", "done", "fake agent done")
            return {"messages": [AIMessage(content="done")]}

    monkeypatch.setattr("rangers.agent_chat.graph.build_chat_agent",
                        lambda *a, **k: FakeGraph())
    task = dict(repo.get_task("injection-001"))
    out = runner._run_role_agent({"id": "i1"}, task, spec)
    assert out["agent_id"] == "inj-worker" and out["result"]["status"] == "done"
    assert "injection-001" in captured["prompt"]
    assert repo.get_task("injection-001")["status"] == "done"


def test_task_tools_allow_parallel_domain_completion(flow, monkeypatch):
    """协作并发下, 非 dependency-order 第一个的 domain 任务也能提交 (门禁仍生效)。"""
    repo, ws = flow
    monkeypatch.setattr("rangers.agent_chat.task_tools.check_entry_gates",
                        lambda *a, **k: None)
    monkeypatch.setattr("rangers.agent_chat.task_tools.check_exit_gates",
                        lambda *a, **k: None)
    for task_id in ("surface-001", "cve-001", "recon-002", "plan-001"):
        repo.complete_task(task_id, "done", "fixture")
    assert dag.current_stage(repo) == "domain"
    task = dict(repo.get_task("auth-001"))
    repo.claim_task("auth-001", task["role"])
    from rangers.agent_chat.task_tools import make_task_tools
    tools = {t.name: t for t in make_task_tools(repo, ws, RangersConfig(), "auth-001")}

    blocked = tools["task_complete"].invoke({"summary": "x"})
    assert blocked.get("ok") is True
    assert repo.get_task("auth-001")["status"] == "done"
    # 重复提交会因状态不是 claimed 被拒
    again = tools["task_complete"].invoke({"summary": "x"})
    assert again.get("blocked") is True
