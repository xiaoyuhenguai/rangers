"""可插拔流水线: 阶段顺序/自定义阶段/阶段 Agent 指派。"""
from __future__ import annotations

import pytest

from rangers.config import RangersConfig
from rangers.core import agents as agents_mod
from rangers.core import dag, intents, pipeline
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


def _agent(agent_id: str, role: str = "", agent_type: str = "worker"):
    return agents_mod.save_agent({
        "id": agent_id, "name": agent_id, "agent_type": agent_type, "role": role,
        "tool_groups": ["state", "http", "workflow"],
    })


def test_builtin_stages_are_seeded(flow):
    repo, _ = flow
    stages = pipeline.list_stages(repo)
    assert [s["key"] for s in stages][:10] == dag.STAGES
    assert all(s["builtin"] for s in stages)
    with pytest.raises(ValueError):
        pipeline.delete_stage(repo, "surface")


def test_add_stage_between_and_assignment_becomes_current(flow):
    repo, _ = flow
    _agent("think-agent", "free-attack")
    for task in repo.list_tasks():
        if task["id"] != "report-001":
            repo.complete_task(task["id"], "done", "fixture")
    assert dag.current_stage(repo) == "report"

    stage = pipeline.add_stage(repo, "thinking", "思考总结", after="freeattack")
    assert stage["position"] == dag.STAGES.index("freeattack") + 1
    assert pipeline.list_stages(repo)[dag.STAGES.index("freeattack") + 1]["key"] == "thinking"

    assignment = pipeline.add_assignment(repo, "thinking", "think-agent", "复盘")
    assert repo.get_task(assignment["task_id"])["stage"] == "thinking"
    assert dag.current_stage(repo) == "thinking"

    repo.complete_task(assignment["task_id"], "done", "summary")
    assert dag.current_stage(repo) == "report"


def test_add_agent_to_existing_stage_is_additive(flow):
    repo, ws = flow
    _agent("portscan-agent", agent_type="worker")
    before = {t["id"] for t in repo.list_tasks() if t["stage"] == "surface"}
    assignment = pipeline.add_assignment(repo, "surface", "portscan-agent", "端口扫描")
    surface = {t["id"] for t in repo.list_tasks() if t["stage"] == "surface"}
    assert before < surface                       # 新增而不是替代
    assert assignment["task_id"] in surface

    runner = CollaborativeRunner(repo, ws, RangersConfig())
    assert runner.planner_tick() == 2             # surface-001 + 端口扫描
    rows = intents.list_intents(repo.db_path)
    assert {r["task_id"] for r in rows} == surface


def test_delete_assignment_and_custom_stage(flow):
    repo, _ = flow
    _agent("tmp-agent")
    assignment = pipeline.add_assignment(repo, "surface", "tmp-agent")
    assert pipeline.delete_assignment(repo, assignment["id"]) is True
    assert repo.get_task(assignment["task_id"]) is None
    assert pipeline.list_assignments(repo) == []

    pipeline.add_stage(repo, "extra", "附加阶段", after="surface")
    pipeline.add_assignment(repo, "extra", "tmp-agent")
    with pytest.raises(ValueError):
        pipeline.delete_stage(repo, "extra")      # 有未闭合任务
    for task in repo.list_tasks():
        if task["stage"] == "extra":
            repo.complete_task(task["id"], "done", "fixture")
    assert pipeline.delete_stage(repo, "extra") is True
    assert all(s["key"] != "extra" for s in pipeline.list_stages(repo))
