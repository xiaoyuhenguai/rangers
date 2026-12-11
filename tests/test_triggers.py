"""事件触发器: 匹配/模板/去重/策略/自动挂载。"""
from __future__ import annotations

from pathlib import Path

import pytest

from rangers.core import intents, triggers
from rangers.core.paths import DB_NAME
from rangers.core.state import StateRepo


@pytest.fixture()
def repo(tmp_path: Path):
    r = StateRepo(tmp_path / DB_NAME)
    r.create_run("http://t.example.com")
    yield r
    r.close()


def test_register_validates_agent_and_policy(repo):
    with pytest.raises(ValueError):
        triggers.register(repo.db_path, agent_id="nope", event_kind="task.done")
    with pytest.raises(ValueError):
        triggers.register(repo.db_path, agent_id="auto", event_kind="task.done",
                          policy="bogus")
    with pytest.raises(ValueError):
        triggers.register(repo.db_path, agent_id="role:surface-agent",
                          event_kind="task.done")
    item = triggers.register(repo.db_path, agent_id="auto", event_kind="task.done",
                             template="任务 {task} 完成", filter={"task": "surface-001"})
    assert item["agent_id"] == "auto" and item["policy"] == "queue"
    assert item["filter"] == {"task": "surface-001"}
    assert triggers.list_triggers(repo.db_path)[0]["id"] == item["id"]
    assert triggers.delete(repo.db_path, item["id"]) is True
    assert triggers.list_triggers(repo.db_path) == []


def test_fire_matches_filter_template_and_dedupes(repo):
    trigger = triggers.register(
        repo.db_path, agent_id="auto", event_kind="finding.confirmed",
        template="发现 {finding}: {title}", filter={"severity": "high"})
    assert triggers.fire(repo.db_path, "finding.confirmed",
                         {"finding": "f-1", "title": "SQLi", "severity": "low"}) == []
    ids = triggers.fire(repo.db_path, "finding.confirmed",
                        {"finding": "f-1", "title": "SQLi", "severity": "high"})
    assert len(ids) == 1
    row = intents.get(repo.db_path, ids[0])
    assert row["kind"] == "subagent" and row["created_by"] == "trigger"
    assert row["summary"] == "发现 f-1: SQLi"
    assert row["scope"]["trigger"] == trigger["id"]
    # 活跃意图去重
    assert triggers.fire(repo.db_path, "finding.confirmed",
                         {"finding": "f-1", "title": "SQLi", "severity": "high"}) == []
    # 终态后可再次触发
    intents.claim_next(repo.db_path, "w1")
    intents.complete(repo.db_path, ids[0], {"ok": True})
    assert len(triggers.fire(repo.db_path, "finding.confirmed",
                             {"finding": "f-1", "title": "SQLi", "severity": "high"})) == 1


def test_policy_drop_and_parallel(repo):
    drop = triggers.register(repo.db_path, agent_id="auto", event_kind="task.done",
                             policy="drop")
    assert len(triggers.fire(repo.db_path, "task.done", {"task": "t1"})) == 1
    assert triggers.fire(repo.db_path, "task.done", {"task": "t1"}) == []
    triggers.delete(repo.db_path, drop["id"])

    parallel = triggers.register(repo.db_path, agent_id="auto", event_kind="task.done",
                                 policy="parallel")
    assert len(triggers.fire(repo.db_path, "task.done", {"task": "t1"})) == 1
    assert len(triggers.fire(repo.db_path, "task.done", {"task": "t1"})) == 1
    assert parallel["id"] in [r["id"] for r in triggers.list_triggers(repo.db_path)]


def test_policy_merge_merges_into_active_intent(repo):
    triggers.register(repo.db_path, agent_id="auto", event_kind="task.done",
                      template="任务 {task} 完成", policy="merge")
    first = triggers.fire(repo.db_path, "task.done", {"task": "t1"})
    assert len(first) == 1
    second = triggers.fire(repo.db_path, "task.done", {"task": "t2"})
    assert second == first, "merge 应返回被并入的意图 id"
    rows = intents.list_intents(repo.db_path)
    assert len(rows) == 1
    assert rows[0]["summary"] == "任务 t2 完成"
    assert '"t1"' in rows[0]["detail"] and '"t2"' in rows[0]["detail"]


def test_event_hook_fires_trigger(repo):
    triggers.register(repo.db_path, agent_id="auto", event_kind="task.done",
                      template="任务 {task} 完成", filter={"task": "surface-001"})
    repo.add_event("task.done", {"task": "surface-001"})
    rows = intents.list_intents(repo.db_path)
    assert len(rows) == 1 and rows[0]["summary"] == "任务 surface-001 完成"
    repo.add_event("task.done", {"task": "other"})
    assert len(intents.list_intents(repo.db_path)) == 1
