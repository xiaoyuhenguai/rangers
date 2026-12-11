"""用户豁免: 跳过任务必须由用户批准并留痕; Agent 只能发起申请。"""
from __future__ import annotations

import pytest

from rangers.core import waivers
from rangers.core.paths import DB_NAME
from rangers.core.state import StateRepo


@pytest.fixture()
def repo(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    r = StateRepo(ws / DB_NAME)
    r.add_task("t-1", "domain", "injection-agent", "注入类测试")
    r.add_task("t-2", "domain", "auth-agent", "认证测试")
    yield r
    r.close()


def test_skip_requires_reason_and_is_audited(repo):
    assert waivers.skip_task(repo, "t-1", "")["ok"] is False
    out = waivers.skip_task(repo, "t-1", "WAF 封禁出口 IP")
    assert out["ok"] and out["status"] == "skipped"
    row = repo.get_task("t-1")
    assert row["status"] == "skipped" and "豁免" in (row["summary"] or "")
    waiver = repo.db.execute("SELECT * FROM task_waiver WHERE task_id='t-1'").fetchone()
    assert waiver["reason"] == "WAF 封禁出口 IP" and waiver["actor"] == "user"
    assert repo.db.execute("SELECT 1 FROM event WHERE kind='task.waived'").fetchone()


def test_agent_request_needs_user_approval(repo):
    req = waivers.request_skip(repo, "t-2", "无可用账号")
    assert req["ok"] and req["status"] == "pending"
    assert repo.get_task("t-2")["status"] != "skipped"        # 申请不等于生效

    denied = waivers.decide_skip(repo, req["request_id"], False)
    assert denied["status"] == "denied"
    assert repo.get_task("t-2")["status"] != "skipped"

    req2 = waivers.request_skip(repo, "t-2", "无可用账号")
    allowed = waivers.decide_skip(repo, req2["request_id"], True)
    assert allowed["status"] == "allowed"
    assert repo.get_task("t-2")["status"] == "skipped"


def test_done_task_cannot_be_skipped(repo):
    repo.db.execute("UPDATE task SET status='done' WHERE id='t-1'")
    repo.db.commit()
    assert waivers.skip_task(repo, "t-1", "x")["ok"] is False
