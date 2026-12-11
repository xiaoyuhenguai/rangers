"""密钥线索: 看到密钥不等于验证过密钥。"""
from __future__ import annotations

import pytest

from rangers.core import secret_actions
from rangers.core.state import StateRepo


@pytest.fixture()
def repo(tmp_path):
    value = StateRepo(tmp_path / "s.sqlite")
    value.create_run("http://t/")
    yield value
    value.close()


def test_plan_maps_kind_to_action():
    wx = secret_actions.plan({"kind": "named-key", "label": "appSecret"})
    assert wx["risk"] == "medium" and "重放" in wx["action"]
    ak = secret_actions.plan({"kind": "aliyun-accesskey"})
    assert ak["risk"] == "high" and ak["tool"] == "run_script"
    unknown = secret_actions.plan({"kind": "whatever"})
    assert "先确认" in unknown["action"]


def test_record_dedupes_and_lists_by_risk(repo):
    secrets = [
        {"kind": "aliyun-accesskey", "value": "LTAIabc", "file": "miniapp/app.js", "context": "..."},
        {"kind": "named-key", "value": "secret1234567890", "file": "miniapp/app.js", "context": "..."},
        {"kind": "aliyun-accesskey", "value": "LTAIabc", "file": "miniapp/app.js", "context": "..."},
    ]
    assert secret_actions.record(repo, secrets, source="test") == 2
    items = secret_actions.list_leads(repo)
    assert [i["kind"] for i in items] == ["aliyun-accesskey", "named-key"]   # high 在前


def test_close_requires_evidence(repo):
    secret_actions.record(repo, [{"kind": "jwt", "value": "eyJabc", "file": "a.js"}])
    lead = secret_actions.list_leads(repo)[0]
    assert secret_actions.close(repo, lead["id"], evidence="")["ok"] is False
    assert secret_actions.close(repo, lead["id"], status="bad", evidence="x")["ok"] is False
    out = secret_actions.close(repo, lead["id"], status="invalid",
                               evidence="401 with this token")
    assert out["ok"] is True
    assert secret_actions.summary(repo) == {"total": 1, "open": 0, "verified": 0, "invalid": 1}
