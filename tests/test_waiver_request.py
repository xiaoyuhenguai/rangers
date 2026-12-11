"""批量免测申请: Agent 只能提, 用户点批准才生效。

和"跳过任务"同一套纪律 —— 但这次的对象是"一整类计划项"(如被 WAF 挡死的 sqli)。
"""
from __future__ import annotations

import json

import pytest

from rangers.core import waivers
from rangers.core.state import StateRepo


@pytest.fixture()
def repo(tmp_path):
    value = StateRepo(tmp_path / "s.sqlite")
    value.create_run("http://target.test/")
    yield value
    value.close()


def _seed(repo, count=3, vuln_class="sqli"):
    for index in range(count):
        item_id = f"param:t:GET:/x{index}#{vuln_class}"
        repo.add_plan_item(item_id, f"param:t:GET:/x{index}", vuln_class)
        repo.add_task(f"coverage-{item_id}", "domain", "injection-agent", "Retest")
        repo.db.execute("UPDATE task SET status='blocked' WHERE id=?", (f"coverage-{item_id}",))
    repo.db.commit()


def test_request_waiver_collects_evidence_and_reuses_pending(repo):
    _seed(repo, 3)
    repo.add_event("domain.request-error", {"error": "Server disconnected without sending a response"})

    out = waivers.request_waiver(repo, "sqli", "WAF 按 payload 封 IP")
    assert out["ok"] and out["status"] == "pending" and out["count"] == 3
    assert out["evidence"]["blocked_tasks"] == 3
    assert "Server disconnected" in out["evidence"]["refusals"][0]

    again = waivers.request_waiver(repo, "sqli", "再提一次")
    assert again["ok"] and again.get("reused") is True
    assert again["request_id"] == out["request_id"]


def test_denied_request_throttles_for_six_hours(repo):
    _seed(repo, 2)
    out = waivers.request_waiver(repo, "sqli", "WAF 封 IP")
    waivers.decide_waiver(repo, out["request_id"], allow=False, actor="user")

    blocked = waivers.request_waiver(repo, "sqli", "换个说法再提")
    assert blocked["ok"] is False and blocked["status"] == "denied_recent"
    assert "6 小时" in blocked["error"]


def test_approval_waives_items_and_closes_retest_tasks(repo):
    _seed(repo, 3)
    out = waivers.request_waiver(repo, "sqli", "WAF 封 IP")
    result = waivers.decide_waiver(repo, out["request_id"], allow=True, actor="user")

    assert result["ok"] and result["status"] == "allowed" and result["items"] == 3
    for index in range(3):
        item = repo.get_plan_item(f"param:t:GET:/x{index}#sqli")
        assert item["status"] == "waived"
        task = repo.get_task(f"coverage-param:t:GET:/x{index}#sqli")
        assert task["status"] == "skipped"


def test_request_without_items_is_rejected(repo):
    out = waivers.request_waiver(repo, "sqli", "没必要")
    assert out["ok"] is False and "没有待测" in out["error"]


def test_decide_twice_is_rejected(repo):
    _seed(repo, 1)
    out = waivers.request_waiver(repo, "sqli", "WAF")
    assert waivers.decide_waiver(repo, out["request_id"], allow=True)["ok"]
    second = waivers.decide_waiver(repo, out["request_id"], allow=True)
    assert second["ok"] is False and "已处理" in second["error"]


def test_workflow_tool_returns_waiver_card(repo, tmp_path):
    """agent 调 waiver_request 时, 工具返回里要带卡片 (前端据此渲染按钮)。"""
    from rangers.agent_chat.workflow import make_workflow_tools
    from rangers.config import RangersConfig

    _seed(repo, 4)
    tools = {t.name: t for t in make_workflow_tools(repo, tmp_path, RangersConfig())}
    out = json.loads(tools["waiver_request"].invoke(
        {"vuln_class": "sqli", "reason": "WAF 按 payload 特征封 IP"}))

    assert out["ok"] and out["count"] == 4
    card = out["card"]
    assert card["kind"] == "waiver" and card["ref"] == out["request_id"]
    assert "申请免测 4 个 sqli" in card["title"]
    assert "4 个复测任务" in card["subtitle"]      # 证据摘要要在卡片上
