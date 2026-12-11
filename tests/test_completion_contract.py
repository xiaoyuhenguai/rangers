import json

import pytest

from rangers.agents.base import RunContext
from rangers.agents.completeness import run_completeness
from rangers.agents.report import run_report
from rangers.config import RangersConfig
from rangers.core.completion import item_result
from rangers.core.state import StateRepo
from rangers.graph.guards import completeness_gaps
from rangers.report.butian import generate


@pytest.fixture
def repo(tmp_path):
    value = StateRepo(tmp_path / "state.sqlite")
    value.add_plan_item("p1", "node", "auth", depth=["anonymous", "identity"])
    yield value
    value.close()


@pytest.mark.parametrize("result", ["error", "blocked", "suspected", "inapplicable"])
def test_unresolved_ledger_never_green(repo, result):
    repo.record_ledger("node", "auth", "anonymous", "negative")
    repo.record_ledger("node", "auth", "identity", result, note="condition missing")
    repo.update_plan_item("p1", status="tested")
    repo.set_coverage("node", "tested")
    assert completeness_gaps(repo)
    assert repo.coverage_summary() == {"untested": 1}


def test_partial_completion_requires_all_planned_techniques(repo):
    repo.record_ledger("node", "auth", "anonymous", "negative")
    assert completeness_gaps(repo)
    repo.record_ledger("node", "auth", "identity", "negative")
    assert not completeness_gaps(repo)


def test_waiver_and_applicability_are_separate(repo):
    with pytest.raises(ValueError, match="audited"):
        repo.update_plan_item("p1", status="waived", note="agent choice")
    repo.update_plan_item("p1", status="inapplicable", note="no executor")
    assert completeness_gaps(repo)
    repo.waive_plan_item("p1", actor="user", reason="accepted scope exclusion", action_id="user-action-1")
    assert item_result(repo, repo.get_plan_item("p1"))["status"] == "waived"
    assert repo.list_events(kind="user.waiver")
    assert not repo.db.execute("SELECT * FROM applicability").fetchall()


def test_draft_is_pure_and_final_blocked(repo, tmp_path):
    repo.add_finding("signal", "auth", status="reproduced")
    before = list(repo.db._conn.iterdump())
    ctx = RunContext(repo, tmp_path, RangersConfig(), "report-001", "report-agent")
    result = run_report(ctx)
    assert result.status == "blocked"
    assert list(repo.db._conn.iterdump()) == before
    data = json.loads((tmp_path / "reports/butian-draft.json").read_text(encoding="utf-8"))
    assert data["draft"] and not data["assessment_complete"]
    assert data["findings"] == []
    assert data["pending_findings"][0]["status"] == "reproduced"
    assert data["retest_items"][0]["item_id"] == "p1"
    with pytest.raises(ValueError, match="Final report blocked"):
        generate(repo, tmp_path, draft=False)
    assert not (tmp_path / "reports/butian-submission.md").exists()


def test_completeness_pauses_without_fabricating_results(repo, tmp_path):
    ctx = RunContext(repo, tmp_path, RangersConfig(), "completeness-001", "completeness-agent")
    assert run_completeness(ctx).status == "rework"
    assert repo.get_task("coverage-p1")["capability"] == "auth"
    assert run_completeness(ctx).status == "rework"
    assert run_completeness(ctx).status == "blocked"
    assert repo.get_plan_item("p1")["status"] == "pending"
    assert repo.list_ledger() == []
    assert completeness_gaps(repo)


def test_missing_executor_remains_a_gap(repo, tmp_path):
    repo.add_plan_item("unsupported", "node", "new-class")
    ctx = RunContext(repo, tmp_path, RangersConfig(), "completeness-001", "completeness-agent")
    run_completeness(ctx)
    assert repo.get_task("coverage-unsupported")["capability"] == "unavailable"
    assert repo.get_plan_item("unsupported")["status"] == "pending"


def _add_traffic(repo, iid: str, url: str = "https://x/search?q=1") -> str:
    from rangers.core.requests import Request
    from rangers.core.traffic import persist_exchange
    return persist_exchange(repo, repo.db_path.parent, Request("GET", url), status=200,
                            response_body=b"ok", source="http")


def test_positive_ledger_requires_traffic_evidence(repo, tmp_path):
    """空口 positive (无 traffic_id) 不得算 tested — completion 必须核验请求证据。"""
    from rangers.core.traffic import persist_exchange  # noqa
    repo.add_plan_item("p2", "node", "sqli", depth=["quote"])
    repo.add_surface_node("node", "parameter", method="GET",
                          url="https://x/search", attrs={"name": "q", "in": "query"})

    # 无证据 positive → pending (证据核验拦截)
    repo.record_ledger("node", "sqli", "quote", "positive", note="注入!")
    repo.update_plan_item("p2", status="tested")
    repo.set_coverage("node", "tested")
    assert completeness_gaps(repo)
    res = item_result(repo, repo.get_plan_item("p2"))
    assert res["status"] == "pending" and "traffic_id" in res["reason"]

    # 绑定真实 traffic 后 → tested (完成判定通过)
    tid = _add_traffic(repo, "p2")
    repo.record_ledger("node", "sqli", "quote", "positive", note="注入!",
                       traffic_id=tid)
    repo.update_plan_item("p2", status="tested")
    repo.set_coverage("node", "tested")
    assert item_result(repo, repo.get_plan_item("p2"))["status"] == "tested"
    # 只断言 p2 不再进 gaps (p1 无 ledger 恒为 gap, 与本测试无关)
    gap_ids = {g["id"] for g in completeness_gaps(repo)}
    assert "p2" not in gap_ids
