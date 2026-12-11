"""console: FastAPI 只读监控 + 审批恢复入口。"""
import pytest

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from rangers.config import RangersConfig  # noqa: E402
from rangers.console import create_app  # noqa: E402
from rangers.core import dag  # noqa: E402
from rangers.core.paths import DB_NAME  # noqa: E402
from rangers.core.state import StateRepo  # noqa: E402


@pytest.fixture()
def seeded_repo(tmp_path):
    ws = tmp_path / "ws"
    (ws / "reports").mkdir(parents=True)
    repo = StateRepo(ws / DB_NAME)
    repo.create_run("https://target.example.com")
    repo.seed_stage_tasks(dag.TASK_SPECS)
    repo.db.execute("UPDATE task SET status='done' WHERE stage='surface'")
    repo.db.commit()
    repo.add_finding("SQL injection in /search", "sqli", severity="high",
                     status="candidate", evidence=["ev-1", "ev-2"])
    (ws / "reports" / "butian-submission.md").write_text("# 补天报告\n正文", encoding="utf-8")
    yield ws, repo
    repo.close()


def test_overview_tasks_findings_readonly(seeded_repo):
    ws, repo = seeded_repo
    client = TestClient(create_app(ws, RangersConfig()))

    r = client.get("/api/overview")
    assert r.status_code == 200
    data = r.json()
    assert data["run"]["target_url"] == "https://target.example.com"
    assert data["current_stage"] == "cve"
    assert data["findings_total"] == 1
    assert data["finding_counts"]["by_status"]["candidate"] == 1

    tasks = client.get("/api/tasks").json()
    assert len(tasks) == len(dag.TASK_SPECS)
    assert tasks[0]["stage"] == "surface" and tasks[0]["status"] == "done"

    findings = client.get("/api/findings").json()
    assert findings[0]["vuln_class"] == "sqli"
    assert len(findings[0]["evidence"]) == 2

    # 只读约束: 未白名单的报告名与任意写路径均 404/405
    assert client.get("/api/report/../../state.sqlite").status_code in (404, 422)
    assert client.post("/api/tasks").status_code == 405


def test_report_whitelist_and_events(seeded_repo):
    ws, repo = seeded_repo
    client = TestClient(create_app(ws, RangersConfig()))

    r = client.get("/api/report/butian-submission")
    assert r.status_code == 200 and "补天报告" in r.text

    assert client.get("/api/report/recon-summary").status_code == 404
    assert client.get("/api/report/evil").status_code == 404

    repo.add_event("task.done", {"task": "cve-001"})
    events = client.get("/api/events?limit=10").json()
    assert events[0]["kind"] == "task.done"
    assert events[0]["payload"]["task"] == "cve-001"

    assert client.get("/").status_code == 200
    assert "rangers console" in client.get("/").text


def test_approval_grant_resume_entry(seeded_repo):
    ws, repo = seeded_repo
    client = TestClient(create_app(ws, RangersConfig()))

    r = client.post("/api/approvals/grant", json={
        "risk": "P3", "purpose": "content discovery", "uses": 5, "ttl_minutes": 60,
    })
    assert r.status_code == 200
    assert r.json()["ok"] is True

    approvals = client.get("/api/approvals").json()
    assert any(a["risk"] == "P3" and a["purpose"] == "content discovery"
               for a in approvals)

    found = repo.find_valid_approval("P3", "content discovery")
    assert found is not None
    assert found["uses_granted"] - found["uses_used"] >= 4

    # 非法 risk 拒绝
    assert client.post("/api/approvals/grant",
                       json={"risk": "P9", "purpose": "x"}).status_code == 422
