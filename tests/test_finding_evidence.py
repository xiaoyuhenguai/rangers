import json
from urllib.parse import urlparse

import httpx
import pytest

from rangers.agent_chat.tools import make_tools
from rangers.agents.base import RunContext
from rangers.agents.verification import run_verification
from rangers.config import RangersConfig
from rangers.core import dag
from rangers.core.evidence import finding_evidence_from_traffic
from rangers.core.state import StateRepo
from rangers.graph.guards import check_entry_gates
from rangers.tools.http_client import send


@pytest.fixture
def evidence_env(tmp_path):
    repo = StateRepo(tmp_path / "state.sqlite")
    origin = "http://target.test"
    repo.create_run(origin)
    repo.add_scope_origin("http", "target.test", 80)
    cfg = RangersConfig()
    with httpx.Client(transport=httpx.MockTransport(
        lambda request: httpx.Response(200, text="baseline", request=request)
    )) as client:
        first = send(repo, tmp_path, cfg, "GET", origin, client=client)
        second = send(repo, tmp_path, cfg, "GET", origin + "/probe", client=client)
    yield repo, tmp_path, cfg, [first["traffic_id"], second["traffic_id"]]
    repo.close()


@pytest.mark.parametrize("damage", ["no_response", "missing_file", "outside", "blank_summary"])
def test_incomplete_evidence_cannot_create_finding(evidence_env, tmp_path, damage):
    repo, ws, cfg, ids = evidence_env
    row = repo.db.execute("SELECT * FROM traffic WHERE id=?", (ids[1],)).fetchone()
    summary = "Observed difference"
    if damage == "no_response":
        repo.db.execute("UPDATE traffic SET status=NULL WHERE id=?", (ids[1],))
    elif damage == "missing_file":
        (ws / row["evidence_dir"] / "request.txt").unlink()
    elif damage == "outside":
        repo.db.execute("UPDATE traffic SET evidence_dir=? WHERE id=?", (str(ws.parent), ids[1]))
    else:
        summary = " "
    tool = {t.name: t for t in make_tools(repo, ws, cfg)}["record_finding"]
    result = json.loads(tool.invoke({"title": "test", "vuln_class": "sqli",
                                    "severity": "high", "traffic_ids": ids,
                                    "evidence_summary": summary}))
    assert "error" in result
    assert not repo.list_findings()


def test_evidence_preserves_order_and_replay_label(evidence_env):
    repo, ws, cfg, ids = evidence_env
    evidence = finding_evidence_from_traffic(repo, ws, ids, "Delay observed", probe_label="time:SLEEP(2)")
    assert [e["traffic"] for e in evidence[:2]] == ids
    assert evidence[0]["label"] == "baseline"
    assert evidence[1]["label"] == "time:SLEEP(2)"
    assert evidence[2]["baseline"]["traffic"] == ids[0]
    assert evidence[2]["probe"]["traffic"] == ids[1]


def test_chat_finding_passes_gate_and_replays(target_server, tmp_path, monkeypatch):
    # Exercise real local HTTP, independently replaying persisted requests.
    from rangers.tools import http_client
    from rangers.agents import verification

    def local_client(cfg):
        return httpx.Client(trust_env=False, timeout=5)

    monkeypatch.setattr(http_client, "build_client", local_client)
    monkeypatch.setattr(verification, "make_client", local_client)
    cfg = RangersConfig()
    with_repo = StateRepo(tmp_path / "state.sqlite")
    try:
        repo = with_repo
        parsed = urlparse(target_server)
        repo.create_run(target_server)
        repo.add_scope_origin("http", parsed.hostname, parsed.port)
        repo.seed_stage_tasks(dag.TASK_SPECS)
        tools = {t.name: t for t in make_tools(repo, tmp_path, cfg)}
        results = [json.loads(tools["http_request"].invoke({
            "method": "GET", "url": target_server + path,
        })) for path in ("/search?q=1", "/search?q=%27")]
        recorded = json.loads(tools["record_finding"].invoke({
            "title": "SQL error candidate", "vuln_class": "sqli", "severity": "high",
            "traffic_ids": [r["traffic_id"] for r in results],
            "evidence_summary": "Only the probe produces a SQL error", "probe_label": "quote:'",
        }))
        assert recorded["ok"]
        assert check_entry_gates("verification", repo, tmp_path) is None
        before = repo.count_traffic()
        result = run_verification(RunContext(repo, tmp_path, cfg, "verification-001", "verification-agent"))
        assert result.detail["reproduced"] == 1
        assert repo.count_traffic() == before + 2
        finding = repo.get_finding(recorded["finding_id"])
        assert finding["status"] == "reproduced"
        items = json.loads(finding["evidence_json"])["items"]
        assert len({e["evidence_dir"] for e in items if e["kind"] == "exchange"}) == 4
    finally:
        with_repo.close()
