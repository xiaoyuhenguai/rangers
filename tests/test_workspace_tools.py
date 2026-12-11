import json

import pytest

from rangers.core.state import StateRepo
from rangers.core.sessions import SessionLog
from rangers.core.paths import DB_NAME
from rangers.desktop.timeline import list_entries, entry_detail, evidence_file


@pytest.fixture
def repo(tmp_path):
    value = StateRepo(tmp_path / DB_NAME)
    yield value
    value.close()


def test_timeline_paginates_both_logs_without_duplicates(repo):
    for i in range(6):
        repo.add_event("test.step", {"name": str(i)})
        SessionLog(repo.db_path).append("chat", {"type": "assistant", "content": str(i)})
    SessionLog(repo.db_path).append("model.request", {"messages": ["private model payload"]})
    ids, before = [], ""
    while True:
        page = list_entries(repo, before, 3)
        ids.extend(item["id"] for item in page["items"])
        before = page["next"]
        if before is None:
            break
    assert len(ids) == len(set(ids)) == 12
    assert {i.split(":")[0] for i in ids} == {"0", "1"}


def test_detail_joins_tool_result_and_hides_job_descriptor(repo):
    repo.db.execute("INSERT INTO tool_execution VALUES ('call','read_report','{}','finished',?)",
                    (json.dumps({"content": "full conclusion"}),))
    repo.db.commit()
    ev = SessionLog(repo.db_path).append("chat", {"type": "tool_result", "tool_call_id": "call", "content": "preview"})
    detail = entry_detail(repo, f"1:{ev['seq']}")
    assert detail["execution"]["result"]["content"] == "full conclusion"
    ev = SessionLog(repo.db_path).append("job.state", {"state": "done", "descriptor": {"password": "fixture"}})
    assert "descriptor" not in entry_detail(repo, f"1:{ev['seq']}")["payload"]


def test_http_probe_links_existing_traffic(repo):
    tid = repo.record_traffic(method="GET", url="https://example.test/", host="example.test", path="/", status=200)
    repo.add_event("http.probe", {"traffic": tid, "status": 200})
    item = list_entries(repo)["items"][0]
    assert entry_detail(repo, item["id"])["traffic_ids"] == [tid]


@pytest.mark.parametrize("cursor", ['bad', '[]', '[1,2,3]', '["bad",0,1]'])
def test_timeline_rejects_bad_cursor(repo, cursor):
    with pytest.raises(ValueError):
        list_entries(repo, cursor)


def test_evidence_path_is_confined(tmp_path):
    assert evidence_file(tmp_path, "evidence/screen.png") == tmp_path / "evidence" / "screen.png"
    for value in ("../secret.png", "rangers.toml", "evidence/../../secret.txt", "evidence/code.html"):
        with pytest.raises(ValueError):
            evidence_file(tmp_path, value)


def test_timeline_api_and_assets(repo, tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from rangers.desktop import server
    monkeypatch.setattr(server, "_apply_path_config", lambda: None)
    # 归属校验: /api/tasks/<path>/... 只认「已注册项目下的任务」或带 .rangers-task.json 的
    # workspace; 这里把临时 workspace 显式注册成项目 (等价于 GUI 里「打开目录」)。
    monkeypatch.setattr(server, "_load_registry", lambda: {"projects": [
        {"id": "fixture", "name": "fixture", "path": str(tmp_path), "kind": "disk"}]})
    repo.add_event("task.done", {"title": "Fixture complete"})
    with TestClient(server.create_desktop_app()) as client:
        base = f"/api/tasks/{tmp_path.as_posix()}/timeline"
        page = client.get(base).json()
        response = client.get(base + "/entry/" + page["items"][0]["id"])
        assert response.status_code == 200
        assert response.json()["payload"]["title"] == "Fixture complete"
        assert client.get(base, params={"before": "invalid"}).status_code == 400
        assert client.get(base + "/evidence", params={"path": "../outside.txt"}).status_code == 400
        assert client.get("/workspace-tools.js").status_code == 200
