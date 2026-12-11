"""小程序: 先本地代码分析, 再把发现的 API 域名纳入范围, 在同一个对话里测。"""
from __future__ import annotations

import json

from rangers.core.state import StateRepo
from tests.test_chat_workflow import flow_env  # noqa: F401  (fixture)
from tests.test_desktop import DB_NAME, env  # noqa: F401  (fixture)


def test_scope_candidates_and_import(env, tmp_path):  # noqa: F811
    client, _ = env
    ws = tmp_path / "ws-miniapp"
    ws.mkdir(parents=True, exist_ok=True)
    (ws / ".rangers-task.json").write_text(json.dumps({"type_id": "miniapp"}), encoding="utf-8")
    (ws / "miniapp").mkdir(parents=True)
    (ws / "miniapp" / "hosts.json").write_text(json.dumps([
        {"host": "api.keep.com", "scheme": "https", "count": 12},
        {"host": "cdn.keep.com", "scheme": "http", "count": 3},
    ]), encoding="utf-8")
    repo = StateRepo(ws / DB_NAME)
    repo.create_run("miniapp://keep")
    repo.add_scope_origin("https", "api.keep.com", 443, note="init")   # 已在范围内
    repo.close()

    cands = client.get(f"/api/tasks/{ws}/scope-candidates").json()["hosts"]
    assert [c["host"] for c in cands] == ["cdn.keep.com"]      # 已在范围的不再提示

    res = client.post(f"/api/tasks/{ws}/scope/import",
                      json={"hosts": ["cdn.keep.com"]}).json()
    assert res["ok"] and res["added"] == 1

    origins = client.get(f"/api/tasks/{ws}/scope").json()["origins"]
    assert {(o["scheme"], o["host"]) for o in origins} == {
        ("https", "api.keep.com"), ("http", "cdn.keep.com")}
    assert client.get(f"/api/tasks/{ws}/scope-candidates").json()["hosts"] == []


def test_miniapp_prompt_says_code_first(flow_env):
    _, repo, ws, _ = flow_env
    repo.db.execute("UPDATE run SET target_url='miniapp://keep'")
    repo.db.commit()

    from rangers.agent_chat.graph import build_system_prompt
    prompt = build_system_prompt(repo, ws)
    assert "小程序任务" in prompt and "miniapp/unpacked" in prompt


def test_miniapp_retry_endpoint(env, tmp_path, monkeypatch):  # noqa: F811
    from rangers.desktop import task_types as tt

    client, _ = env
    ws = tmp_path / "ws-retry"
    ws.mkdir()
    (ws / ".rangers-task.json").write_text(json.dumps({"type_id": "miniapp"}), encoding="utf-8")
    StateRepo(ws / DB_NAME).close()

    assert client.post(f"/api/tasks/{ws}/miniapp/retry").status_code == 404

    (ws / "miniapp").mkdir()
    (ws / "miniapp" / "request.json").write_text(
        json.dumps({"keyword": "keep"}), encoding="utf-8")
    monkeypatch.setattr(tt, "miniapp_work", lambda *a, **k: None)
    assert client.post(f"/api/tasks/{ws}/miniapp/retry").status_code == 200


def test_miniapp_profile_has_full_tools(tmp_path):
    """小程序任务必须是全能力: 之前只给 state/intel/facts, 连 http_request 都没有。"""
    from rangers.agent_chat.tools import make_tools
    from rangers.config import RangersConfig
    from rangers.core.capabilities import select_tools, workspace_profile
    from rangers.desktop.task_types import write_task_meta

    ws = tmp_path / "ws-profile"
    ws.mkdir()
    write_task_meta(ws, "miniapp")
    repo = StateRepo(ws / DB_NAME)
    try:
        repo.create_run("miniapp://x")
        profile = workspace_profile(ws, repo)
        names = {t.name for t in select_tools(make_tools(repo, ws, RangersConfig()), profile)}
    finally:
        repo.close()
    assert profile.executor == "agent"
    assert {"http_request", "crawl_site", "js_audit", "browse_navigate"} <= names


def test_import_pasted_request_authorizes_host(env, tmp_path):  # noqa: F811
    client, _ = env
    ws = tmp_path / "ws-import"
    ws.mkdir()
    (ws / ".rangers-task.json").write_text(json.dumps({"type_id": "miniapp"}), encoding="utf-8")
    StateRepo(ws / DB_NAME).close()

    raw = ("GET /hcar/api/v1/car/car_footprint?cid=300 HTTP/1.1\n"
           "Host: mhapi.example.com\n"
           "x-sign: a3ba\n"
           "Cookie: ycappapi=abc\n")
    r = client.post(f"/api/tasks/{ws}/traffic/import-raw", json={"text": raw})
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["host"] == "mhapi.example.com" and data["method"] == "GET"

    origins = client.get(f"/api/tasks/{ws}/scope").json()["origins"]
    assert any(o["host"] == "mhapi.example.com" for o in origins)
