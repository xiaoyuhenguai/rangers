import json
import threading

import pytest

from rangers.agent_chat.tools import make_tools
from rangers.agent_chat.research_tools import make_research_tools
from rangers.config import RangersConfig
from tests.test_chat_agent import agent_env


def test_http_batch_runs_independent_reads_concurrently(agent_env, monkeypatch):
    repo, ws, origin = agent_env
    rendezvous = threading.Barrier(2)
    lock = threading.Lock()
    active = 0
    max_active = 0

    def fake_send(_repo, _ws, _cfg, method, url, **_kwargs):
        nonlocal active, max_active
        with lock:
            active += 1
            max_active = max(max_active, active)
        rendezvous.wait(timeout=3)
        with lock:
            active -= 1
        return {
            "status": 200, "reason": "OK", "url": url, "traffic_id": url,
            "evidence_dir": None, "elapsed_ms": 1,
            "headers": {"content-type": "text/plain"}, "text": method,
        }

    monkeypatch.setattr("rangers.agent_chat.tools.send", fake_send)
    tools = {tool.name: tool for tool in make_tools(repo, ws, RangersConfig())}
    result = json.loads(tools["http_batch"].invoke({"requests": [
        {"method": "GET", "url": f"{origin}/one"},
        {"method": "HEAD", "url": f"{origin}/two"},
    ]}))

    assert result["count"] == 2
    assert {item["traffic_id"] for item in result["results"]} == {
        f"{origin}/one", f"{origin}/two"}
    assert max_active == 2


def test_http_batch_rejects_write_methods_and_duplicate_urls(agent_env):
    repo, ws, _ = agent_env
    tools = {tool.name: tool for tool in make_tools(repo, ws, RangersConfig())}
    batch = tools["http_batch"]

    write = json.loads(batch.invoke({"requests": [
        {"method": "GET", "url": "http://target.test/a"},
        {"method": "POST", "url": "http://target.test/b"},
    ]}))
    duplicate = json.loads(batch.invoke({"requests": [
        {"method": "GET", "url": "http://target.test/a"},
        {"method": "HEAD", "url": "http://target.test/a"},
    ]}))
    with pytest.raises(Exception, match="body"):
        batch.invoke({"requests": [
            {"method": "GET", "url": "http://target.test/a", "body": "unexpected"},
            {"method": "HEAD", "url": "http://target.test/b"},
        ]})

    assert "仅允许 GET/HEAD" in write["error"]
    assert "重复 URL" in duplicate["error"]


def test_http_batch_still_applies_scope_guard_per_request(agent_env):
    repo, ws, _ = agent_env
    tools = {tool.name: tool for tool in make_tools(repo, ws, RangersConfig())}
    result = json.loads(tools["http_batch"].invoke({"requests": [
        {"method": "GET", "url": "http://outside.invalid/a"},
        {"method": "HEAD", "url": "http://outside.invalid/b"},
    ]}))

    assert all(item.get("blocked") for item in result["results"])
    assert repo.count_traffic() == 0


def test_tool_history_search_finds_prior_worker_execution(agent_env):
    repo, ws, _ = agent_env
    args = json.dumps({"method": "GET", "url": "http://target.test/api?id=7"})
    result = json.dumps({"content": '{"status":500,"body":"SQL syntax error"}'})
    repo.db.execute(
        "INSERT INTO tool_execution VALUES (?,?,?,'finished',?)",
        ("prior-call", "http_request", args, result))
    repo.db.commit()
    tools = {tool.name: tool for tool in make_research_tools(repo, ws, RangersConfig())}

    found = tools["tool_history_search"].invoke({"query": "syntax error"})

    assert found["matches"][0]["execution_id"] == "prior-call"
    assert found["matches"][0]["arguments"]["url"] == "http://target.test/api?id=7"
    assert "tool_result_read" in found["matches"][0]["result_hint"]
