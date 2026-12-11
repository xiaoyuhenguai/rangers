"""chat 模式工具层: 纪律锁 + 证据纪律在工具内部强制。"""
import json

import pytest

from rangers.agent_chat.tools import make_tools
from rangers.config import RangersConfig
from rangers.core.state import StateRepo


@pytest.fixture()
def chat_env(target_server, tmp_path):
    """返回 (tools_by_name, repo, ws, cfg, base_url)。"""
    ws = tmp_path / "workspace" / "t"
    for sub in ("evidence", "reports", "traffic"):
        (ws / sub).mkdir(parents=True, exist_ok=True)
    repo = StateRepo(ws / "pentest-state.sqlite")
    from urllib.parse import urlparse

    host = urlparse(target_server).hostname
    port = urlparse(target_server).port
    origin = f"http://{host}:{port}"
    repo.create_run(origin, platform="web")
    repo.add_scope_origin("http", host, port)
    cfg = RangersConfig()
    tools = make_tools(repo, ws, cfg)
    return {t.name: t for t in tools}, repo, ws, cfg, origin


def test_http_request_records_traffic_and_evidence(chat_env):
    tools, repo, ws, cfg, origin = chat_env
    result = json.loads(tools["http_request"].invoke({
        "method": "GET", "url": f"{origin}/about", "purpose": "chat test"}))
    assert result["status"] == 200
    assert result["traffic_id"]
    assert repo.count_traffic() == 1
    ev = ws / result["evidence_dir"]
    assert (ev / "request.txt").exists()
    assert (ev / "response.txt").exists()


def test_http_request_blocked_outside_scope(chat_env):
    tools, repo, ws, cfg, origin = chat_env
    result = json.loads(tools["http_request"].invoke({
        "method": "GET", "url": "http://evil.example.com/x"}))
    assert result["blocked"] is True
    assert repo.count_traffic() == 0


def test_record_finding_requires_real_traffic(chat_env):
    tools, repo, ws, cfg, origin = chat_env
    base = {"title": "t", "vuln_class": "sqli", "severity": "high",
            "evidence_summary": "err diff"}
    # 空 traffic_ids 拒绝
    r1 = json.loads(tools["record_finding"].invoke({**base, "traffic_ids": []}))
    assert "error" in r1
    # 不存在的 traffic id 拒绝
    r2 = json.loads(tools["record_finding"].invoke({**base, "traffic_ids": ["t-nope"]}))
    assert "error" in r2
    # A single exchange or a repeated id cannot stand in for a comparison.
    probe = json.loads(tools["http_request"].invoke({"method": "GET", "url": f"{origin}/"}))
    tid = probe["traffic_id"]
    for ids in ([tid], [tid, tid], [tid, "t-nope"]):
        result = json.loads(tools["record_finding"].invoke({**base, "traffic_ids": ids}))
        assert "error" in result
    assert not repo.list_findings()
    variant = json.loads(tools["http_request"].invoke({"method": "GET", "url": f"{origin}/about"}))
    r3 = json.loads(tools["record_finding"].invoke(
        {**base, "traffic_ids": [tid, variant["traffic_id"]]}))
    assert r3["ok"] is True
    findings = repo.list_findings()
    assert len(findings) == 1 and findings[0]["status"] == "candidate"


def test_record_ledger_validates_node_and_result(chat_env):
    tools, repo, ws, cfg, origin = chat_env
    r1 = json.loads(tools["record_ledger"].invoke({
        "node_id": "no-such-node", "vuln_class": "sqli",
        "technique": "quote", "result": "negative"}))
    assert "error" in r1
    r2 = json.loads(tools["record_ledger"].invoke({
        "node_id": "x", "vuln_class": "sqli", "technique": "quote", "result": "weird"}))
    assert "error" in r2


def test_generate_payloads_ladder(chat_env):
    tools, repo, ws, cfg, origin = chat_env
    result = json.loads(tools["generate_payloads"].invoke(
        {"vuln_class": "sqli", "param_value": "1"}))
    techniques = {p["technique"] for p in result["payloads"]}
    assert {"quote", "boolean"} <= techniques


def test_list_surface_and_status(chat_env):
    tools, repo, ws, cfg, origin = chat_env
    tools["crawl_site"].invoke({"start_url": origin, "max_pages": 5, "max_depth": 2})
    routes = json.loads(tools["list_surface"].invoke({"kind": "route"}))
    assert routes["count"] >= 3
    params = json.loads(tools["list_surface"].invoke({"kind": "parameter"}))
    assert params["count"] >= 1
    status = json.loads(tools["workspace_status"].invoke({}))
    assert status["traffic_total"] >= 3
    assert status["target"] == origin


def test_nmap_without_approval_returns_guided_block(chat_env):
    tools, repo, ws, cfg, origin = chat_env
    result = json.loads(tools["nmap_scan"].invoke({"host": "127.0.0.1", "ports": "F"}))
    assert result.get("blocked") is True
    assert "approvals grant" in result["hint"]


def test_read_report_unknown(chat_env):
    tools, repo, ws, cfg, origin = chat_env
    result = json.loads(tools["read_report"].invoke({"name": "nope"}))
    assert "error" in result


def test_version_tuple_mixed_types_comparable():
    """live 测试踩到的坑: '1.18.0' vs '1.18.0a' 混型比较崩溃。"""
    from rangers.tools.cve import _version_tuple

    assert _version_tuple("1.18.0") < _version_tuple("1.18.0a")
    assert _version_tuple("2") > _version_tuple("1.9.9")
    assert _version_tuple("n/a") is None
    assert _version_tuple("1.0-beta") > _version_tuple("1.0")  # 前缀规则, 与旧语义一致


def test_tool_internal_error_returns_structured_json(chat_env):
    """工具内部异常必须返回结构化错误, 不炸 ReAct 图。"""
    tools, repo, ws, cfg, origin = chat_env

    def boom():
        raise RuntimeError("内部炸了")

    from rangers.agent_chat.tools import _cap, _guard

    guarded = _guard(boom)
    result = json.loads(guarded())
    assert "error" in result and "RuntimeError" in result["error"]


def test_web_search_unpacks_provider_tuple(chat_env, monkeypatch):
    """search() 返回 (provider, results) 元组; 曾因未解包导致 100% 崩溃
    (AttributeError: 'str' object has no attribute 'provider')。"""
    import rangers.agent_chat.tools as tools_mod
    from rangers.tools.websearch import SearchResult

    fake = [SearchResult("bing", "蝉知 注入 CVE", "https://x/1", "snippet")]

    def fake_search(query, providers=None, proxy=None):
        return "bing", fake

    monkeypatch.setattr(tools_mod.websearch_mod, "search", fake_search)
    tools, repo, ws, cfg, origin = chat_env
    result = json.loads(tools["web_search"].invoke({"query": "chanzhi sqli"}))
    assert len(result) == 1
    assert result[0]["title"] == "蝉知 注入 CVE"
    # 证据落盘 (websearch 目录)
    saved = list((ws / "evidence" / "websearch").glob("*.json"))
    assert len(saved) == 1
    payload = json.loads(saved[0].read_text(encoding="utf-8"))
    assert payload["provider"] == "bing"

    # 空结果: 不落盘也不崩
    def fake_search_empty(query, providers=None, proxy=None):
        return "none", []

    monkeypatch.setattr(tools_mod.websearch_mod, "search", fake_search_empty)
    empty = json.loads(tools["web_search"].invoke({"query": "nothing"}))
    assert empty == []


def test_record_ledger_positive_requires_traffic_evidence(chat_env):
    """AI 手动记账: positive/suspected 必须带 http_request 的 traffic_id, 防空口声称。"""
    tools, repo, ws, cfg, origin = chat_env
    tools["crawl_site"].invoke({"start_url": origin, "max_pages": 2})
    surface = json.loads(tools["list_surface"].invoke({"kind": "route"}))
    node_id = surface["nodes"][0]["id"]

    # 无 traffic_id 的 positive → 工具拒绝
    r1 = json.loads(tools["record_ledger"].invoke({
        "node_id": node_id, "vuln_class": "sqli", "technique": "quote",
        "result": "positive", "note": "x"}))
    assert "traffic_id" in r1.get("error", "")

    # 编造不存在的 traffic_id → 拒绝
    r2 = json.loads(tools["record_ledger"].invoke({
        "node_id": node_id, "vuln_class": "sqli", "technique": "quote",
        "result": "positive", "note": "x", "traffic_id": "t-no-such"}))
    assert "不存在" in r2.get("error", "")

    # 带真实 traffic_id → 通过
    res = json.loads(tools["http_request"].invoke({"method": "GET", "url": f"{origin}/x"}))
    r3 = json.loads(tools["record_ledger"].invoke({
        "node_id": node_id, "vuln_class": "sqli", "technique": "quote",
        "result": "positive", "note": "x", "traffic_id": res["traffic_id"]}))
    assert r3.get("ok") is True
    # negative 允许不带证据 (阴性无需复现)
    r4 = json.loads(tools["record_ledger"].invoke({
        "node_id": node_id, "vuln_class": "sqli", "technique": "boolean",
        "result": "negative"}))
    assert r4.get("ok") is True


def test_http_batch_accepts_twelve_and_rejects_twenty_one(chat_env):
    tools, repo, _ws, _cfg, origin = chat_env
    urls = [{"method": "GET", "url": f"{origin}/about?i={i}", "purpose": "batch test"}
            for i in range(12)]
    out = json.loads(tools["http_batch"].invoke({"requests": urls}))
    assert out["count"] == 12
    assert out["by_status"]["200"] == 12
    assert all("headers" not in item for item in out["results"])   # 2xx 不回头部

    too_many = [{"method": "GET", "url": f"{origin}/about?j={i}"} for i in range(21)]
    with pytest.raises(Exception):        # 参数 schema 上限 20, 超了直接拒绝
        tools["http_batch"].invoke({"requests": too_many})


def test_record_ledger_batch_and_plan_close_batch(chat_env):
    tools, repo, _ws, _cfg, _origin = chat_env
    repo.add_surface_node("param:t:GET:/s:q", "parameter", url="http://t/s",
                          attrs={"name": "q", "in": "query"})
    repo.add_plan_item("param:t:GET:/s:q#sqli", "param:t:GET:/s:q", "sqli")

    entries = [
        {"node_id": "param:t:GET:/s:q", "vuln_class": "sqli", "technique": "quote",
         "result": "negative", "note": "quoted payload returned same body"},
        {"node_id": "param:t:GET:/s:q", "vuln_class": "sqli", "technique": "boolean",
         "result": "negative", "note": "true/false same length"},
        {"node_id": "nope", "vuln_class": "sqli", "technique": "time", "result": "negative"},
    ]
    out = json.loads(tools["record_ledger_batch"].invoke({"entries": entries}))
    assert out["added"] == 2 and len(out["errors"]) == 1

    closed = json.loads(tools["plan_close_batch"].invoke(
        {"item_ids": ["param:t:GET:/s:q#sqli"]}))
    assert closed["closed"] + len(closed["still_open"]) == 1


def test_run_script_batch_survives_sqlite_row(chat_env):
    """run_script batch 会读 run.target_url; repo.get_run() 返回 Row, 不能直接 .get()。"""
    from rangers.tools import script_run as sr

    tools, _repo, ws, _cfg, _origin = chat_env
    sr.set_permission(ws, "full")
    out = json.loads(tools["run_script"].invoke({
        "title": "row regression", "mode": "batch",
        "code": "emit('ok')\n"}))
    assert "AttributeError" not in json.dumps(out), out
