"""实战细节检查: JSON 嵌套参数基线、未授权口径、sourcemap 取回校验、退出后会话失效。"""
from __future__ import annotations

import json

import pytest

from rangers.core import exposure
from rangers.core.requests import Request
from rangers.core.state import StateRepo
from rangers.core.traffic import persist_exchange
from rangers.tools.jsanalyze import _verify_source_maps, analyze_js
from rangers.tools.sessions import check_logout, judge_logout_invalidation


@pytest.fixture
def repo(tmp_path):
    value = StateRepo(tmp_path / "s.sqlite")
    yield value
    value.close()


# ---- 1. 嵌套 JSON 参数（JSON-body SQLi 的前提） -------------------------------

def test_nested_json_param_baseline_is_found(repo, tmp_path):
    """`{"user":{"id":1}}` 里的 id 必须能按 json_path 找到基线。

    旧实现只查顶层 `name in data`，嵌套参数一律返回 None → 探测记 blocked →
    JSON-body SQLi/IDOR 整类永远测不了。
    """
    from rangers.agents.domain import param_target
    request = Request("POST", "http://t/api/user",
                      (("Content-Type", "application/json"),),
                      b'{"user":{"id":1},"name":"a"}')
    persist_exchange(repo, tmp_path, request, status=200, response_body=b"{}")
    repo.add_surface_node("route:t:POST:/api/user", "route", method="POST",
                          url="http://t/api/user", attrs={"path": "/api/user"})
    node_id = "param:t:POST:/api/user:id"
    repo.add_surface_node(node_id, "parameter", method="POST", url="http://t/api/user",
                          attrs={"name": "id", "in": "json", "json_path": ["user", "id"],
                                 "value": 1, "parent": "route:t:POST:/api/user"})
    target = param_target(repo, repo.get_surface_node(node_id))
    assert target is not None
    assert target["json_path"] == ["user", "id"]
    assert target["baseline_value"] == 1


def test_nested_json_path_missing_still_rejected(repo, tmp_path):
    """json_path 指错时必须拒绝（不能随便抓一条同 URL 的流量当基线）。"""
    from rangers.agents.domain import param_target
    request = Request("POST", "http://t/api/user",
                      (("Content-Type", "application/json"),), b'{"user":{"name":"a"}}')
    persist_exchange(repo, tmp_path, request, status=200, response_body=b"{}")
    node_id = "param:t:POST:/api/user:missing"
    repo.add_surface_node(node_id, "parameter", method="POST", url="http://t/api/user",
                          attrs={"name": "missing", "in": "json",
                                 "json_path": ["user", "missing"]})
    assert param_target(repo, repo.get_surface_node(node_id)) is None


# ---- 2. 未授权口径 -----------------------------------------------------------

def test_static_js_is_not_unauthorized():
    assert exposure.is_static_or_js("/admin/app.js") is True
    assert exposure.is_static_or_js("/admin/index.html") is False


def test_login_page_detection():
    assert exposure.is_login_page('<input type="password" name="pwd">') is True
    assert exposure.is_login_page("请登录 用户名 密码") is True
    # 只是页面里有个"退出登录"链接, 不是登录页
    assert exposure.is_login_page('<a href="/logout">退出登录</a>') is False


def test_data_bearing_requires_real_business_response():
    assert exposure.is_data_bearing('{"users":[{"id":1}]}', "application/json") is True
    assert exposure.is_data_bearing("<html><body>欢迎</body></html>", "text/html") is False
    assert exposure.is_data_bearing("<html><body>用户管理</body></html>", "text/html") is True


# ---- 3. sourcemap 暴露 -------------------------------------------------------

VALID_MAP = json.dumps({"version": 3, "file": "app.js", "mappings": "AAAA",
                        "sources": ["src/main.ts", "WEB-INF/web.xml"],
                        "sourcesContent": ["export const a=1", None]})


def test_source_map_refs_resolve_relative_urls():
    js = "var a=1;\n//# sourceMappingURL=app.js.map"
    refs = exposure.source_map_refs(js, "http://t/static/app.js")
    assert refs and refs[0]["url"] == "http://t/static/app.js.map"
    assert refs[0]["inline"] is False


def test_source_map_evidence_distinguishes_real_map_from_404_page():
    evidence = exposure.map_evidence(VALID_MAP, url="http://t/a.map")
    assert evidence is not None
    assert evidence["source_count"] == 2
    assert "src/main.ts" in evidence["sensitive_sources"]
    assert evidence["embeds_sources_content"] is True
    assert exposure.map_evidence("<html>404 Not Found</html>") is None
    assert exposure.map_evidence('{"version":3}') is None


def test_inline_source_map_is_decoded():
    import base64
    uri = "data:application/json;base64," + base64.b64encode(VALID_MAP.encode()).decode()
    assert exposure.decode_data_uri(uri) == VALID_MAP


def test_analyze_js_reports_source_map_refs():
    result = analyze_js("//# sourceMappingURL=app.js.map", "http://t/app.js")
    assert result["source_maps"][0]["url"] == "http://t/app.js.map"


def test_verify_source_maps_records_verified_exposure(repo, tmp_path, monkeypatch):
    from rangers.config import RangersConfig
    import rangers.tools.jsanalyze as js

    def fake_send(repo_, ws, cfg, method, url, **kwargs):
        return {"status": 200, "text": VALID_MAP, "traffic_id": "tid-1"}

    monkeypatch.setattr(js, "send", fake_send)
    result = analyze_js("//# sourceMappingURL=app.js.map", "http://t/app.js")
    confirmed = _verify_source_maps(repo, tmp_path, RangersConfig(), "http://t/app.js",
                                    result, guard=None, client=None)
    assert confirmed == 1
    node = repo.get_surface_node("file:t:/app.js.map")
    assert node is not None
    assert json.loads(node["attrs_json"])["type"] == "sourcemap"
    assert any(b["kind"] == "exposure" for b in repo.list_blackboard())


def test_verify_source_maps_ignores_fake_map(repo, tmp_path, monkeypatch):
    """注释里的死链/404 不算源码泄露。"""
    from rangers.config import RangersConfig
    import rangers.tools.jsanalyze as js

    monkeypatch.setattr(js, "send",
                        lambda *a, **k: {"status": 200, "text": "<html>nope</html>", "traffic_id": "t"})
    result = analyze_js("//# sourceMappingURL=app.js.map", "http://t/app.js")
    assert _verify_source_maps(repo, tmp_path, RangersConfig(), "http://t/app.js",
                               result, guard=None, client=None) == 0


# ---- 4. 退出后会话失效 -------------------------------------------------------

@pytest.mark.parametrize("verify,marker,invalidated", [
    ({"status": 401}, None, True),
    ({"status": 302}, None, True),
    ({"status": 200, "text": '<input type="password">'}, None, True),
    ({"status": 200, "text": "用户列表 admin"}, "用户列表", False),
    ({"status": 200, "text": "ok"}, None, None),
    ({"blocked": True}, None, None),
])
def test_judge_logout_invalidation(verify, marker, invalidated):
    verdict = judge_logout_invalidation(logout={"status": 200}, verify=verify,
                                        expect_marker=marker)
    assert verdict["invalidated"] is invalidated


def test_check_logout_writes_blackboard_on_still_valid_session(repo, tmp_path, monkeypatch):
    import rangers.tools.http_client as http_client

    def fake_send(repo_, ws, cfg, method, url, **kwargs):
        if "logout" in url:
            return {"status": 200, "text": "bye", "traffic_id": "t-logout"}
        return {"status": 200, "text": "用户列表 admin", "traffic_id": "t-verify"}

    monkeypatch.setattr(http_client, "send", fake_send)
    out = check_logout(repo, tmp_path, None, session="s1",
                       logout_url="http://t/logout", verify_url="http://t/admin/users",
                       expect_marker="用户列表")
    assert out["invalidated"] is False
    assert any(b["kind"] == "exposure" and "会话未失效" in b["content"]
               for b in repo.list_blackboard())
