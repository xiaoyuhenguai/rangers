"""被动检测（passive scan）: 规则加载/校验、表达式求值、采集即备注、列表备注。

对齐 Burp 被动插件的效果: **只读已落库流量**, 在请求右侧打"是什么"的备注;
不新发包、不改变目标状态。规则是资产（手写 rules.toml + 从现成插件导入的 imported-*.toml）。
"""
from __future__ import annotations

import json
import textwrap

import pytest

from rangers.core import passive, passive_expr
from rangers.core.requests import Request
from rangers.core.state import StateRepo
from rangers.core.traffic import persist_exchange


@pytest.fixture
def repo(tmp_path):
    value = StateRepo(tmp_path / "s.sqlite")
    yield value
    value.close()


def _scan(request, body, *, status=200, headers=(("Content-Type", "text/html"),), rules=None):
    return passive.scan_entry(request, status, headers, body, rules or passive.load_rules())


# ---- 1. 表达式求值器（搬运规则的语言） ---------------------------------------

def test_expression_and_or_parentheses():
    node = passive_expr.parse('(resp_body="a" || resp_body="b") && status_code="200"')
    assert passive_expr.evaluate(node, {"resp_body": "b", "status_code": "200"}) is True
    assert passive_expr.evaluate(node, {"resp_body": "b", "status_code": "404"}) is False


def test_expression_negation_and_regex():
    node = passive_expr.parse('resp_header!="application/json"')
    assert passive_expr.evaluate(node, {"resp_header": "Content-Type: text/html"}) is True
    assert passive_expr.evaluate(node, {"resp_header": "Content-Type: application/json"}) is False
    node = passive_expr.parse('resp_body~="\\/api\\/v\\d"')
    assert passive_expr.evaluate(node, {"resp_body": "/api/v2/users"}) is True


def test_expression_escaped_quotes_match_plugin_style():
    # 插件里有 resp_body="\"think_page_trace\"" 这种写法
    node = passive_expr.parse(r'resp_body="\"think_page_trace\""')
    assert passive_expr.evaluate(node, {"resp_body": '"think_page_trace"'}) is True
    assert passive_expr.evaluate(node, {"resp_body": "think_page_trace"}) is False


def test_expression_parse_errors_are_loud():
    with pytest.raises(passive_expr.ExprError):
        passive_expr.parse('resp_body="a" &&')
    with pytest.raises(passive_expr.ExprError):
        passive_expr.parse('resp_body == 1')


# ---- 2. 规则资产 -------------------------------------------------------------

def test_shipped_rules_load_and_validate():
    assert passive.validate_rules() == []
    rules = passive.load_rules()
    # 手写 + 四份导入规则包（MingDong / HaE / agentleak / jsubfinder）
    assert len(rules) >= 350
    names = {r["name"] for r in rules}
    assert "Shiro" in names                      # HaE
    assert "Anthropic API key" in names          # agentleak
    assert "Directory List" in names             # MingDong
    assert any(r["id"].startswith("jsf-") for r in rules)


def test_new_rule_packs_detect_and_dedupe():
    """HaE/agentleak/jsf 的规则可用；同义规则只保留最严重的一条（不重复备注）。"""
    rules = passive.load_rules()
    shiro = passive.scan_entry(
        Request("GET", "http://t/login"), 200,
        [("Set-Cookie", "rememberMe=deleteMe; Path=/")], b"ok", rules)
    assert [h["name"] for h in shiro] == ["Shiro"]

    anthropic = passive.scan_entry(
        Request("GET", "http://t/api"), 200, [("Content-Type", "application/json")],
        b'{"key":"sk-ant-api03-abcdefghijklmnopqrstuvwxyz012345"}', rules)
    assert any(h["name"] == "Anthropic API key" and h["severity"] == "high"
               for h in anthropic)

    pem = passive.scan_entry(
        Request("GET", "http://t/static/a.js"), 200,
        [("Content-Type", "application/javascript")], b"-----BEGIN RSA PRIVATE KEY-----", rules)
    # "SSH Private Key" / "Contains a private key" / "Private key (PEM...)" 归并为一条
    assert len([h for h in pem if "private key" in h["name"].lower()]) == 1


def test_collect_mode_returns_all_matched_values():
    """「被动扫描」表格要的是**全部**命中值（#/信息 多行），不是第一条证据。"""
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig-ant"
    token2 = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIyMjIyMjIyMjIyIn0.sig2"
    body = ('{"a":"%s","b":"%s"}' % (token, token2)).encode()
    hits = passive.scan_entry(Request("POST", "http://t/api"), 200,
                              [("Content-Type", "application/json")], body,
                              passive.load_rules(), collect=True)
    jwt = next(h for h in hits if h["name"].lower().replace(" ", "") in
               ("jsonwebtoken", "jwt"))
    assert len(jwt["matches"]) == 2
    assert any(token in value for value in jwt["matches"])


def test_validator_flags_bad_expression_and_duplicate_id(tmp_path):
    directory = tmp_path / "passive"
    directory.mkdir()
    (directory / "bad.toml").write_text(textwrap.dedent("""
        [[rules]]
        id = "dup"
        name = "坏表达式"
        scope = "response"
        expression = 'resp_body="a" &&'
        [[rules]]
        id = "dup"
        name = "重复 id"
        scope = "response"
        any_of = ["x"]
    """), encoding="utf-8")
    codes = {e["code"] for e in passive.validate_rules(directory)}
    assert "expression-invalid" in codes
    assert "id-duplicate" in codes


# ---- 3. 扫描行为 -------------------------------------------------------------

JS_BODY = b"var app=1;\n//# sourceMappingURL=app.js.map\n"


def test_sourcemap_clue_hits_js_response():
    hits = _scan(Request("GET", "http://t/static/app.js"), JS_BODY,
                 headers=(("Content-Type", "application/javascript"),))
    names = {h["name"] for h in hits}
    assert "Source Map" in names


def test_plain_json_does_not_match_sourcemap_rule():
    """噪音负例: 普通 JSON 接口不得被判成 sourcemap 线索。"""
    body = b'{"version":"3","sources":["a.ts"],"data":1}'
    hits = passive.scan_entry(Request("GET", "http://t/api/config"), 200,
                              [("Content-Type", "application/json")], body)
    assert "Source Map" not in {h["name"] for h in hits}


def test_imported_param_rule_binds_per_parameter():
    """搬来的参数类规则按参数逐个绑定: query/cmd 与 JSON 叶子都能命中。"""
    request = Request("POST", "http://t/api/run?cmd=ping",
                      (("Content-Type", "application/json"),),
                      b'{"user":{"id":1},"debug":true}')
    hits = _scan(request, b"ok", headers=(("Content-Type", "application/json"),))
    names = {h["name"] for h in hits}
    assert "RCE Parameters" in names            # param_name=cmd
    assert "Debug Logic Parameters" in names     # param_name=debug (JSON 叶子)
    assert "JSON 请求体" in names                # 手写请求规则
    assert "嵌套 JSON 体" in names


def test_request_scope_rule_not_matched_by_response_only():
    """scope=request 的规则不能因为响应正文里有同样字样就命中。"""
    rules = [r for r in passive.load_rules() if r["id"] == "json-request-body"]
    assert rules
    request = Request("GET", "http://t/plain", (), b"")
    hits = passive.scan_entry(request, 200, [("Content-Type", "text/html")],
                              b"Content-Type: application/json", rules)
    assert hits == []


# ---- 4. 采集即备注 + 列表接口 ------------------------------------------------

def test_persist_exchange_auto_annotates(repo, tmp_path):
    tid = persist_exchange(repo, tmp_path, Request("GET", "http://t/static/app.js"), status=200,
                           response_headers=[("Content-Type", "application/javascript")],
                           response_body=JS_BODY)
    hits = passive.hits_for(repo, tid)
    assert any(h["name"] == "Source Map" for h in hits)


def test_scan_all_is_idempotent(repo, tmp_path):
    persist_exchange(repo, tmp_path, Request("GET", "http://t/static/app.js"), status=200,
                     response_headers=[("Content-Type", "application/javascript")],
                     response_body=JS_BODY)
    # 模拟"老工作区/新规则": 清掉采集时自动打的备注, 再补扫
    repo.db.execute("DELETE FROM passive_hit")
    repo.db.commit()
    first = passive.scan_all(repo, limit=100)
    second = passive.scan_all(repo, limit=100)
    assert first["written"] > 0
    assert second["written"] == 0


@pytest.fixture
def ws_repo(tmp_path):
    """工作区级的 DB (desktop/http_api 按 ws/pentest-state.sqlite 打开)。"""
    value = StateRepo(tmp_path / "pentest-state.sqlite")
    yield value
    value.close()


def test_http_api_list_entries_includes_labels(ws_repo, tmp_path):
    from rangers.desktop import http_api
    persist_exchange(ws_repo, tmp_path, Request("GET", "http://t/static/app.js"), status=200,
                     response_headers=[("Content-Type", "application/javascript")],
                     response_body=JS_BODY)
    data = http_api.list_entries(ws_repo, limit=10)
    assert data["items"]
    labels = data["items"][0]["labels"]
    assert any(label["name"] == "Source Map" for label in labels)
    assert all(label["severity"] in ("info", "low", "medium", "high", "critical")
               for label in labels)


def test_http_api_entry_detail_includes_hits(ws_repo, tmp_path):
    from rangers.desktop import http_api
    tid = persist_exchange(ws_repo, tmp_path, Request("GET", "http://t/static/app.js"), status=200,
                           response_headers=[("Content-Type", "application/javascript")],
                           response_body=JS_BODY)
    detail = http_api.entry_detail(tmp_path, tid)
    assert detail is not None
    assert any(h["name"] == "Source Map" for h in detail["passive_hits"])


def test_rule_count_in_summary(repo, tmp_path):
    persist_exchange(repo, tmp_path, Request("GET", "http://t/static/app.js"), status=200,
                     response_headers=[("Content-Type", "application/javascript")],
                     response_body=JS_BODY)
    rows = passive.summary(repo)
    assert rows and rows[0]["count"] >= 1
