"""多租户越权 (同一身份换租户参数) 的验证契约 + 具名会话导入 Cookie。"""
from __future__ import annotations

import json

import pytest

from rangers.core.requests import Request
from rangers.core.state import StateRepo
from rangers.core.traffic import persist_exchange
from rangers.core.validation import evaluate
from rangers.tools.sessions import create_session, restore_cookies

OWN = "41fef2c9a7e24dd3aa23bdf2cab84d2a"
OTHER = "c94852887ecb44a6aca283354a7e28bc"


@pytest.fixture()
def repo(tmp_path):
    value = StateRepo(tmp_path / "s.sqlite")
    yield value
    value.close()


def _body(tenant: str, total: int) -> bytes:
    return json.dumps({"data": {"total": total,
                                "data": [{"code": tenant, "loginName": "qa_pt_admin01",
                                          "name": "万晓"}]}}).encode()


def _record(repo, ws, tenant: str, total: int, identity: str | None) -> str:
    request = Request("GET", f"http://t/users?code={tenant}", (("Host", "t"),), b"",
                      "qa", identity)
    return persist_exchange(repo, ws, request, status=200,
                            response_body=_body(tenant, total))


def _evidence(repo, ws, *, identity="qa_pt_admin01", probe_tenant=OTHER,
              probe_path="/users", probe_body_tenant=None):
    pairs = []
    for _ in range(2):
        baseline = _record(repo, ws, OWN, 575, identity)
        probe = Request("GET", f"http://t{probe_path}?code={probe_tenant}",
                        (("Host", "t"),), b"", "qa", identity)
        probe_id = persist_exchange(repo, ws, probe, status=200,
                                    response_body=_body(probe_body_tenant or probe_tenant, 46))
        pairs.append([baseline, probe_id])
    identity_tid = _record(repo, ws, OWN, 575, identity)
    return {
        "pairs": pairs, "parameter": "code", "location": "query",
        "control_value": OWN, "probe_value": probe_tenant,
        "owner_pointer": "/data/data/0/code", "resource_pointer": "/data/total",
        "identity_traffic": identity_tid, "identity_pointer": "/data/data/0/code",
    }


def test_tenant_isolation_confirmed_with_named_session(repo, tmp_path):
    """同一具名会话只改租户参数就读到别家数据 → confirmed。"""
    fid = repo.add_finding("跨租户读取用户列表", "idor")
    result = evaluate(repo, fid, "tenant-isolation", _evidence(repo, tmp_path))
    assert result["status"] == "confirmed", result
    assert "another tenant" in result["reason"]


def test_tenant_isolation_requires_named_identity(repo, tmp_path):
    """直接贴 Cookie 头 (identity=None) 不能过 —— 必须先建具名会话。"""
    fid = repo.add_finding("跨租户读取用户列表", "idor")
    result = evaluate(repo, fid, "tenant-isolation", _evidence(repo, tmp_path, identity=None))
    assert result["status"] == "candidate"
    assert "Named session identity required" in result["reason"]


def test_tenant_isolation_rejects_same_tenant_probe(repo, tmp_path):
    fid = repo.add_finding("跨租户读取用户列表", "idor")
    # 参数换了, 但服务端仍然只返回本租户 (即没有越界) → 不能算
    result = evaluate(repo, fid, "tenant-isolation",
                      _evidence(repo, tmp_path, probe_body_tenant=OWN))
    assert result["status"] == "candidate"
    assert "did not cross the tenant boundary" in result["reason"]


def test_tenant_isolation_rejects_multi_variable_pairs(repo, tmp_path):
    """探针连路径都换了 (不是单变量) → 不能算。"""
    fid = repo.add_finding("跨租户读取用户列表", "idor")
    result = evaluate(repo, fid, "tenant-isolation",
                      _evidence(repo, tmp_path, probe_path="/other-users"))
    assert result["status"] == "candidate"
    assert "differ only in the declared tenant parameter" in result["reason"]


def test_create_session_imports_cookie_header(repo, tmp_path):
    """登录态可以直接从 Cookie 头接管; 重复导入是更新不是主键冲突。"""
    repo.create_run("http://target.test/")
    create_session(repo, "qa", "qa_pt_admin01",
                   cookie_header="REDISSESSION=abc123; theme=dark")
    jar, identity = restore_cookies(repo, "qa")
    assert identity == "qa_pt_admin01"
    assert {c.name: c.value for c in jar.jar}["REDISSESSION"] == "abc123"

    create_session(repo, "qa", "qa_pt_admin01", cookie_header="REDISSESSION=xyz")
    jar2, _ = restore_cookies(repo, "qa")
    assert {c.name: c.value for c in jar2.jar}["REDISSESSION"] == "xyz"


def test_imported_cookies_revalidate_a_dead_session(repo, tmp_path):
    """session_check 判过 invalid 的会话, 导入新 Cookie 后应恢复可用。"""
    from rangers.tools.sessions import set_validity
    repo.create_run("http://target.test/")
    create_session(repo, "qa", "qa_pt_admin01")
    set_validity(repo, "qa", False, "old cookie")
    with pytest.raises(ValueError):
        restore_cookies(repo, "qa")
    create_session(repo, "qa", "qa_pt_admin01", cookie_header="SESSION=fresh")
    jar, _ = restore_cookies(repo, "qa")
    assert {c.name: c.value for c in jar.jar}["SESSION"] == "fresh"


def test_tenant_isolation_accepts_dotted_json_parameter(repo, tmp_path):
    """`keywords.code` 这种嵌套 JSON 参数不需要额外传 json_path。"""
    fid = repo.add_finding("跨租户读取用户列表", "idor")

    def record(tenant: str, total: int) -> str:
        request = Request(
            "POST", "http://t/userList",
            (("Host", "t"), ("Content-Type", "application/json")),
            json.dumps({"keywords": {"code": tenant}, "page": 1}).encode(),
            "qa", "qa_admin")
        return persist_exchange(repo, ws, request, status=200,
                                response_body=_body(tenant, total))

    ws = tmp_path
    pairs = [[record(OWN, 575), record(OTHER, 46)] for _ in range(2)]
    evidence = {
        "pairs": pairs, "parameter": "keywords.code", "location": "json",
        "control_value": OWN, "probe_value": OTHER,
        "owner_pointer": "/data/data/0/code", "resource_pointer": "/data/total",
        "identity_traffic": record(OWN, 575),
        "identity_pointer": "/data/data/0/code",
    }
    result = evaluate(repo, fid, "tenant-isolation", evidence)
    assert result["status"] == "confirmed", result


def test_http_request_forwards_named_session(monkeypatch, repo, tmp_path):
    """http_request 必须能把 session 传下去 (否则请求永远是匿名, identity 记不上)。"""
    from rangers.agent_chat import tools as tools_mod
    from rangers.config import RangersConfig

    repo.create_run("http://t/")
    create_session(repo, "qa", "qa_pt_admin01")
    captured = {}

    def fake_send(repo_, ws_, cfg_, method, url, **kwargs):
        captured.update(kwargs, method=method, url=url)
        return {"status": 200, "text": "ok", "traffic_id": "t-1", "headers": {},
                "reason": "in scope", "url": url}

    monkeypatch.setattr(tools_mod, "send", fake_send)
    tools = {t.name: t for t in tools_mod.make_tools(repo, tmp_path, RangersConfig())}

    out = json.loads(tools["http_request"].invoke(
        {"method": "GET", "url": "http://t/x", "session": "qa"}))
    assert out["status"] == 200 and captured["session"] == "qa"

    missing = json.loads(tools["http_request"].invoke(
        {"method": "GET", "url": "http://t/x", "session": "nope"}))
    assert "不存在" in missing["error"]


def test_tenant_isolation_ignores_pointer_that_hits_the_envelope(repo, tmp_path):
    """真实事故: owner_pointer 写成 "/code" 撞上响应信封的 code:0。

    以前 owner 变成整数 0, 之后不管怎么改 identity 都报 "not bound to the baseline
    tenant", agent 以为身份格式错了, 连换 4 种写法还在原地。现在租户归属取
    control_value (已被 mutate 反推校验过), 指针写错不影响判定。
    """
    fid = repo.add_finding("跨租户读取用户列表", "idor")
    evidence = _evidence(repo, tmp_path)
    evidence.update({"owner_pointer": "/code",          # 信封字段: 0
                     "identity_pointer": "/data/data/0/code",
                     "resource_pointer": "/data/data"})  # 列表 → 取长度
    result = evaluate(repo, fid, "tenant-isolation", evidence)
    assert result["status"] == "confirmed", result


def test_tenant_isolation_error_says_what_it_read(repo, tmp_path):
    """对不上时, 报错要写清"期望哪个值、从哪来、实际读到什么、响应长什么样"。"""
    fid = repo.add_finding("跨租户读取用户列表", "idor")
    evidence = _evidence(repo, tmp_path)
    evidence.update({"owner_value": "ffffffffffffffff", "owner_pointer": "/nope"})
    result = evaluate(repo, fid, "tenant-isolation", evidence)
    assert result["status"] == "candidate"
    reason = result["reason"]
    assert "expected 'ffffffffffffffff' (from owner_value)" in reason
    assert "→ '41fef2c9a7e24dd3aa23bdf2cab84d2a'" in reason   # 实际读到什么
    assert "body {data}" in reason                            # 响应形状


def test_tenant_isolation_identity_traffic_must_show_own_account(repo, tmp_path):
    """identity 写成 user@tenant 时, 身份流量必须能读到自己的账号记录。"""
    fid = repo.add_finding("跨租户读取用户列表", "idor")
    evidence = _evidence(repo, tmp_path, identity="someone_else@41fef2c9")
    result = evaluate(repo, fid, "tenant-isolation", evidence)
    assert result["status"] == "candidate"
    assert "own account" in result["reason"]


def _object(repo, ws, identity: str, owner: str) -> str:
    request = Request("GET", "http://t/object/7", (("Host", "t"),), b"", "qa", identity)
    return persist_exchange(repo, ws, request, status=200,
                            response_body=json.dumps({"owner": owner, "id": 7}).encode())


def test_object_access_accepts_user_at_tenant_identity(repo, tmp_path):
    """identity 写成 user@tenant 时, object-access 仍应认账号段 (租户后缀不该影响)。"""
    fid = repo.add_finding("越权读取对象", "idor")
    pairs = [[_object(repo, tmp_path, "alice@t1", "alice"),
              _object(repo, tmp_path, "bob@t1", "alice")] for _ in range(2)]
    result = evaluate(repo, fid, "object-access",
                      {"pairs": pairs, "owner_pointer": "/owner", "resource_pointer": "/id"})
    assert result["status"] == "reproduced", result


def test_object_access_rejects_same_account_from_another_tenant(repo, tmp_path):
    """同一个账号换租户不算"另一个身份" —— 该走 tenant-isolation。"""
    fid = repo.add_finding("越权读取对象", "idor")
    pairs = [[_object(repo, tmp_path, "alice@t1", "alice"),
              _object(repo, tmp_path, "alice@t2", "alice")] for _ in range(2)]
    result = evaluate(repo, fid, "object-access",
                      {"pairs": pairs, "owner_pointer": "/owner", "resource_pointer": "/id"})
    assert result["status"] == "candidate"
    assert "Different authorized identities required" in result["reason"]


def test_independent_replay_can_demote_a_confirmed_finding(repo, tmp_path):
    """独立复验只到 reproduced 时, 结论必须跟着降 —— 否则报告门禁永远过不去。

    门禁要求 confirmed 必须带 evaluator='independent-replay' 的 confirmed 记录;
    而复验若只到 reproduced 又不降级, 这条 finding 就卡在"缺独立确认"上, 没人能补。
    """
    fid = repo.add_finding("越权读取对象", "idor")
    repo.update_finding(fid, status="confirmed")
    pairs = [[_object(repo, tmp_path, "alice@t1", "alice"),
              _object(repo, tmp_path, "bob@t1", "alice")] for _ in range(2)]
    evidence = {"pairs": pairs, "owner_pointer": "/owner", "resource_pointer": "/id"}

    result = evaluate(repo, fid, "object-access", evidence, evaluator="independent-replay")
    assert result["status"] == "reproduced"
    assert repo.get_finding(fid)["status"] == "reproduced"


def test_agent_attempt_cannot_demote_a_confirmed_finding(repo, tmp_path):
    """普通提交 (evaluator=agent) 拿到弱结果时不许降级 —— 只挡"未完成的尝试"。"""
    fid = repo.add_finding("越权读取对象", "idor")
    repo.update_finding(fid, status="confirmed")
    pairs = [[_object(repo, tmp_path, "alice@t1", "alice"),
              _object(repo, tmp_path, "bob@t1", "alice")] for _ in range(2)]
    evidence = {"pairs": pairs, "owner_pointer": "/owner", "resource_pointer": "/id"}

    result = evaluate(repo, fid, "object-access", evidence, evaluator="agent")
    assert result["status"] == "reproduced"
    assert repo.get_finding(fid)["status"] == "confirmed"


def test_cookie_header_accepts_prefix_and_drops_attributes():
    """`Cookie: a=1` / 整段 Set-Cookie 都不该静默生成一个用不了的会话。"""
    from rangers.tools.sessions import _parse_cookie_header

    assert _parse_cookie_header("Cookie: REDISSESSION=abc; theme=dark")[0] == [
        ("REDISSESSION", "abc"), ("theme", "dark")]
    pairs, skipped = _parse_cookie_header("a=1; Path=/; HttpOnly; Expires=Wed, 21 Oct 2015")
    assert pairs == [("a", "1")]
    assert "path" in [s.lower() for s in skipped]


def test_create_session_reports_when_nothing_parsed(repo):
    repo.create_run("http://target.test/")
    info = create_session(repo, "qa", "qa_admin", cookie_header='"just-a-json-string"')
    assert info["cookies"] == 0 and info["warning"]
