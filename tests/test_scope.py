import pytest

from rangers.core.scope import ScopeGuard
from rangers.core.state import StateRepo


@pytest.fixture()
def repo(tmp_path):
    return StateRepo(tmp_path / "state.sqlite")


@pytest.fixture()
def guard(repo):
    repo.add_scope_origin("https", "example.com", 443)
    return ScopeGuard(repo)


def test_out_of_scope_host_rejected(guard):
    d = guard.check("GET", "https://evil.com/x")
    assert not d.allowed
    assert "out of scope" in d.reason


def test_out_of_scope_port_rejected(guard):
    assert not guard.check("GET", "https://example.com:8443/x").allowed


def test_default_port_normalized(guard):
    d = guard.check("GET", "https://example.com/x")
    assert d.allowed and d.risk == "P1"


def test_scheme_must_match_scope(repo):
    repo.add_scope_origin("http", "example.com", 80)
    g = ScopeGuard(repo)
    assert g.check("GET", "http://example.com/").allowed
    assert not g.check("GET", "https://example.com/").allowed


def test_non_http_scheme_rejected(guard):
    assert not guard.check("GET", "ftp://example.com/x").allowed
    assert not guard.check("GET", "file:///etc/passwd").allowed


def test_dangerous_path_rejected(guard):
    assert not guard.check("GET", "https://example.com/api/auth/logout").allowed


def test_post_business_write_auto_allowed(guard):
    """POST(业务写)自动放行, 不再需要审批; 危险路径词表仍拦截。"""
    d = guard.check("POST", "https://example.com/api/login")
    assert d.allowed and d.risk == "P3"
    # 危险路径兜底仍在 (即使 POST)
    assert not guard.check("POST", "https://example.com/api/auth/logout").allowed
    assert not guard.check("POST", "https://example.com/admin/reset").allowed


def test_post_allowed_after_grant(guard, repo):
    # PUT 等非自动写仍需审批 (沿用 P2 语义)
    repo.grant_approval("P2", "login test", uses=1, ttl_minutes=30)
    d = guard.check("PUT", "https://example.com/api/login", purpose="login test")
    assert d.allowed and d.approval_id is not None


def test_approval_uses_exhausted(guard, repo):
    repo.grant_approval("P2", "login test", uses=1, ttl_minutes=30)
    assert guard.check("PUT", "https://example.com/api/login", purpose="login test").allowed
    assert not guard.check("PUT", "https://example.com/api/login", purpose="login test").allowed


def test_expired_approval_invalid(guard, repo):
    repo.grant_approval("P2", "login test", uses=1, ttl_minutes=0)
    assert not guard.check("PUT", "https://example.com/api/login", purpose="login test").allowed


def test_purpose_must_match(guard, repo):
    repo.grant_approval("P2", "login test", uses=1, ttl_minutes=30)
    assert not guard.check("PUT", "https://example.com/api/login", purpose="other").allowed


def test_grant_merges_uses(guard, repo):
    repo.grant_approval("P2", "p", uses=1, ttl_minutes=30)
    repo.grant_approval("P2", "p", uses=2, ttl_minutes=30)
    assert guard.check("PUT", "https://example.com/a", purpose="p").allowed
    assert guard.check("PUT", "https://example.com/b", purpose="p").allowed
    assert guard.check("PUT", "https://example.com/c", purpose="p").allowed
    assert not guard.check("PUT", "https://example.com/d", purpose="p").allowed


def test_dry_run_does_not_consume(guard, repo):
    repo.grant_approval("P2", "p", uses=1, ttl_minutes=30)
    assert guard.check("PUT", "https://example.com/a", purpose="p", consume=False).allowed
    assert guard.check("PUT", "https://example.com/a", purpose="p", consume=False).allowed
    assert guard.check("PUT", "https://example.com/a", purpose="p").allowed


def test_unknown_method_defaults_to_p2(guard):
    d = guard.check("TRACE", "https://example.com/x")
    assert not d.allowed
    assert "P2" in d.reason


def test_scope_enforcement_can_be_disabled(repo):
    """scope_enforce=false: 不再要求目标域名在 scope 里 (打后端/跨域靶场)。

    只关 origin 白名单; 危险路径词表仍然拦 —— 不是"全放开"。
    """
    g = ScopeGuard(repo, enforce=False)
    d = g.check("GET", "http://9c6de043ecd2.http-ctf2.dasctf.com/")
    assert d.allowed and "scope enforcement off" in d.reason
    assert not g.check("GET", "https://evil.test/logout").allowed


def test_scope_enforcement_default_stays_on(repo):
    g = ScopeGuard(repo)
    assert not g.check("GET", "http://not-whitelisted.test/").allowed
