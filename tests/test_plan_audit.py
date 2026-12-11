"""计划审计: 静态资源/方法不匹配/重复/分页参数当 IDOR 能被筛出来, 移除可追溯。"""
from __future__ import annotations

import json

import pytest

from rangers.core import planning
from rangers.core.paths import DB_NAME
from rangers.core.state import StateRepo


@pytest.fixture()
def repo(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    r = StateRepo(ws / DB_NAME)
    rows = [
        ("n-js", "GET", "https://x.test/static/app.js", {"path": "/static/app.js"}),
        ("n-login", "GET", "https://x.test/login", {"path": "/login", "method": "GET"}),
        ("n-upload", "GET", "https://x.test/upload", {"path": "/upload", "method": "GET"}),
        ("n-page", "POST", "https://x.test/list", {"path": "/list", "method": "POST"}),
    ]
    for node_id, method, url, attrs in rows:
        r.db.execute("INSERT OR REPLACE INTO surface_node(id,kind,method,url,attrs_json,created_at)"
                     " VALUES (?,'route',?,?,?,0)", (node_id, method, url,
                                                     json.dumps(attrs, ensure_ascii=False)))
    plan = [
        ("i-js", "n-js", "sqli"),
        ("i-upload", "n-upload", "upload"),
        ("i-page", "n-page", "idor"),
        ("i-dup1", "n-page", "sqli"),
        ("i-dup2", "n-page", "sqli"),      # 同 URL×class 重复
    ]
    for item_id, node_id, vc in plan:
        r.db.execute("INSERT INTO plan_item(id,node_id,vuln_class,depth_json,status,note,updated_at)"
                     " VALUES (?,?,?,'[]','pending',NULL,0)", (item_id, node_id, vc))
    # 分页参数节点 (参数类)
    r.db.execute("INSERT INTO surface_node(id,kind,method,url,attrs_json,created_at)"
                 " VALUES ('p-page','parameter','POST','https://x.test/list',?,0)",
                 (json.dumps({"name": "page"}, ensure_ascii=False),))
    r.db.execute("INSERT INTO plan_item(id,node_id,vuln_class,depth_json,status,note,updated_at)"
                 " VALUES ('i-param','p-page','idor','[]','pending',NULL,0)")
    r.db.commit()
    yield r
    r.close()


def test_audit_finds_noise(repo):
    out = planning.audit_plans(repo)
    flagged = {row["item_id"]: row["reasons"] for row in out["suspicious"]}
    assert any("静态资源" in r for r in flagged["i-js"])
    assert any("需要写请求" in r for r in flagged["i-upload"])
    assert any("分页参数" in r for r in flagged["i-param"])
    assert "i-dup2" in flagged and any("重复" in r for r in flagged["i-dup2"])
    assert "i-dup1" not in flagged          # 第一条保留, 只标重复的那条


def test_drop_is_auditable_and_only_touches_pending(repo):
    out = planning.drop_plans(repo, ["i-js", "i-dup2"], "静态资源/重复项")
    assert out["ok"] and set(out["dropped"]) == {"i-js", "i-dup2"}
    row = repo.db.execute("SELECT status,note FROM plan_item WHERE id='i-js'").fetchone()
    assert row["status"] == "inapplicable" and "计划审计" in row["note"]

    # 已终态的不动
    again = planning.drop_plans(repo, ["i-js"], "再删一次")
    assert again["skipped"] == ["i-js"]
    # 没理由直接拒绝
    assert planning.drop_plans(repo, ["i-dup1"], "")["ok"] is False


def test_transport_refusal_is_blocked_not_retryable():
    from rangers.agents.domain import ProbeBlocked

    class Ctx:
        class repo:
            @staticmethod
            def record_ledger(*a, **k): pass
            @staticmethod
            def update_plan_item(*a, **k): pass
            @staticmethod
            def set_coverage(*a, **k): pass

        @staticmethod
        def event(*a, **k): pass

    item = {"id": "i1", "node_id": "n1", "vuln_class": "sqli"}
    with pytest.raises(ProbeBlocked):
        from rangers.agents.domain import require_response
        require_response(Ctx, item, {"error": "Server disconnected without sending a response."},
                         "sqli baseline")
