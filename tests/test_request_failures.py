import importlib

import httpx
import pytest

from rangers.config import RangersConfig
from rangers.core.state import StateRepo
from rangers.graph.guards import completeness_gate, depth_gate
from rangers.graph.nodes import RangersApp


@pytest.mark.parametrize("role,vuln_class,kind,name", [
    ("injection", "sqli", "parameter", "q"),
    ("file", "lfi", "parameter", "file"),
    ("auth", "auth", "route", ""),
    ("auth", "idor", "parameter", "id"),
    ("business", "business-logic", "route", "amount"),
    ("business", "business-logic", "route", ""),
])
@pytest.mark.parametrize("fail_at", [1, 2])
def test_transport_error_halts_task_and_can_resume(tmp_path, monkeypatch, role, vuln_class, kind, name, fail_at):
    module = importlib.import_module(f"rangers.agents.{role}")
    repo = StateRepo(tmp_path / "state.sqlite")
    try:
        url = "http://target.test/admin" + (f"?{name}=1" if name else "")
        repo.create_run(url)
        repo.add_scope_origin("http", "target.test", 80)
        route = "route:target.test:GET:/admin"
        repo.add_surface_node(route, "route", method="GET", url=url, attrs={"path": "/admin"})
        node = route
        if name:
            param = f"param:target.test:GET:/admin:{name}"
            repo.add_surface_node(param, "parameter", method="GET", url=url,
                                  attrs={"name": name, "in": "query"})
            if kind == "parameter":
                node = param
        repo.add_plan_item("pi", node, vuln_class)
        task = f"{role}-001"
        repo.add_task(task, "domain", f"{role}-agent", "Probe test")
        attempts = []

        def respond(request):
            attempts.append(request)
            if len(attempts) == fail_at:
                raise httpx.ReadTimeout("test timeout", request=request)
            # auth 的 route 检查现在要求"匿名 200 且确实是业务数据"才会重放第二次;
            # 用纯文本 "public page" 会正确地判为"不构成未授权"而只有一个请求,
            # 本用例要验证的是**第二次请求失败**时的停摆语义, 所以这里给业务页面。
            if role == "auth" and vuln_class == "auth" and kind == "route":
                return httpx.Response(200, text="<html><body>用户管理 admin console</body></html>",
                                      headers={"Content-Type": "text/html"}, request=request)
            return httpx.Response(200, text="public page", request=request)

        monkeypatch.setattr(module, "make_client", lambda cfg: httpx.Client(transport=httpx.MockTransport(respond)))
        app = RangersApp(repo, tmp_path, RangersConfig(), executors={role: getattr(module, f"run_{role}")})
        monkeypatch.setattr(app, "_build_llm", lambda role: None)
        result = app._run_one_task(task)
        assert "halted" in result
        assert "test timeout" in result["halted"]
        assert repo.get_task(task)["status"] == "claimed"
        assert repo.get_plan_item("pi")["status"] == "pending"
        assert repo.coverage_summary().get("untested", 0) >= 1
        rows = repo.list_ledger(node, vuln_class)
        assert rows[-1]["result"] == "error"
        assert not repo.list_findings()
        assert completeness_gate(repo) is not None
        failed_traffic = repo.db.execute("SELECT * FROM traffic WHERE status IS NULL").fetchall()
        assert len(failed_traffic) == 1

        # The next run sees the persisted pending item and produces real verdicts.
        result = app._run_one_task(task)
        assert "halted" not in result and "rework" not in result, result
        assert repo.get_task(task)["status"] == "done"
        assert completeness_gate(repo) is None
        assert any(row["result"] == "error" for row in repo.list_ledger(node, vuln_class))
    finally:
        repo.close()


@pytest.mark.parametrize("status", ["tested", "positive"])
def test_failed_technique_does_not_satisfy_depth(tmp_path, status):
    from rangers.tools.payloadgen import depth_core

    repo = StateRepo(tmp_path / "state.sqlite")
    try:
        repo.add_plan_item("pi", "node", "sqli")
        repo.update_plan_item("pi", status=status)
        for tech in depth_core("sqli"):
            repo.record_ledger("node", "sqli", tech, "negative")
        repo.record_ledger("node", "sqli", "time", "error", note="timeout")
        assert depth_gate(repo, "injection-agent") is not None
        assert completeness_gate(repo) is not None
        repo.record_ledger("node", "sqli", "time", "negative")
        assert depth_gate(repo, "injection-agent") is None
        assert completeness_gate(repo) is None
    finally:
        repo.close()
