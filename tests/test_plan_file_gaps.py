"""P01 planner/投影直接测试 + T04 文件类"仅存在上传参数不构成测试完成"验收。"""
from __future__ import annotations

import pytest

from rangers.agents.base import RunContext
from rangers.agents.file import run_file
from rangers.agents.planner import plan_items_for, run_planner
from rangers.config import RangersConfig
from rangers.core.state import StateRepo
from rangers.graph.nodes import RangersApp
from rangers.graph.projection import build_projection, render
from rangers.tools.payloadgen import ladder


@pytest.fixture
def repo(tmp_path):
    value = StateRepo(tmp_path / "s.sqlite")
    yield value
    value.close()


def _surface(repo):
    repo.create_run("http://target.test/")
    repo.add_scope_origin("http", "target.test", 80)
    repo.add_surface_node("route:t:GET:/app.js", "route", method="GET",
                          url="http://target.test/app.js", attrs={"path": "/app.js"})
    repo.add_surface_node("route:t:POST:/user", "route", method="POST",
                          url="http://target.test/user", attrs={"path": "/user"})
    repo.add_surface_node("route:t:GET:/dl", "route", method="GET",
                          url="http://target.test/dl", attrs={"path": "/dl"})
    repo.add_surface_node("param:t:GET:/user:uid", "parameter", method="GET",
                          url="http://target.test/user", attrs={"name": "uid", "in": "query"})
    repo.add_surface_node("param:t:GET:/dl:file", "parameter", method="GET",
                          url="http://target.test/dl", attrs={"name": "file", "in": "query"})


def test_planner_rules_are_deterministic_and_scoped(repo, tmp_path):
    _surface(repo)
    items, stats = plan_items_for(repo, tmp_path)
    ids = [node for node, _ in items]
    # 静态路由 (.js 等) 跳过
    assert "route:t:GET:/app.js" not in ids
    # 路由: auth 必有; 非 GET 再补 business-logic
    assert ("route:t:POST:/user", "auth") in items
    assert ("route:t:POST:/user", "business-logic") in items
    # id 型参数: idor/sqli/xss
    for vc in ("idor", "sqli", "xss"):
        assert ("param:t:GET:/user:uid", vc) in items
    # file 型参数: lfi/sqli
    for vc in ("lfi", "sqli"):
        assert ("param:t:GET:/dl:file", vc) in items
    assert stats["routes"] == 3 and stats["params"] == 2    # 重复调用结果一致 (确定性)
    assert plan_items_for(repo, tmp_path)[0] == items


def test_run_planner_persists_plan_items_with_depth(tmp_path, repo):
    _surface(repo)
    cfg = RangersConfig()
    ctx = RunContext(repo, tmp_path, cfg, "planner-001", "planner-agent")
    outcome = run_planner(ctx)
    assert outcome.status == "done"
    rows = repo.list_plan_items()
    assert rows and len({r["id"] for r in rows}) == len(rows)
    for row in rows:
        assert row["id"].endswith("#" + row["vuln_class"])
    assert repo.get_plan_item("param:t:GET:/user:uid#sqli") is not None
    count = repo.db.execute(
        "SELECT COUNT(*) AS c FROM event WHERE kind='plan.generated'").fetchone()["c"]
    assert count >= 1


def test_projection_bounds_route_and_param(tmp_path, repo):
    repo.create_run("http://t/")
    repo.add_scope_origin("http", "t", 80)
    for i in range(45):
        repo.add_surface_node(f"route:t:GET:/r{i}", "route", method="GET",
                              url=f"http://t/r{i}", attrs={"path": f"/r{i}"})
    for i in range(70):
        repo.add_surface_node(f"param:t:GET:/r0:p{i}", "parameter", method="GET",
                              url="http://t/r0", attrs={"name": f"p{i}", "in": "query"})
    for i in range(35):
        repo.add_blackboard("hypothesis", f"candidate {i}")
    proj = build_projection(repo, tmp_path, route_limit=40, param_limit=60)
    assert proj["route_total"] == 45 and len(proj["routes"]) == 40
    assert proj["param_total"] == 70 and len(proj["params"]) == 60
    assert len(proj["blackboard"]) == 30


def test_projection_focuses_current_task_nodes(tmp_path, repo):
    """当前认领任务绑定的节点应置顶且计入 focus, 渲染带 traffic_id/ledger。"""
    repo.create_run("http://t/")
    repo.add_scope_origin("http", "t", 80)
    # 一个不在任务内的参数 (会先排但被 focus 规则置后)
    repo.add_surface_node("param:t:GET:/other:p", "parameter", method="GET",
                          url="http://t/other", attrs={"name": "p", "in": "query",
                                                       "traffic_id": "t-x", "parent": "route:t:GET:/other"})
    repo.add_surface_node("route:t:GET:/other", "route", method="GET",
                          url="http://t/other", attrs={"path": "/other"})
    # 任务聚焦的参数节点
    repo.add_surface_node("param:t:GET:/user:q", "parameter", method="GET",
                          url="http://t/user?q=1", attrs={"name": "q", "in": "query",
                                                          "traffic_id": "t-1", "parent": "route:t:GET:/user"})
    repo.add_surface_node("route:t:GET:/user", "route", method="GET",
                          url="http://t/user", attrs={"path": "/user"})
    repo.add_plan_item("pi", "param:t:GET:/user:q", "sqli", depth=["quote"])
    repo.add_task("domain-x", "domain", "injection-agent", "注入测试", capability="injection")
    repo.claim_task("domain-x", "chat-agent")
    repo.db.execute("INSERT INTO task_plan_link VALUES (?,?)", ("domain-x", "pi"))
    repo.db.commit()

    proj = build_projection(repo, tmp_path)
    assert proj["current_task"]["id"] == "domain-x"
    assert proj["param_focus_total"] == 1
    focus_param = [p for p in proj["params"] if p["focus"]]
    assert len(focus_param) == 1 and focus_param[0]["id"] == "param:t:GET:/user:q"
    assert focus_param[0]["traffic_id"] == "t-1"
    text = render(proj)
    assert "current_task: domain-x [injection-agent]" in text
    assert "q (in=query) ledger=" in text and "tid=t-1" in text
    assert "[focus]" in text
    # focus 节点在列表中排在非 focus 之前
    ids = [p["id"] for p in proj["params"]]
    assert ids.index("param:t:GET:/user:q") < ids.index("param:t:GET:/other:p")


def _file_env(repo, route_url, with_upload_param: bool):
    repo.create_run(route_url)
    repo.add_scope_origin("http", "target.test", 80)
    route = "route:target.test:POST:/admin"
    repo.add_surface_node(route, "route", method="POST", url=route_url, attrs={"path": "/admin"})
    if with_upload_param:
        repo.add_surface_node("param:target.test:GET:/admin:upload", "parameter", method="GET",
                              url=route_url, attrs={"name": "upload", "in": "query"})
    repo.add_plan_item("pi", route, "upload")
    repo.add_task("file-001", "domain", "file-agent", "upload probe")


def _run_file(repo, tmp_path) -> RangersApp:
    app = RangersApp(repo, tmp_path, RangersConfig(), executors={"file": run_file})
    app._run_one_task("file-001")
    return app


def test_upload_without_param_is_inapplicable_not_tested(tmp_path, repo):
    _file_env(repo, "http://target.test/admin", with_upload_param=False)
    _run_file(repo, tmp_path)
    # 无上传点: ledger 记 inapplicable, 计划项保持 blocked(非绿), 不产 finding
    assert repo.get_plan_item("pi")["status"] == "blocked"
    rows = repo.list_ledger("route:target.test:POST:/admin", "upload")
    assert rows[-1]["result"] == "inapplicable"
    assert not repo.list_findings()
    assert repo.coverage_summary().get("tested", 0) == 0


def test_upload_param_alone_is_blocked_not_positive(tmp_path, repo):
    _file_env(repo, "http://target.test/admin", with_upload_param=True)
    _run_file(repo, tmp_path)
    assert repo.get_plan_item("pi")["status"] == "blocked"
    rows = repo.list_ledger("route:target.test:POST:/admin", "upload")
    assert rows[-1]["result"] == "blocked"
    assert "存在上传参数" in (rows[-1]["note"] or "")
    assert not repo.list_findings()
    assert repo.coverage_summary().get("tested", 0) == 0

def test_max_steps_zero_means_unlimited(tmp_path, repo):
    """步数上限默认已移除: max_steps=0 时 worker 不因步数停机 (仅正数才卡)。"""
    from rangers.graph.nodes import RangersApp
    repo.create_run("http://t/")
    # 不限: 步数远超旧上限也不 halted
    app = RangersApp(repo, tmp_path, RangersConfig(), max_steps=0)
    app.steps = 5000
    out = app.worker({"task_id": None, "task_ids": []})
    assert "超过最大步数" not in str(out.get("halted") or "")
    # 正数上限仍生效 (可显式限制)
    app_limit = RangersApp(repo, tmp_path, RangersConfig(), max_steps=3)
    app_limit.steps = 3
    out2 = app_limit.worker({"task_id": None, "task_ids": []})
    assert "超过最大步数" in str(out2.get("halted") or "")
    # build_app 默认 0 (不限)
    from rangers.graph.build import build_app
    assert build_app(repo, tmp_path, RangersConfig()).max_steps == 0
