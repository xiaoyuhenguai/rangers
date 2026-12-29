from __future__ import annotations

from urllib.parse import urlparse

import pytest

from rangers.config import RangersConfig
from rangers.core import dag
from rangers.core.state import StateRepo
from rangers.graph.build import build_app, run_workflow


@pytest.fixture()
def e2e_ws(tmp_path, target_server, monkeypatch):
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    ws = tmp_path / "ws"
    (ws / "evidence").mkdir(parents=True, exist_ok=True)
    repo = StateRepo(ws / "state.sqlite")
    repo.create_run(target_server)
    parsed = urlparse(target_server)
    repo.add_scope_origin(parsed.scheme, parsed.hostname, parsed.port, note="e2e")
    repo.seed_stage_tasks(dag.TASK_SPECS)
    # domain/verification 阶段的 POST 探测需要 P2 审批
    repo.grant_approval("P2", "domain testing", uses=500)
    yield ws, repo
    repo.close()


def test_workflow_reaches_report_under_step_budget(e2e_ws):
    """确定性流程在步数预算内推进到 report 阶段。

    这个用例原名 `test_workflow_pauses_with_real_gaps`, 断言的是"必然停在缺口上" ——
    那是三处结构性死锁的表现 (dom/waf-bypass 被算进强制深度、静态资源制造假 untested、
    确定性链路产不出 confirmed)。死锁修掉之后, 这里断言新的真实行为: 前置阶段全部闭合,
    报告只出草稿 (正式导出是显式动作, 闭环断言见 tests/test_e2e_run.py)。
    """
    ws, repo = e2e_ws
    cfg = RangersConfig()
    app = build_app(repo, ws, cfg, max_steps=160, mode="deterministic")
    final = run_workflow(app)

    for task_id in ("surface-001", "cve-001", "recon-002", "plan-001",
                    "injection-001", "auth-001", "file-001", "business-001", "poc-001",
                    "completeness-001", "verification-001", "correlation-001", "freeattack-001"):
        assert repo.get_task(task_id)["status"] == "done", task_id
    assert final.get("halted"), final
    assert repo.get_task("report-001")["status"] != "done"
    assert (ws / "reports" / "recon-summary.md").is_file()

    # 基线流量 (trusted) 已建立,攻击面已登记
    assert repo.count_traffic(trusted=True) > 0
    stats = repo.surface_stats()
    assert stats.get("route", 0) >= 5
    assert stats.get("parameter", 0) >= 2

    # 靶机漏洞被找到并经独立重放升级为终态 (不再有 candidate 挂着)
    findings = repo.list_findings()
    classes = {f["vuln_class"] for f in findings}
    assert {"sqli", "xss"} <= classes
    assert all(f["status"] in ("confirmed", "reproduced", "rejected") for f in findings)
    assert all(repo.list_verification_results(f["id"]) for f in findings)

    # 完整性 + 覆盖收口 (静态资源不再制造假缺口)
    from rangers.graph.guards import completeness_gaps
    assert not completeness_gaps(repo)
    assert repo.coverage_summary().get("untested", 0) == 0

    # 方言识别: 靶机对同一参数同时回显 MySQL (`You have an error in your SQL syntax`) 与
    # SQLite (`sqlite3.OperationalError`) 两种报错 → **证据冲突 → 刻意不换方言**
    # (冲突时换阶梯等于赌博; 换方言的正例由 tests/test_injection_judges.py 覆盖)。
    assert repo.get_surface_node("tech:dbms:sqlite") is None
    assert repo.get_surface_node("tech:dbms:mysql") is None
    assert repo.db.execute(
        "SELECT COUNT(*) AS n FROM event WHERE kind='fingerprint.dbms'").fetchone()["n"] == 0

    # 草稿报告可生成, 且已包含结构化确认的发现
    from rangers.report.vuln_report import generate
    md, js = generate(repo, ws)
    assert md.is_file() and js.is_file()
    text = md.read_text(encoding="utf-8")
    assert "漏洞报告" in text and "草稿" in text
    assert "Testing Scope" in text
    assert "漏洞1：某单位存在" in text


def test_workflow_resumes_from_reposity_state(e2e_ws):
    """第二次 run 从 SQLite 状态续跑,不重复 surface 工作。"""
    ws, repo = e2e_ws
    cfg = RangersConfig()
    app = build_app(repo, ws, cfg, max_steps=160, mode="deterministic")
    run_workflow(app)
    traffic_before = repo.count_traffic()
    tasks_before = {t["id"]: t["status"] for t in repo.list_tasks()}

    app2 = build_app(repo, ws, cfg, max_steps=160, mode="deterministic")
    final = run_workflow(app2)
    # 全部阶段终态 → 第二次 run 立即完成,不重跑任何任务
    assert final.get("halted"), final
    assert repo.count_traffic() == traffic_before
    assert {t["id"]: t["status"] for t in repo.list_tasks()} == tasks_before


def test_supervisor_halts_when_domain_gates_fail(e2e_ws):
    """无 recon-summary 时 domain 入口门禁拦截。"""
    ws, repo = e2e_ws
    cfg = RangersConfig()
    # 直接把所有前置任务标记完成但不生成 recon-summary
    for task_id in ("surface-001", "cve-001", "recon-002", "plan-001"):
        repo.complete_task(task_id, "done", "forced for gate test")
    repo.record_traffic(method="GET", url="http://127.0.0.1/x", host="127.0.0.1",
                        path="/x", status=200, trusted=1)
    repo.add_plan_item("pi-1", "route:x:GET:/", "auth")

    app = build_app(repo, ws, cfg, max_steps=10, mode="deterministic")
    final = run_workflow(app)
    assert final.get("halted")
    assert "入口门禁未过" in final["halted"]
    assert "recon-summary" in final["halted"]
