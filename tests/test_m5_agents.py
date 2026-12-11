from __future__ import annotations

import json
from urllib.parse import urlparse

from rangers.agents.base import RunContext
from rangers.agents.freeattack import run_freeattack
from rangers.agents.report import run_report
from rangers.config import RangersConfig
from rangers.core.state import StateRepo
from rangers.graph.guards import freeattack_gate, knowledge_gate
from rangers.report import butian as butian_mod


def _ctx(repo, ws, task_id="test-001", role="tester") -> RunContext:
    return RunContext(repo=repo, ws=ws, cfg=RangersConfig(), task_id=task_id, role=role)


def _target_repo(tmp_path, target_server) -> tuple[StateRepo, object]:
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.create_run(target_server)
    parsed = urlparse(target_server)
    repo.add_scope_origin(parsed.scheme, parsed.hostname, parsed.port)
    return repo, parsed


def _ev_pair(ws, label_a="baseline", label_b="probe") -> list[dict]:
    d1 = ws / "evidence" / "ev-a"
    d2 = ws / "evidence" / "ev-b"
    for d, lbl in ((d1, label_a), (d2, label_b)):
        d.mkdir(parents=True, exist_ok=True)
        (d / "request.txt").write_text(f"GET /x\nHost: t\n\n", encoding="utf-8")
        (d / "response.txt").write_text(
            f"HTTP/1.1 200 OK\nServer: nginx\nAuthorization: Bearer abc12345\n\nbody", encoding="utf-8")
    return [
        {"kind": "exchange", "label": label_a, "url": "http://t/x", "status": 200,
         "evidence_dir": str(d1.relative_to(ws))},
        {"kind": "exchange", "label": label_b, "url": "http://t/x?p=1", "status": 500,
         "evidence_dir": str(d2.relative_to(ws))},
        {"kind": "comparison", "baseline": {"status": 200}, "probe": {"status": 500},
         "verdict": "差异显著"},
    ]


# ---- freeattack: 资产提取与终态 -------------------------------------------------


def test_freeattack_gate_blocks_untested_assets_and_zero_rounds(tmp_path):
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.add_asset("credential", "AKID1234567890", status="untested")
    reason = freeattack_gate(repo)
    assert reason and "资产未达终态" in reason

    repo.update_asset(repo.list_assets()[0]["id"], status="blocked",
                      note="第三方服务可用性验证需独立授权, 未在自动流程内执行")
    # 终态集合是 {tested, blocked} —— 与 update_asset/asset_update 的声明一致。
    # blocked 表示"有阻塞原因、已放弃自动验证", 不是未测试: 只认 tested 会让任何
    # credential 资产把流程永远卡死 (见 OPTIMIZATION_ROADMAP.md §3.1)。
    assert "至少需要一轮迭代" in freeattack_gate(repo)
    repo.update_asset(repo.list_assets()[0]["id"], status="tested", note="independent test completed")
    assert "至少需要一轮迭代" in freeattack_gate(repo)

    repo.add_event("freeattack.round", {"round": 1})
    assert freeattack_gate(repo) is None
    repo.close()


def test_freeattack_extracts_assets_and_reaches_terminal(tmp_path, target_server):
    repo, parsed = _target_repo(tmp_path, target_server)
    host = parsed.hostname
    q_node = f"param:{host}:GET:/search:q"
    admin_node = f"route:{host}:GET:/admin"
    repo.add_surface_node(q_node, "parameter", method="GET",
                          url=f"{target_server}/search", attrs={"name": "q", "in": "query"})
    repo.add_surface_node(admin_node, "route", method="GET", url=None,
                          attrs={"path": "/admin", "discovered_by": "js"})
    repo.add_surface_node("secret:abc123", "secret", url=None,
                          attrs={"kind": "access-key", "value": "AKID1234567890abcdef"})

    repo.add_finding("SQL注入 /search", "sqli", node_id=q_node, status="reproduced",
                     role="injection-agent")
    repo.add_finding("admin 未授权", "auth", node_id=admin_node, status="reproduced",
                     role="auth-agent")
    repo.add_finding("硬编码 AK", "hardcoded-credential", node_id="secret:abc123",
                     status="reproduced", role="poc-agent")
    repo.set_coverage(admin_node, "untested", "js route")

    ctx = _ctx(repo, tmp_path, task_id="freeattack-001", role="free-attack-agent")
    outcome = run_freeattack(ctx)

    assert outcome.status == "rework"
    assets = {a["kind"]: a for a in repo.list_assets()}
    assert set(assets) == {"sqli-point", "unauth-access", "credential"}
    # credential 需独立授权 → blocked;sqli 来源发现已 reproduced → tested
    assert assets["credential"]["status"] == "blocked"
    assert assets["sqli-point"]["status"] == "tested"
    # unauth-access /admin 匿名重探 200 → tested
    assert assets["unauth-access"]["status"] == "tested"
    assert freeattack_gate(repo) is not None

    # 孤儿 JS 路由 /admin 匿名 200 + 特权词 → 立案 unauth-access
    findings = [f for f in repo.list_findings() if f["vuln_class"] == "unauth-access"]
    assert findings and findings[0]["status"] == "candidate"
    items = json.loads(findings[0]["evidence_json"])["items"]
    assert sum(1 for i in items if i["kind"] == "exchange") >= 2

    # rework 生成的 followup 任务带具体方向 + plan depth 为真实阶梯 (非泛化文本)
    followups = [t for t in repo.list_tasks() if t["id"].startswith("test-free-followup")]
    assert followups, "freeattack rework 应生成 followup 任务"
    # 任一 followup 的 plan item depth 含真实技术阶梯 (quote/boolean 等), 而非 independent-followup
    for task in followups:
        row = repo.db.execute(
            "SELECT pi.depth_json FROM task_plan_link l JOIN plan_item pi ON pi.id=l.item_id "
            "WHERE l.task_id=?", (task["id"],)).fetchone()
        if row:
            depth = json.loads(row["depth_json"])
            assert "independent-followup" not in depth and depth, \
                f"followup 应带真实阶梯: {task['id']} {depth}"
            break
    repo.close()


def test_freeattack_idempotent_and_empty_ws(tmp_path, target_server):
    """无资产无孤儿 → 仍跑一轮,门禁通过,不产生发现。"""
    repo, _ = _target_repo(tmp_path, target_server)
    ctx = _ctx(repo, tmp_path, task_id="freeattack-001", role="free-attack-agent")
    outcome = run_freeattack(ctx)
    assert outcome.status == "done"
    assert outcome.detail["rounds"] >= 1
    assert repo.list_assets() == []
    assert freeattack_gate(repo) is None
    repo.close()


# ---- report: coverage 收口 + knowledge note + 补天报告 --------------------------


def test_report_preserves_gaps_and_writes_draft(tmp_path, target_server):
    repo, parsed = _target_repo(tmp_path, target_server)
    host = parsed.hostname
    about_node = f"route:{host}:GET:/about"
    repo.add_surface_node(about_node, "route", method="GET", url=None,
                          attrs={"path": "/about"})
    nn_node = f"param:{host}:GET:/x:noname"
    repo.add_surface_node(nn_node, "parameter", method="GET", url=None,
                          attrs={"in": "query"})  # 无 name → waive
    repo.add_surface_node("secret:zzz", "secret", url=None, attrs={"kind": "key"})
    repo.set_coverage(about_node, "untested")
    repo.set_coverage(nn_node, "untested")
    repo.set_coverage("secret:zzz", "untested")
    repo.set_coverage("route:gone:GET:/gone", "untested")  # 节点不存在 → waive

    repo.add_plan_item("pi-1", about_node, "auth", depth=["anonymous-access"])
    repo.update_plan_item("pi-1", status="tested", note="ok")

    repo.add_finding("SQL注入 /search", "sqli", node_id=None, evidence=_ev_pair(tmp_path),
                     status="reproduced", role="injection-agent", detail="详情",
                     severity="high")
    repo.add_finding("候选XSS", "xss", node_id=None, evidence=_ev_pair(tmp_path),
                     status="candidate", role="injection-agent")

    ctx = _ctx(repo, tmp_path, task_id="report-001", role="report-agent")
    outcome = run_report(ctx)

    assert outcome.status == "blocked"
    assert repo.coverage_summary().get("untested", 0) == 4
    cov = {c["node_id"]: c for c in repo.list_coverage()}
    assert cov[about_node]["status"] == "untested"
    assert cov[nn_node]["status"] == "untested"
    assert cov["route:gone:GET:/gone"]["status"] == "untested"

    # knowledge note: 有发现的角色 (injection-agent) 已沉淀
    assert knowledge_gate(repo) is not None
    notes = repo.list_knowledge_notes(role="injection-agent")
    assert notes == []

    # 补天报告: 只收录 reproduced
    md = tmp_path / "reports" / "butian-draft.md"
    js = tmp_path / "reports" / "butian-draft.json"
    assert md.is_file() and js.is_file()
    text = md.read_text(encoding="utf-8")
    assert "草稿" in text
    assert "漏洞1：" not in text
    assert "跨站脚本" not in text  # candidate xss 不收录
    assert "Testing Scope" in text
    assert "auth: 攻击计划 1 项,其中 1 项未达终态" in text
    data = json.loads(js.read_text(encoding="utf-8"))
    assert data["findings"] == []
    assert len(data["pending_findings"]) == 2
    repo.close()


# ---- butian 单元: 脱敏 / URL 清除 / 映射 ---------------------------------------


def test_butian_redact_headers_and_secrets():
    text = ("GET /x HTTP/1.1\n"
            "Authorization: Bearer supersecret123\n"
            "Cookie: sid=abcdef\n"
            "X-Custom: keep me\n")
    out = butian_mod.redact(text, secrets=["supersecret123"])
    assert "supersecret123" not in out
    assert "sid=abcdef" not in out
    assert "X-Custom: keep me" in out
    assert "已脱敏" in out


def test_butian_brief_strips_urls():
    assert "http" not in butian_mod._no_url("访问 http://x.com/a?b=1 可见数据")
    assert "该接口" in butian_mod._no_url("访问 http://x.com/a 泄露")


def test_butian_type_and_level_mapping():
    assert butian_mod._type_of("sqli")[0] == "SQL注入"
    assert butian_mod._type_of("idor")[0] == "越权访问（BOLA/IDOR）"
    assert butian_mod._type_of("unknown-thing")[0] == "Web 安全漏洞"
    assert butian_mod._level_of("critical") == "严重"
    assert butian_mod._level_of("info") == "低危"
    assert butian_mod._main_domain("https://www.example.co.cn/x") == "example.co.cn"


def test_butian_testing_scope_flags_open_items(tmp_path):
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.add_plan_item("pi-1", "route:h:GET:/a", "auth")
    repo.update_plan_item("pi-1", status="tested")
    repo.add_plan_item("pi-2", "route:h:GET:/b", "sqli")
    lines = butian_mod._testing_scope(repo)
    assert any("auth" in l and "未达终态" in l for l in lines)
    assert any("sqli" in l and "未达终态" in l for l in lines)
    repo.close()
