from __future__ import annotations

import json
from urllib.parse import urlparse

import pytest

from rangers.agents.base import RunContext
from rangers.agents.completeness import run_completeness
from rangers.agents.correlation import run_correlation
from rangers.agents.verification import run_verification
from rangers.config import RangersConfig
from rangers.core.state import StateRepo
from rangers.graph.guards import (
    chainable_combinations,
    completeness_exit_gate,
    completeness_gaps,
    completeness_gate,
    correlation_gate,
)


def _ctx(repo, ws, task_id="test-001", role="tester") -> RunContext:
    return RunContext(repo=repo, ws=ws, cfg=RangersConfig(), task_id=task_id, role=role)


# ---- completeness -------------------------------------------------------------


def test_completeness_creates_retest_tasks_for_gaps(tmp_path):
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.add_plan_item("pi-1", "route:h:GET:/a", "auth")
    repo.add_plan_item("pi-2", "route:h:GET:/b", "sqli")
    # pi-2 有终态结果,pi-1 没有 → 只有 pi-1 是缺口
    repo.record_ledger("route:h:GET:/b", "sqli", "quote", "negative")

    ctx = _ctx(repo, tmp_path, task_id="completeness-001", role="completeness-agent")
    outcome = run_completeness(ctx)

    assert outcome.status == "rework"
    assert outcome.detail["tasks"] == ["coverage-pi-1"]
    task = repo.get_task("coverage-pi-1")
    assert task is not None and task["stage"] == "domain" and task["role"] == "auth-agent"
    # 缺口项被重置为 pending 供 domain 执行器拾取
    assert repo.get_plan_item("pi-1")["status"] == "pending"
    # Retest creation does not complete the audit.
    assert completeness_exit_gate(repo) is not None
    repo.close()


def test_completeness_preserves_gaps_when_retests_exhausted(tmp_path):
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.add_plan_item("pi-1", "route:h:GET:/a", "auth")
    repo.add_task("coverage-pi-1", "domain", "auth-agent", "already ran")
    repo.complete_task("coverage-pi-1", "done", "retest done")

    ctx = _ctx(repo, tmp_path, task_id="completeness-001", role="completeness-agent")
    outcome = run_completeness(ctx)

    assert outcome.status == "rework"
    assert completeness_gaps(repo)
    assert completeness_gate(repo) is not None
    rows = repo.list_ledger(node_id="route:h:GET:/a", vuln_class="auth")
    assert rows == []
    repo.close()


def test_completeness_no_gaps(tmp_path):
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.add_plan_item("pi-1", "route:h:GET:/a", "auth")
    repo.record_ledger("route:h:GET:/a", "auth", "anonymous-access", "negative")
    ctx = _ctx(repo, tmp_path, task_id="completeness-001", role="completeness-agent")
    outcome = run_completeness(ctx)
    assert outcome.status == "done"
    repo.close()


def test_poc_executes_registered_steps_instead_of_only_blackboard(tmp_path, target_server):
    """poc-agent 有适用注册 PoC 时真跑请求流 (上游平台 形态), 而非只写黑板 blocked。"""
    from urllib.parse import urlparse
    from rangers.core.requests import Request

    repo = StateRepo(tmp_path / "s.sqlite")
    repo.create_run(target_server)
    parsed = urlparse(target_server)
    repo.add_scope_origin(parsed.scheme, parsed.hostname, parsed.port)
    # 技术节点 + CVE 命中 (有公开 PoC 标记) → 产生 cve-exploit 计划项
    repo.add_surface_node("tech:chanzhi:7.7", "technology",
                          attrs={"name": "chanzhi", "version": "7.7"})
    repo.add_event("cve.hits", {"hits": [{"cve_id": "CVE-2018-10122", "product": "chanzhi",
                                          "version": "7.7", "public_poc": True,
                                          "severity": "high"}], "total": 1})
    # 计划项 (poc-agent 角色)
    repo.add_plan_item("poc-item-1", "tech:chanzhi:7.7", "cve-exploit", depth=["poc"])
    repo.add_surface_node("tech:chanzhi:7.7#cve", "route", url=target_server)

    # 注册一个可执行 PoC: 探测 /search 报错回显 (受控单步)
    step_req = Request("GET", target_server + "/search?q=test'").as_dict()
    repo.db.execute("INSERT INTO poc_record (id, source, content, applicability_json, steps_json)"
                    " VALUES ('poc-1','local','dir traversal probe','{\"product\": \"chanzhi\"}','"
                    + json.dumps([{"id": "probe",
                                   "request": {"method": "GET",
                                               "url": target_server + "/search?q=updatexml(1,1)",
                                               "headers": [], "body_base64": "",
                                               "session": "anonymous"}}]) + "')")
    repo.db.commit()

    ctx = _ctx(repo, tmp_path, task_id="poc-001", role="poc-agent")
    from rangers.agents.poc import run_poc
    outcome = run_poc(ctx)

    assert outcome.status == "done"
    # 真执行了注册 PoC → 走 ledger, 不再 blocked 等人工
    ledgers = repo.list_ledger("tech:chanzhi:7.7", "cve-exploit")
    techs = {r["technique"] for r in ledgers}
    assert "exploit-verify" in techs
    assert any(r["result"] in ("positive", "negative", "blocked") for r in ledgers
               if r["technique"] == "exploit-verify")
    # 计划项已闭合
    assert repo.get_plan_item("poc-item-1")["status"] in ("tested", "positive")
    # PoC 执行留痕
    assert repo.db.execute("SELECT COUNT(*) n FROM poc_execution").fetchone()["n"] >= 1
    repo.close()


# ---- verification --------------------------------------------------------------


def _seed_finding(repo, ws, target, *, q_baseline="1", q_probe="'",
                   vc="sqli", label="quote:'"):
    from rangers.core.scope import ScopeGuard
    from rangers.tools.http_client import send

    parsed = urlparse(target)
    guard = ScopeGuard(repo)
    base = send(repo, ws, RangersConfig(), "GET", f"{target}/search?q={q_baseline}",
                purpose="domain testing", guard=guard)
    probe = send(repo, ws, RangersConfig(), "GET", f"{target}/search?q={q_probe}",
                 purpose="domain testing", guard=guard)
    ev = [
        {"kind": "exchange", "label": "baseline", "url": base["url"],
         "status": base["status"], "evidence_dir": base["evidence_dir"]},
        {"kind": "exchange", "label": label, "url": probe["url"],
         "status": probe["status"], "evidence_dir": probe["evidence_dir"]},
        {"kind": "comparison", "baseline": {"status": base["status"]},
         "probe": {"status": probe["status"]}, "verdict": "test"},
    ]
    return repo.add_finding("test finding", vc, node_id=None, evidence=ev,
                            status="candidate", role="injection-agent")


def test_verification_reproduces_sqli(tmp_path, target_server):
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.create_run(target_server)
    parsed = urlparse(target_server)
    repo.add_scope_origin(parsed.scheme, parsed.hostname, parsed.port)
    fid = _seed_finding(repo, tmp_path, target_server)

    ctx = _ctx(repo, tmp_path, task_id="verification-001", role="verification-agent")
    outcome = run_verification(ctx)

    assert outcome.status == "done"
    assert outcome.detail["reproduced"] == 1
    finding = repo.get_finding(fid)
    assert finding["status"] == "reproduced"
    # 独立重放证据已追加
    items = json.loads(finding["evidence_json"])["items"]
    assert any(i.get("label", "").startswith("independent-replay") for i in items)
    repo.close()


def test_verification_keeps_candidate_without_valid_refutation(tmp_path, target_server):
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.create_run(target_server)
    parsed = urlparse(target_server)
    repo.add_scope_origin(parsed.scheme, parsed.hostname, parsed.port)
    # 基线与"探测"都是无害请求 → 重放后无 SQL 错误信号 → rejected
    fid = _seed_finding(repo, tmp_path, target_server, q_probe="2", label="quote:2")

    ctx = _ctx(repo, tmp_path, task_id="verification-001", role="verification-agent")
    outcome = run_verification(ctx)

    assert outcome.detail["kept"] == 1
    assert repo.get_finding(fid)["status"] == "candidate"
    repo.close()


def test_verification_keeps_candidate_without_channel(tmp_path, target_server):
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.create_run(target_server)
    parsed = urlparse(target_server)
    repo.add_scope_origin(parsed.scheme, parsed.hostname, parsed.port)
    # cve-exploit 类无自动重放判定通道 → 保持 candidate
    fid = _seed_finding(repo, tmp_path, target_server, vc="cve-exploit")

    ctx = _ctx(repo, tmp_path, task_id="verification-001", role="verification-agent")
    outcome = run_verification(ctx)
    assert outcome.detail["no_channel"] == 1
    assert repo.get_finding(fid)["status"] == "candidate"
    repo.close()


# ---- correlation ----------------------------------------------------------------


def test_correlation_persists_attack_paths(tmp_path):
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.add_finding("ssrf", "ssrf", status="confirmed")
    repo.add_finding("rce", "rce", status="reproduced")
    assert chainable_combinations(repo)

    ctx = _ctx(repo, tmp_path, task_id="correlation-001", role="correlation-agent")
    outcome = run_correlation(ctx)

    assert outcome.status == "done"
    titles = {ap["title"] for ap in repo.list_attack_paths()}
    assert "SSRF→RCE" in titles
    assert correlation_gate(repo) is None

    # 幂等: 再跑不重复落库
    run_correlation(_ctx(repo, tmp_path, task_id="correlation-001",
                         role="correlation-agent"))
    assert len([ap for ap in repo.list_attack_paths() if ap["title"] == "SSRF→RCE"]) == 1
    repo.close()


def test_correlation_no_combos(tmp_path):
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.add_finding("xss", "xss", status="confirmed")
    ctx = _ctx(repo, tmp_path, task_id="correlation-001", role="correlation-agent")
    outcome = run_correlation(ctx)
    assert "无可链组合" in outcome.summary
    assert repo.list_attack_paths() == []
    assert correlation_gate(repo) is None
    repo.close()


def test_retest_task_names_the_unresolved_technique(tmp_path):
    """复测任务标题必须点名"哪项技术还没判定"。

    真实事故: 标题只写 "Retest plan item ...", 复测 agent 按自己理解重测了
    另一项 (anonymous-access), 真正 error 的 vertical-privilege-escalation
    原地不动 —— 缺口没闭合, 又要再来一轮。
    """
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.add_plan_item("pi-1", "route:h:GET:/a", "auth")
    repo.record_ledger("route:h:GET:/a", "auth", "anonymous-access", "negative")
    repo.record_ledger("route:h:GET:/a", "auth", "vertical-privilege-escalation", "error",
                       note="需要真实登录会话才能判定")
    ctx = _ctx(repo, tmp_path, task_id="completeness-001", role="completeness-agent")
    outcome = run_completeness(ctx)
    assert outcome.status == "rework"
    title = repo.get_task("coverage-pi-1")["title"]
    assert "vertical-privilege-escalation" in title
    # 门禁消息同样点名技术 + 给出 applicability_declare 这个出口
    gate = completeness_gate(repo)
    assert "vertical-privilege-escalation" in gate and "applicability_declare" in gate
    repo.close()


def test_retest_task_names_the_unresolved_technique(tmp_path):
    """复测任务标题必须点名"哪项技术还没判定"。

    真实事故: 标题只写 "Retest plan item ...", 复测 agent 按自己理解重测了
    另一项 (anonymous-access), 真正 error 的 vertical-privilege-escalation
    原地不动 —— 缺口没闭合, 又要再来一轮。
    """
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.add_plan_item("pi-1", "route:h:GET:/a", "auth")
    repo.record_ledger("route:h:GET:/a", "auth", "anonymous-access", "negative")
    repo.record_ledger("route:h:GET:/a", "auth", "vertical-privilege-escalation", "error",
                       note="需要真实登录会话才能判定")
    ctx = _ctx(repo, tmp_path, task_id="completeness-001", role="completeness-agent")
    outcome = run_completeness(ctx)
    assert outcome.status == "rework"
    title = repo.get_task("coverage-pi-1")["title"]
    assert "vertical-privilege-escalation" in title
    # 门禁消息同样点名技术 + 给出 applicability_declare 这个出口
    gate = completeness_gate(repo)
    assert "vertical-privilege-escalation" in gate and "applicability_declare" in gate
    repo.close()


def test_completeness_merges_same_role_gaps_into_one_task(tmp_path):
    """同角色多个缺口 → 一条复测任务 (带多个 plan 链接), 不再一个缺口一条。"""
    repo = StateRepo(tmp_path / "s.sqlite")
    for index in range(3):
        repo.add_plan_item(f"pi-{index}", f"route:h:GET:/a{index}", "sqli")

    ctx = _ctx(repo, tmp_path, task_id="completeness-001", role="completeness-agent")
    outcome = run_completeness(ctx)

    assert outcome.status == "rework"
    assert outcome.detail["tasks"] == ["coverage-batch-injection-agent"]
    task = repo.get_task("coverage-batch-injection-agent")
    assert task["role"] == "injection-agent"
    links = {r["item_id"] for r in repo.db.execute(
        "SELECT item_id FROM task_plan_link WHERE task_id=?", (task["id"],))}
    assert links == {"pi-0", "pi-1", "pi-2"}
    repo.close()
