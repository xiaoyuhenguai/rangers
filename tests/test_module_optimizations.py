"""模块级优化专项回归: 反作弊红旗 / 攻击链规则增强 / 加权覆盖 / wide-local 台账 / VRT 派生。

每条都对应 OPTIMIZATION_ROADMAP.md §6.4 或 §7.1 的一条:
- 反作弊红旗检测 (core/redflags.py)
- 硬编码链模式表增强 (guards.ChainRule + chain_hints + 标题正则)
- 加权覆盖 (state.coverage_weighted)
- 覆盖度 wide/local 两级 (test_ledger.scope)
- VRT 交叉积自动派生 (core/plan.py)
"""
from __future__ import annotations

from rangers.core import plan as vrt
from rangers.core.redflags import detect_red_flags, redflag_summary
from rangers.core.state import StateRepo
from rangers.graph.guards import chain_hints, chainable_combinations
from rangers.graph.projection import build_projection, render


# ---- 反作弊红旗检测 ----------------------------------------------------------

def test_redflag_no_evidence_when_tested_without_terminal_ledger(repo):
    repo.add_plan_item("pi", "node", "auth", depth=["anonymous-access"])
    repo.update_plan_item("pi", status="tested", note="claimed done")
    flags = detect_red_flags(repo)
    assert any(f["code"] == "no_evidence" and f["severity"] == "critical" for f in flags)


def test_redflag_no_evidence_for_positive_without_traffic(repo):
    repo.add_plan_item("pi", "node", "sqli", depth=["quote"])
    repo.record_ledger("node", "sqli", "quote", "positive", note="注入!")
    flags = detect_red_flags(repo)
    assert any(f["code"] == "no_evidence" for f in flags)


def test_redflag_repeated_reasoning(repo):
    for _ in range(5):
        repo.record_ledger("node", "sqli", "quote", "negative", note="参数已参数化无拼接")
    flags = detect_red_flags(repo)
    assert any(f["code"] == "repeated_reasoning" for f in flags)


def test_redflag_low_request_count(repo):
    for i in range(10):
        repo.add_plan_item(f"pi-{i}", "node", "auth", depth=["t"])
        repo.record_ledger("node", "auth", "t", "negative")
    assert repo.count_traffic() == 0
    flags = detect_red_flags(repo)
    assert any(f["code"] == "low_request_count" for f in flags)


def test_redflag_high_na_ratio(repo):
    for i in range(5):
        repo.add_plan_item(f"pi-{i}", "node", "auth")
    for i in range(4):
        repo.update_plan_item(f"pi-{i}", status="inapplicable", note="no executor")
    flags = detect_red_flags(repo)
    assert any(f["code"] == "high_na_ratio" for f in flags)


def test_redflag_summary_and_projection_injection(repo, workspace):
    repo.add_plan_item("pi", "node", "auth", depth=["anonymous-access"])
    repo.update_plan_item("pi", status="tested")
    summary = redflag_summary(repo)
    assert summary["critical"] >= 1 and summary["total"] == summary["critical"] + summary["warning"]
    proj = build_projection(repo, workspace)
    assert proj["redflags"]["critical"] >= 1
    assert "反作弊红旗" in render(proj)


# ---- 攻击链规则增强 ----------------------------------------------------------

def test_chain_rule_carries_confidence_and_verify_steps(repo):
    repo.add_finding("SSRF 内网探测", "ssrf", status="confirmed")
    repo.add_finding("命令执行", "rce", status="reproduced")
    combos = chainable_combinations(repo)
    rule = next(c for c in combos if c["rule"] == "SSRF→RCE")
    assert 0 < rule["confidence"] <= 1
    assert rule["verify_steps"] and "内网" in " ".join(rule["verify_steps"])


def test_chain_hints_report_partial_matches(repo):
    repo.add_finding("SSRF 内网探测", "ssrf", status="confirmed")
    hints = chain_hints(repo)
    hint = next(h for h in hints if h["rule"] == "SSRF→RCE")
    assert hint["have"] == ["ssrf"] and hint["missing"] == ["rce"]
    assert hint["confidence"] < 0.75  # 缺环节 → 置信度按比例下调


def test_chain_pattern_fallback_matches_title_when_class_is_generic(repo):
    # vuln_class 归类不精确 (标成 information-disclosure), 但标题命中 SSRF 正则
    repo.add_finding("服务端请求伪造 (SSRF) 探测", "information-disclosure", status="confirmed")
    repo.add_finding("RCE 命令执行", "rce", status="confirmed")
    combos = chainable_combinations(repo)
    assert any(c["rule"] == "SSRF→RCE" for c in combos)


def test_projection_renders_chain_hints(repo, workspace):
    repo.add_finding("SSRF 内网探测", "ssrf", status="confirmed")
    proj = build_projection(repo, workspace)
    assert proj["chains"]["hints"]
    assert "攻击链方向提示" in render(proj)


# ---- 加权覆盖 ----------------------------------------------------------------

def test_coverage_weighted_reflects_conclusion_strength(repo):
    # 一个实测项 (1.0) + 一个有证据的不适用项 (0.6) → 该资产 0.8
    repo.add_plan_item("p1", "node", "sqli", depth=["quote"])
    repo.record_ledger("node", "sqli", "quote", "negative")
    repo.add_plan_item("p2", "node", "auth")
    repo.record_applicability("p2", reason="无入参", evidence=["node"])
    weighted = repo.coverage_weighted()
    assert weighted["assets"][0]["node_id"] == "node"
    assert weighted["assets"][0]["score"] == 0.8
    assert weighted["overall"] == 0.8


def test_coverage_weighted_marks_weak_asset(repo):
    repo.add_plan_item("p1", "node", "auth")  # 未闭合 → 0.0
    weighted = repo.coverage_weighted()
    assert weighted["assets"][0]["score"] == 0.0
    assert weighted["weak"] and weighted["weak"][0]["node_id"] == "node"


# ---- 覆盖度 wide/local 两级 --------------------------------------------------

def test_ledger_scope_wide_is_recorded_once_and_reusable(repo):
    assert repo.wide_covered("security-headers") is False
    repo.record_ledger("origin:https://t:443", "security-headers", "headers", "negative",
                       scope="wide")
    assert repo.wide_covered("security-headers") is True
    assert repo.wide_covered("security-headers", "headers") is True
    assert [r["scope"] for r in repo.list_ledger(scope="wide")] == ["wide"]
    # local 默认: 既有台账语义不变
    repo.record_ledger("node", "sqli", "quote", "negative")
    assert repo.list_ledger(scope="local")[-1]["node_id"] == "node"


def test_ledger_rejects_unknown_scope(repo):
    import pytest
    with pytest.raises(ValueError):
        repo.record_ledger("node", "sqli", "quote", "negative", scope="global")


def test_projection_surfaces_wide_checks(repo, workspace):
    repo.record_ledger("origin:t", "cors", "misconfig", "negative", scope="wide")
    proj = build_projection(repo, workspace)
    assert "cors/misconfig" in proj["wide_checks"]
    assert "deployment-wide 已测" in render(proj)


# ---- VRT 交叉积自动派生 ------------------------------------------------------

def test_vrt_param_and_endpoint_cross_product():
    assert vrt.derive_route_items("r", "GET") == [("r", "auth")]
    assert vrt.derive_route_items("r", "POST") == [("r", "auth"), ("r", "business-logic")]
    assert vrt.derive_param_items("p", "uid") == [("p", "idor"), ("p", "sqli"), ("p", "xss")]
    assert vrt.derive_param_items("p", "file") == [("p", "lfi"), ("p", "sqli")]
    assert vrt.derive_param_items("p", "q") == [("p", "sqli"), ("p", "xss")]
    assert vrt.derive_param_items("p", "") == []


def test_vrt_only_derives_executable_classes():
    from rangers.core.dag import CLASS_TO_ROLE
    for kind in vrt.PARAM_RULES.values():
        for vc in kind:
            assert vc in CLASS_TO_ROLE
    assert vrt.ALWAYS_TERMINAL <= set(CLASS_TO_ROLE)


def test_planner_still_produces_the_same_deterministic_items(repo, tmp_path):
    from rangers.agents.planner import plan_items_for
    repo.create_run("http://target.test/")
    repo.add_surface_node("route:t:POST:/user", "route", method="POST",
                          url="http://target.test/user", attrs={"path": "/user"})
    repo.add_surface_node("param:t:GET:/user:uid", "parameter", method="GET",
                          url="http://target.test/user", attrs={"name": "uid", "in": "query"})
    items, _ = plan_items_for(repo, tmp_path)
    assert ("route:t:POST:/user", "auth") in items
    assert ("route:t:POST:/user", "business-logic") in items
    assert ("param:t:GET:/user:uid", "idor") in items
    # 派生只走表驱动, 重复调用结果一致
    assert plan_items_for(repo, tmp_path)[0] == items