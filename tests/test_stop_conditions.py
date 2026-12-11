"""停测条件 (frontmatter `stopConditions` 的机读形态) 的解析 / 校验 / 门禁判定。

两件事缺一不可:
1. 机读形态能被正确解析, 且**噪音不会误放行** —— 只认带证据的 `inapplicable`,
   绝不认 `blocked` (那是"没测出来", 拿它豁免等于把纪律放松成走过场);
2. 门禁真的按它判定 —— lfi 的 `php-filter`/`data-wrapper` 在非 PHP 目标上记
   inapplicable 后该项必须能闭合; 关掉豁免机制时同样的台账必须仍然卡住
   (正例与负例成对存在, 否则"恒过"的实现也能让正例通过)。
"""
from __future__ import annotations

import pytest

from rangers.core import knowledge as K
from rangers.core.completion import item_result, stop_rule_excuses
from rangers.tools.payloadgen import mandatory_techniques


# ---- 1. 解析 -----------------------------------------------------------------

def test_parse_stop_conditions_splits_hints_and_rules():
    hints, rules = K.parse_stop_conditions([
        "参数被完全规范化",
        {"techniques": ["php-filter"], "accept": ["inapplicable"], "reason": "非 PHP"},
    ])
    assert hints == ("参数被完全规范化",)
    assert len(rules) == 1
    assert rules[0].techniques == ("php-filter",)
    assert rules[0].accept == ("inapplicable",)
    assert rules[0].reason == "非 PHP"


def test_parse_stop_conditions_defaults_accept_and_drops_reasonless():
    hints, rules = K.parse_stop_conditions([
        {"techniques": ["x"]},                        # 无 reason → 丢弃 (豁免不可无理由)
        {"techniques": ["y"], "when": "有出网通道"},   # when 可作 reason
    ])
    assert hints == ()
    assert [rule.techniques for rule in rules] == [("y",)]
    assert rules[0].accept == K.STOP_ACCEPT_RESULTS


def test_shipped_lfi_doc_declares_structured_stop_rule():
    rules = K.stop_rules_for("lfi")
    assert any(set(rule.techniques) == {"php-filter", "data-wrapper"} for rule in rules)
    assert K.stop_rules_for("auth") == []              # 未声明的类不受影响
    assert K.stop_rules_for("no-such-class") == []


# ---- 2. 校验器 (正例 + 负例) -------------------------------------------------

def test_shipped_corpus_still_validates():
    assert K.validate_knowledge() == []


@pytest.mark.parametrize("entry,code", [
    ({"techniques": ["x"]}, "source-stop-condition-reason"),
    ({"reason": "r", "accept": ["blocked"]}, "source-stop-condition-accept"),
    ({"reason": "r", "accept": []}, "source-stop-condition-type"),
    ({"reason": "r", "techniques": "x"}, "source-stop-condition-type"),
    (["不是字符串也不是映射"], "source-stop-condition-type"),
])
def test_stop_condition_errors_are_named(entry, code):
    errors = K._stop_condition_errors("knowledge/07-path-traversal.md", [entry])
    assert any(item["code"] == code for item in errors), errors


def test_stop_rule_unknown_technique_is_flagged():
    meta = {"stopConditions": [{"techniques": ["no-such-technique"], "reason": "r"}]}
    errors = K._stop_rule_technique_errors("knowledge/07-path-traversal.md", meta)
    assert errors and errors[0]["code"] == "source-stop-condition-unknown-technique"


# ---- 3. 门禁判定 (正例 / 负例成对) -------------------------------------------

def _lfi_item(repo):
    repo.add_plan_item("node#lfi", "node", "lfi", depth=mandatory_techniques("lfi"))
    repo.add_surface_node("node", "parameter", method="GET", url="http://t/d",
                          attrs={"name": "file", "in": "query"})
    return repo.get_plan_item("node#lfi")


def test_inapplicable_stop_condition_closes_the_item(repo):
    item = _lfi_item(repo)
    repo.record_ledger("node", "lfi", "traversal", "negative")
    repo.record_ledger("node", "lfi", "php-filter", "inapplicable", note="目标非 PHP")
    repo.record_ledger("node", "lfi", "data-wrapper", "inapplicable", note="目标非 PHP")
    repo.update_plan_item("node#lfi", status="tested")
    res = item_result(repo, item)
    assert res["status"] == "tested"
    assert "停测条件" in res["reason"]


def test_without_stop_condition_the_same_ledger_stays_pending(repo, monkeypatch):
    """负例: 关掉豁免机制后同样的台账必须仍卡住 —— 证明门禁不是恒过。"""
    monkeypatch.setattr(K, "stop_rules_for", lambda vuln_class: [])
    item = _lfi_item(repo)
    repo.record_ledger("node", "lfi", "traversal", "negative")
    repo.record_ledger("node", "lfi", "php-filter", "inapplicable", note="目标非 PHP")
    repo.record_ledger("node", "lfi", "data-wrapper", "inapplicable", note="目标非 PHP")
    repo.update_plan_item("node#lfi", status="tested")
    res = item_result(repo, item)
    assert res["status"] == "pending"
    assert "php-filter" in res["reason"] and "data-wrapper" in res["reason"]


def test_blocked_is_never_excused(repo):
    """blocked 是"没测出来", 不得被停测条件豁免。"""
    item = _lfi_item(repo)
    repo.record_ledger("node", "lfi", "traversal", "negative")
    repo.record_ledger("node", "lfi", "php-filter", "blocked", note="传输失败")
    repo.record_ledger("node", "lfi", "data-wrapper", "blocked", note="传输失败")
    repo.update_plan_item("node#lfi", status="tested")
    assert item_result(repo, item)["status"] == "blocked"     # 未解决结果直接短路


def test_stop_rule_excuses_only_named_techniques(repo):
    repo.record_ledger("node", "lfi", "traversal", "inapplicable", note="无回显")
    repo.record_ledger("node", "lfi", "php-filter", "inapplicable", note="非 PHP")
    excused = stop_rule_excuses(repo, "node", "lfi",
                                {"traversal", "php-filter", "data-wrapper"})
    assert set(excused) == {"php-filter"}                     # traversal 未被点名 → 不豁免
    assert "非 PHP" in excused["php-filter"]


def test_depth_gate_shares_the_same_verdict_as_item_result(repo, monkeypatch):
    """depth_gate 与 item_result 同源: 停测条件豁免的技术不再进深度缺口。"""
    from rangers.graph.guards import depth_gate
    monkeypatch.setattr(
        K, "stop_rules_for",
        lambda vuln_class: [K.StopRule(techniques=("time",), reason="无稳定时序通道")]
        if vuln_class == "sqli" else [])
    repo.add_plan_item("n#sqli", "n", "sqli", depth=mandatory_techniques("sqli"))
    repo.record_ledger("n", "sqli", "quote", "negative")
    repo.record_ledger("n", "sqli", "boolean", "negative")
    repo.record_ledger("n", "sqli", "time", "inapplicable", note="无稳定时序通道")
    repo.update_plan_item("n#sqli", status="tested")
    assert depth_gate(repo, "injection-agent") is None
    monkeypatch.setattr(K, "stop_rules_for", lambda vuln_class: [])
    assert depth_gate(repo, "injection-agent") is not None     # 去掉豁免 → time 成缺口