"""JS 落盘 + 全文重扫: 补上"采集只扫头尾"的缺口。"""
from __future__ import annotations

import json

import pytest

from rangers.core import passive
from rangers.core.state import StateRepo
from rangers.tools import jsanalyze


@pytest.fixture
def repo(tmp_path):
    value = StateRepo(tmp_path / "s.sqlite")
    yield value
    value.close()


def test_save_js_writes_full_content_locally(tmp_path):
    content = "var a=1;\n" + "x" * 5000
    path, truncated = jsanalyze.save_js(tmp_path, "http://t/static/app.js?v=1", content)
    assert path.is_file()
    assert path.read_text(encoding="utf-8") == content
    assert truncated is False
    assert path.parent == tmp_path / "evidence" / "js"


def test_same_path_different_query_does_not_overwrite(tmp_path):
    """?v=1 / ?v=2 是两个版本，落盘不能互相覆盖。"""
    a, _ = jsanalyze.save_js(tmp_path, "http://t/a.js?v=1", "AAA")
    b, _ = jsanalyze.save_js(tmp_path, "http://t/a.js?v=2", "BBB")
    assert a != b
    assert a.read_text(encoding="utf-8") == "AAA"
    assert b.read_text(encoding="utf-8") == "BBB"


def test_save_js_truncates_oversized_file(tmp_path, monkeypatch):
    monkeypatch.setattr(jsanalyze, "MAX_SAVED_JS_BYTES", 1024)
    path, truncated = jsanalyze.save_js(tmp_path, "http://t/big.js", "x" * 4096)
    assert truncated is True
    assert path.stat().st_size == 1024


def test_deep_scan_finds_secret_in_the_middle(repo, tmp_path, monkeypatch):
    """核心回归: 密钥放在 64KB 之后的"中间位置"，采集路径截断看不到，全文重扫必须命中。"""
    ahead = "var filler = 'x';\n" * 6000          # ~ 90KB
    secret = 'var k = "AKIAIOSFODNN7EXAMPLE";\n'
    tail = "var end = 1;\n" * 100
    content = ahead + secret + tail
    assert len(content) > 64 * 1024                # 确实超过采集截断窗口

    monkeypatch.setattr(jsanalyze, "MAX_FULL_SCAN_BYTES", 4 * 1024 * 1024)
    out = jsanalyze.scan_saved_js(repo, "http://t/static/app.js", content)
    assert out["hits"] >= 1
    names = {hit["name"] for hit in
             passive.scan_text("http://t/static/app.js", content)}
    assert any("aws" in name.lower() or "key" in name.lower() for name in names)


def test_deep_scan_attaches_hits_to_traffic(repo, tmp_path, monkeypatch):
    from rangers.core.requests import Request
    from rangers.core.traffic import persist_exchange

    tid = persist_exchange(repo, tmp_path, Request("GET", "http://t/a.js"), status=200,
                           response_headers=[("Content-Type", "application/javascript")],
                           response_body=b"var a=1;")
    repo.db.execute("DELETE FROM passive_hit")
    repo.db.commit()

    content = 'var k = "AKIAIOSFODNN7EXAMPLE";\n'
    out = jsanalyze.scan_saved_js(repo, "http://t/a.js", content, traffic_id=tid)
    assert out["written"] >= 1
    assert any(hit["name"] for hit in passive.hits_for(repo, tid))


def test_deep_scan_skips_oversized_body_with_reason(repo, monkeypatch):
    monkeypatch.setattr(jsanalyze, "MAX_FULL_SCAN_BYTES", 1024)
    out = jsanalyze.scan_saved_js(repo, "http://t/a.js", "x" * 4096)
    assert out["hits"] == 0
    assert "MB" in out["skipped"]


def test_scan_text_ignores_request_scope_rules():
    """JS 是响应体; request scope 的参数规则不该浪费 CPU。"""
    rules = [
        {"id": "req-only", "name": "参数线索", "category": "线索", "severity": "info",
         "scope": "request", "regex": r"size="},
        {"id": "resp-ok", "name": "响应线索", "category": "线索", "severity": "info",
         "scope": "response", "regex": r"AKIA[0-9A-Z]{16}"},
    ]
    hits = passive.scan_text("http://t/a.js", 'size=1 and AKIAIOSFODNN7EXAMPLE',
                             rules=rules)
    assert [h["rule"] for h in hits] == ["resp-ok"]


def test_expensive_rule_budget_is_reported():
    """超预算跳过要如实记录, 不能静默丢规则。"""
    rules = [{"id": "slow", "name": "慢规则", "category": "线索", "severity": "info",
              "scope": "response", "regex": r"(.*?)", "expensive": True}]
    stats: dict = {}
    passive.scan_text("http://t/a.js", "x" * 1000, rules=rules,
                      budget_s=0.0, stats=stats)
    assert stats["skipped_expensive"] == 1


def test_rescan_saved_scans_local_files(repo, tmp_path):
    """规则更新后, 不需要重新爬 —— 直接对 evidence/js 里的原文重扫。"""
    content = 'var k = "AKIAIOSFODNN7EXAMPLE";\n'
    path, _ = jsanalyze.save_js(tmp_path, "http://t/static/app.js", content)
    repo.add_surface_node("file:t:/static/app.js", "file", url="http://t/static/app.js",
                          attrs={"type": "js", "local": str(path.relative_to(tmp_path))})
    out = jsanalyze.rescan_saved(repo, tmp_path)
    assert out["files"] == 1
    assert out["hits"] >= 1


def test_rescan_saved_without_directory_is_noop(repo, tmp_path):
    assert jsanalyze.rescan_saved(repo, tmp_path)["files"] == 0


def test_perf_patch_tightens_backtracking_pattern():
    """导入的性能补丁把 `(.*?)` 收紧, 且不改规则名/严重度。"""
    rules = {r["name"]: r for r in passive.load_rules()
             if r.get("name") == "Sensitive Field"}
    assert rules, "应当存在 Sensitive Field 规则"
    for rule in rules.values():
        assert "(.*?)" not in rule["regex"]
        assert rule.get("keywords")
        assert rule.get("expensive") is True
