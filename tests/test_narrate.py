"""事件 → 人话播报 (核心: 让用户在"一直在调工具"的过程里看得到它在干什么)。

契约:
- 有意义的 kind → 一句纯文本 (含【】标记, **不含 emoji** — Windows GBK 控制台会炸);
- 噪音 kind / 未登记 kind → 不播报 (返回 None), 否则气泡会淹没对话;
- 相邻重复去重, 超限折叠成一条;
- narrate_since 以 max_event_id 为水位, 只播报"这段工作期间"新增的事件。
"""
import sqlite3

import pytest

from rangers.core.narrate import (
    MAX_NOTICES,
    SKIP_KINDS,
    narrate,
    narrate_row,
    narrate_since,
)
from rangers.core.state import StateRepo

EMOJI_RANGES = ((0x1F300, 0x1FAFF), (0x2600, 0x27BF), (0x1F000, 0x1F2FF))


def _has_emoji(text: str) -> bool:
    return any(lo <= ord(ch) <= hi for ch in text for lo, hi in EMOJI_RANGES)


def _ev(repo: StateRepo, kind: str, payload: dict | None = None) -> sqlite3.Row:
    repo.add_event(kind, payload or {})
    return repo.events_since(0)[-1]


# ---------- 单条翻译 ----------

def test_task_done_is_narrated(repo):
    line = narrate_row(_ev(repo, "task.done", {"task": "surface-001", "role": "surface-agent",
                                               "status": "done", "summary": "爬取 10 页, 登记 13 条路由"}))
    assert line.startswith("【任务】")
    assert "surface-001" in line and "爬取 10 页" in line


def test_skipped_task_wording_differs(repo):
    line = narrate_row(_ev(repo, "task.done", {"task": "poc-001", "status": "skipped",
                                               "summary": "无适用项"}))
    assert "跳过" in line


def test_gate_blocked_is_narrated(repo):
    line = narrate_row(_ev(repo, "gate.blocked", {"stage": "domain",
                                                  "reason": "缺少基线流量"}))
    assert line.startswith("【门禁】")
    assert "domain" in line and "缺少基线流量" in line


def test_finding_verification_is_narrated(repo):
    line = narrate_row(_ev(repo, "finding.verification",
                           {"finding": "f-001", "technique": "sql-time",
                            "status": "confirmed", "evaluator": "independent-replay"}))
    assert "f-001" in line and "confirmed" in line
    assert "independent-replay" in line


def test_plan_added_is_narrated(repo):
    line = narrate_row(_ev(repo, "plan.added",
                          {"item": "surface-001#sqli", "node": "route:/user", "class": "sqli"}))
    assert "surface-001#sqli" in line and "sqli" in line


@pytest.mark.parametrize("kind", ["task.rework", "task.error", "recon.start", "recon.done",
                                  "finding.rejected", "finding.merged", "attack-path.updated",
                                  "cve.hits", "user.waiver", "script.executed",
                                  "script.pending", "knowledge.tasks-generated",
                                  "browser.xss-confirmed"])
def test_state_changing_kinds_are_narrated(repo, kind):
    assert narrate_row(_ev(repo, kind, {"task": "t-1", "reason": "r", "status": "s"})) is not None


@pytest.mark.parametrize("kind", ["http.probe", "tool.started", "tool.finished", "llm.usage",
                                  "request-flow.step", "session.created", "selftest",
                                  "chat.task-done", "unknown.kind", ""])
def test_noise_and_unknown_kinds_are_silent(repo, kind):
    assert narrate_row(_ev(repo, kind, {"task": "t-1"})) is None


def test_skip_kinds_do_not_leak_into_handlers():
    """SKIP_KINDS 与 HANDLERS 不能重叠, 否则语义自相矛盾。"""
    from rangers.core.narrate import HANDLERS
    assert not (SKIP_KINDS & set(HANDLERS))


# ---- 真实 payload 形状对齐 (这些 key 取自实际跑过的 workspace 事件表) ----

def test_recon_summary_counts(repo):
    line = narrate_row(_ev(repo, "recon.summary", {
        "path": "reports\\recon-summary.md", "routes": 29, "params": 12,
        "technologies": 25, "cve_hits": 0, "secrets": 0}))
    assert "【侦察】" in line
    assert "29" in line and "12" in line and "25" in line


def test_plan_generated_lists_top_classes(repo):
    line = narrate_row(_ev(repo, "plan.generated", {
        "task": "plan-001", "routes": 29, "items": 54, "static_skipped": 2,
        "by_class": {"auth": 27, "sqli": 12, "xss": 11, "lfi": 1}}))
    assert "54" in line
    assert "auth×27" in line
    assert "跳过 2" in line


def test_knowledge_prepared_counts_sources(repo):
    line = narrate_row(_ev(repo, "knowledge.prepared", {
        "role": "surface-agent", "platform": "web",
        "sources": ["methodology/recon-fingerprints.md", "methodology/http-protocol.md",
                    "methodology/version-fingerprints.md", "methodology/client-file-business.md"]}))
    assert "surface-agent" in line and "4 篇" in line


def test_knowledge_tasks_deterministic_wording(repo):
    line = narrate_row(_ev(repo, "knowledge.tasks-generated",
                           {"matches": 4, "created": 0, "agent_mode": False}))
    assert "命中 4 条" in line and "不派生任务" in line
    line2 = narrate_row(_ev(repo, "knowledge.tasks-generated",
                            {"matches": 4, "created": 3, "agent_mode": True}))
    assert "派生 3 个" in line2


def test_js_and_fingerprint_real_keys(repo):
    js = narrate_row(_ev(repo, "js.analyze",
                         {"files": 7, "secrets": 2, "api_paths": 5, "sinks": 3}))
    assert "7" in js and "5" in js and "2" in js and "3" in js
    fp = narrate_row(_ev(repo, "fingerprint.analyze", {"technologies": 25}))
    assert "25" in fp


def test_freeattack_round_real_keys(repo):
    line = narrate_row(_ev(repo, "freeattack.round", {
        "task": "freeattack-001", "round": 1, "probed": 0, "new_findings": 0,
        "ideas": 16, "orphans": 0, "assets": {"tested": 7, "blocked": 1}}))
    assert "第 1 轮" in line and "联想 16" in line and "终态 7/8" in line


def test_finding_added_is_narrated(repo):
    line = narrate_row(_ev(repo, "finding.added", {
        "finding": "f-25e4867a0390", "class": "sqli", "severity": "critical",
        "status": "candidate", "node": None,
        "title": "/products 搜索 q 参数 UNION 型 SQL 注入"}))
    assert line.startswith("【发现】") and "sqli" in line and "critical" in line


def test_dirty_payload_does_not_crash(repo):
    assert narrate_row(_ev(repo, "finding.rejected", {"finding": None, "reason": ["a", "b"]})) is not None


def test_narration_has_no_emoji(repo):
    kinds = {"task.done": {"task": "t", "status": "done", "summary": "s"},
             "gate.blocked": {"stage": "g", "reason": "r"},
             "recon.start": {}, "recon.done": {"summary": "s"},
             "plan.added": {"item": "i", "node": "n", "class": "c"},
             "cve.hits": {"hits": [1, 2], "total": 2}}
    for kind, payload in kinds.items():
        line = narrate_row(_ev(repo, kind, payload))
        assert line and not _has_emoji(line), f"{kind} 播报含 emoji: {line!r}"


def test_long_line_is_cut(repo):
    line = narrate_row(_ev(repo, "task.done", {"task": "t", "status": "done",
                                               "summary": "x" * 500}))
    assert len(line) <= 160


# ---------- 批量 / 水位 ----------

def test_narrate_dedupes_adjacent_and_folds_overflow(repo):
    for _ in range(3):
        repo.add_event("task.done", {"task": "t-1", "status": "done", "summary": "same"})
    lines = narrate(repo.events_since(0))
    assert len(lines) == 1

    for i in range(MAX_NOTICES + 4):
        repo.add_event("gate.blocked", {"stage": f"s{i}", "reason": "r"})
    lines = narrate(repo.events_since(0), limit=MAX_NOTICES)
    assert len(lines) == MAX_NOTICES
    assert "另有" in lines[-1]


def test_narrate_since_uses_watermark(repo):
    repo.add_event("recon.start", {})
    watermark = repo.max_event_id()
    assert narrate_since(repo, watermark) == []      # 水位之后没有新事件

    repo.add_event("task.done", {"task": "surface-001", "status": "done", "summary": "ok"})
    repo.add_event("http.probe", {"status": 200})    # 噪音不播
    lines = narrate_since(repo, watermark)
    assert len(lines) == 1 and "surface-001" in lines[0]


def test_max_event_id_and_events_since(repo):
    assert repo.max_event_id() == 0
    assert repo.events_since(0) == []
    repo.add_event("recon.start", {})
    first = repo.max_event_id()
    assert first == 1
    repo.add_event("recon.done", {"summary": "x"})
    assert repo.max_event_id() == 2
    rows = repo.events_since(first)
    assert [r["kind"] for r in rows] == ["recon.done"]


def test_narrate_since_tolerates_repo_without_api():
    class Bare:
        pass
    assert narrate_since(Bare(), 0) == []
