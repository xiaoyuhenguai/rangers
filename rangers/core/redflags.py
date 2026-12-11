"""反作弊红旗检测 (照搬 上游平台 `methodology/intel.ts:detectRedFlags` 的四条可判定信号)。

门禁只认账本; 但账本本身可以被"刷绿" —— 标了 tested 却没有证据、批量复制粘贴同一句
reason、闭合很多项但真实请求极少、大面积用"不适用"关闭覆盖。这些信号**不改判定**
(不新增阻断门禁, 因为 completion 已经比"加权覆盖率阈值"更严: 它要求每个 plan 项都有
终态判定), 而是把"可疑的工作量"显式暴露到投影与流程状态里, 让人和上层 agent 复核。

四条规则全部确定性、无 LLM:
- ``no_evidence`` (critical): plan 项标了 tested/positive, 但账本没有终态判定, 或
  positive 行没有绑定真实流量 —— "测过"是空口声明。
- ``repeated_reasoning`` (warning): 同一句 reason/note 在台账里出现 >= 5 次 (批量粘贴)。
- ``low_request_count`` (warning): 已闭合 >= 10 个 plan 项, 但真实流量 < 5 条 (纸上测试)。
- ``high_na_ratio`` (warning): inapplicable/waived 占比 > 60% (用"不适用"刷完覆盖)。

阈值集中在本文件, 便于按目标规模调参, 不散落在门禁里。
"""
from __future__ import annotations

from collections import Counter

REPEATED_REASON_MIN = 5          # 同一句 reason 出现次数阈值
MIN_COMPLETED_FOR_REQUESTS = 10  # 触发"请求数过少"检查前至少闭合多少项
MIN_REQUESTS = 5                 # 真实流量下限
MAX_NA_RATIO = 0.6               # inapplicable/waived 占比上限
MIN_REASON_LEN = 8               # 太短的 note 不参与"雷同"统计 (噪声)

SEVERITY_CRITICAL = "critical"
SEVERITY_WARNING = "warning"


def _norm_note(text: str | None) -> str:
    return " ".join((text or "").split()).casefold()


def _no_evidence_flags(repo) -> list[dict]:
    from rangers.core.completion import item_result, complete

    flags: list[dict] = []
    for item in repo.list_plan_items():
        if item["status"] not in ("tested", "positive"):
            continue
        result = item_result(repo, item)
        if not complete(result):
            flags.append({
                "code": "no_evidence",
                "severity": SEVERITY_CRITICAL,
                "detail": f"plan 项 {item['id']} 标为 {item['status']}, 但无终态证据: {result['reason']}",
                "refs": [item["id"]],
            })
    for row in repo.list_ledger():
        if row["result"] == "positive" and not repo.ledger_traffic_exists(row["traffic_id"]):
            ref = f"ledger:{row['id']}"
            flags.append({
                "code": "no_evidence",
                "severity": SEVERITY_CRITICAL,
                "detail": (f"台账 #{row['id']} ({row['node_id']} × {row['vuln_class']}/{row['technique']}) "
                           f"声称 positive 但未绑定真实流量证据"),
                "refs": [ref],
            })
    return flags


def _repeated_reasoning_flags(repo) -> list[dict]:
    notes: Counter[str] = Counter()
    for row in repo.list_ledger():
        note = _norm_note(row["note"])
        if len(note) >= MIN_REASON_LEN:
            notes[note] += 1
    flags: list[dict] = []
    for note, count in notes.items():
        if count >= REPEATED_REASON_MIN:
            flags.append({
                "code": "repeated_reasoning",
                "severity": SEVERITY_WARNING,
                "detail": f"{count} 条台账使用同一句 reason: {note[:80]}",
                "refs": [],
            })
    return flags


def _low_request_count_flags(repo) -> list[dict]:
    from rangers.core.completion import item_result, complete

    completed = sum(1 for item in repo.list_plan_items()
                    if complete(item_result(repo, item)))
    if completed < MIN_COMPLETED_FOR_REQUESTS:
        return []
    traffic = repo.count_traffic()
    if traffic >= MIN_REQUESTS:
        return []
    return [{
        "code": "low_request_count",
        "severity": SEVERITY_WARNING,
        "detail": f"{completed} 个 plan 项已闭合, 但真实流量仅 {traffic} 条 — 疑似纸上测试",
        "refs": [],
    }]


def _high_na_ratio_flags(repo) -> list[dict]:
    items = repo.list_plan_items()
    if not items:
        return []
    na = sum(1 for item in items if item["status"] in ("inapplicable", "waived"))
    ratio = na / len(items)
    if ratio <= MAX_NA_RATIO:
        return []
    return [{
        "code": "high_na_ratio",
        "severity": SEVERITY_WARNING,
        "detail": (f"{na}/{len(items)} ({ratio:.0%}) 的 plan 项以 inapplicable/waived 关闭, "
                   f"超过 {MAX_NA_RATIO:.0%} 阈值"),
        "refs": [],
    }]


def detect_red_flags(repo) -> list[dict]:
    """返回全部红旗 (critical 在前), 每条含 code/severity/detail/refs。"""
    flags = (_no_evidence_flags(repo) + _repeated_reasoning_flags(repo)
             + _low_request_count_flags(repo) + _high_na_ratio_flags(repo))
    flags.sort(key=lambda f: (f["severity"] != SEVERITY_CRITICAL, f["code"]))
    return flags


def redflag_summary(repo) -> dict:
    """投影/控制台用的紧凑摘要: 计数 + 完整列表 (上限 20 条)。"""
    flags = detect_red_flags(repo)
    critical = sum(1 for f in flags if f["severity"] == SEVERITY_CRITICAL)
    return {
        "total": len(flags),
        "critical": critical,
        "warning": len(flags) - critical,
        "flags": flags[:20],
    }


def critical_flags(repo) -> list[dict]:
    return [f for f in detect_red_flags(repo) if f["severity"] == SEVERITY_CRITICAL]