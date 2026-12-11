"""任务模式 (mission): 一次评估的"委托书"。

和"对话模式"的区别:
- 任务模式有明确目标/范围/禁止项/预算, 写进 `mission.json`, 每次会话注入提示词;
- 它由 agent 自己推进 (不靠用户每轮解释), 但结论性动作仍走门禁 (见 approval 设计);
- 对话模式没有 mission, 用户说到哪测到哪。

mission 只存"委托信息", 不存执行状态 —— 进度看 task/plan/ledger, 两者不重复。
"""
from __future__ import annotations

import json
import time
from pathlib import Path

FILE = "mission.json"
STATUSES = ("active", "paused", "done")


def path_of(ws) -> Path:
    return Path(ws) / FILE


def load(ws) -> dict | None:
    path = path_of(ws)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and data.get("objective") else None


def create(ws, *, objective: str, target: str = "", forbidden: list[str] | None = None,
           credentials: str = "", budget_hours: float = 0, deliverable: str = "",
           scope: list[str] | None = None, acceptance: list[str] | None = None) -> dict:
    objective = str(objective or "").strip()
    if not objective:
        raise ValueError("任务模式必须给一个目标 (objective)")
    data = {
        "objective": objective[:500],
        "target": str(target or "").strip(),
        "scope": [str(s).strip() for s in (scope or []) if str(s).strip()],
        "forbidden": [str(s).strip() for s in (forbidden or []) if str(s).strip()],
        "credentials": str(credentials or "").strip()[:500],
        "budget_hours": float(budget_hours or 0),
        "deliverable": str(deliverable or "").strip()[:200],
        # 验收标准: 没有可核验的"算达成"条件, 报告就只能靠模型自评 —— 那不可信。
        "criteria": [{"id": f"c{index + 1}", "text": str(text).strip()[:200],
                      "met": None, "evidence": ""}
                     for index, text in enumerate(acceptance or []) if str(text).strip()],
        "status": "active",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    path_of(ws).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return data


def update(ws, **fields) -> dict | None:
    data = load(ws)
    if data is None:
        return None
    for key in ("objective", "target", "credentials", "deliverable", "budget_hours", "status"):
        if key in fields and fields[key] not in (None, ""):
            data[key] = fields[key]
    for key in ("forbidden", "scope"):
        if key in fields and isinstance(fields[key], list):
            data[key] = [str(x).strip() for x in fields[key] if str(x).strip()]
    data["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    path_of(ws).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return data


def mark(ws, criterion: str, met: bool, evidence: str = "") -> dict:
    """标记一条验收标准是否达成 (达成必须给证据引用)。"""
    data = load(ws)
    if data is None:
        return {"ok": False, "error": "当前不是任务模式 (没有委托书)"}
    target = str(criterion or "").strip()
    criteria = data.get("criteria") or []
    item = next((c for c in criteria if c["id"] == target), None)
    if item is None and target.isdigit():
        index = int(target) - 1
        item = criteria[index] if 0 <= index < len(criteria) else None
    if item is None:
        return {"ok": False, "error": f"没有这条验收标准: {criterion}",
                "criteria": [{"id": c["id"], "text": c["text"]} for c in criteria]}
    if met and not str(evidence or "").strip():
        return {"ok": False, "error": "标记达成必须给证据 (traffic/finding id 或文件路径)"}
    item["met"] = bool(met)
    item["evidence"] = str(evidence or "").strip()[:300]
    data["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    path_of(ws).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"ok": True, "progress": progress(ws)}


def progress(ws) -> dict:
    data = load(ws)
    criteria = (data or {}).get("criteria") or []
    met = [c for c in criteria if c.get("met") is True]
    unmet = [c for c in criteria if c.get("met") is False]
    return {"total": len(criteria), "met": len(met), "unmet": len(unmet),
            "pending": len(criteria) - len(met) - len(unmet),
            "criteria": criteria}


def prompt_block(ws) -> str:
    """注入系统提示的一段 (mission 很少变, 放前缀里不破坏缓存)。"""
    data = load(ws)
    if data is None:
        return ""
    lines = ["# 本次任务 (任务模式)", f"目标: {data['objective']}"]
    if data.get("target"):
        lines.append(f"目标系统: {data['target']}")
    if data.get("scope"):
        lines.append("授权范围: " + ", ".join(data["scope"]))
    if data.get("forbidden"):
        lines.append("禁止项 (违反即视为越权, 不要做): " + "; ".join(data["forbidden"]))
    if data.get("credentials"):
        lines.append("可用凭证: " + data["credentials"])
    if data.get("budget_hours"):
        lines.append(f"时间预算: {data['budget_hours']} 小时")
    if data.get("deliverable"):
        lines.append("交付物: " + data["deliverable"])
    criteria = data.get("criteria") or []
    if criteria:
        lines.append("验收标准 (报告前逐条回答, 达成的必须给证据):")
        for index, item in enumerate(criteria, 1):
            mark = "✅" if item.get("met") is True else ("❌" if item.get("met") is False else "⬜")
            lines.append(f"  {mark} {item['id']}. {item['text']}")
    lines.append("按阶段自行推进; 结论性动作仍受门禁约束 (报告/免测需要人确认)。")
    return "\n".join(lines)


def forbidden_hit(ws, text: str) -> str:
    """命令/动作是否命中委托书里的禁止项 (子串匹配, 大小写不敏感)。

    只用于**提示与拦截提示**, 不做聪明的语义判断 —— 误拦比漏拦更烦人。
    """
    data = load(ws)
    if data is None:
        return ""
    low = str(text or "").lower()
    for item in data.get("forbidden") or []:
        if item and item.lower() in low:
            return item
    return ""


def report_section(ws) -> str:
    """报告里如实写"目标达成 x/y" —— 没达成不丢人, 假装达成才丢人。"""
    data = load(ws)
    criteria = (data or {}).get("criteria") or []
    if not criteria:
        return ""
    prog = progress(ws)
    lines = [f"## 目标达成情况 ({prog['met']}/{prog['total']})", "",
             "| # | 验收标准 | 状态 | 证据 |", "|---|---|---|---|"]
    for item in criteria:
        mark = "✅ 达成" if item.get("met") is True else (
            "❌ 未达成" if item.get("met") is False else "⬜ 未评估")
        lines.append(f"| {item['id']} | {item['text']} | {mark} | {item.get('evidence') or '—'} |")
    notes = [item["text"] for item in criteria if item.get("met") is not True]
    if notes:
        lines += ["", "未达成/未评估项: " + "; ".join(notes)]
    return "\n".join(lines) + "\n"
