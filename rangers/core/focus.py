"""焦点模式: 发现可能的突破口时, 暂时离开阶段流程, 专心打这一个点。

为什么需要:
- 真实渗透经常是"看到一条线索就钻进去", 严格按阶段排队会错过时机;
- 但"忽略阶段 + 不限工具"必须有边界: 没有假设的乱逛、超预算的死磕, 是另两种浪费。

约束:
- 开始必须写一句**可证伪的假设** (打什么、期望看到什么);
- 有时间预算 (默认 20 分钟, 上限 60), 到点自动失效, 不需要谁去"批准结束";
- 只在工作区内生效 (scope 仍由 ScopeGuard 管), 结束写一句结论回到流程。
"""
from __future__ import annotations

import json
import time
from pathlib import Path

FILE = "focus.json"
MAX_MINUTES = 60


def path_of(ws) -> Path:
    return Path(ws) / FILE


def active(repo) -> dict | None:
    """当前是否有进行中的焦点 (过期即失效, 并清掉文件)。"""
    try:
        ws = Path(repo.db_path).parent
    except Exception:
        return None
    return load(ws)


def load(ws) -> dict | None:
    path = path_of(ws)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not data.get("hypothesis"):
        return None
    if float(data.get("expires_at") or 0) <= time.time():
        try:
            path.unlink()
        except OSError:
            pass
        return None
    return data


def start(ws, hypothesis: str, *, target: str = "", minutes: int = 20) -> dict:
    hypothesis = str(hypothesis or "").strip()
    if not hypothesis:
        raise ValueError("焦点模式必须写一句可证伪的假设 (打什么/期望看到什么)")
    minutes = max(5, min(MAX_MINUTES, int(minutes or 20)))
    data = {
        "hypothesis": hypothesis[:300],
        "target": str(target or "").strip()[:300],
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "expires_at": time.time() + minutes * 60,
        "minutes": minutes,
    }
    path_of(ws).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return data


def end(ws, summary: str = "") -> dict | None:
    data = load(ws)
    path = path_of(ws)
    if data is None:
        try:
            path.unlink()
        except OSError:
            pass
        return None
    data["summary"] = str(summary or "").strip()[:500]
    data["ended_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    try:
        path.unlink()
    except OSError:
        pass
    return data


def prompt_block(ws) -> str:
    data = load(ws)
    if data is None:
        return ""
    left = max(0, int((float(data["expires_at"]) - time.time()) / 60))
    return (f"# 焦点模式 (剩余约 {left} 分钟)\n"
            f"假设: {data['hypothesis']}\n"
            + (f"目标: {data['target']}\n" if data.get("target") else "")
            + "只打这个点: 可以跨车道/跨阶段用工具, 不用 task_next, 不用写完整报告。\n"
              "拿到结论 (证实/证伪) 就 focus_end 写一句结果, 然后回到流程继续。")
