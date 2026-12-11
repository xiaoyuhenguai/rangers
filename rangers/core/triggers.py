"""事件触发器: finding.confirmed / task.done / tool.finished → 指定 Agent。

触发器只做"按事件入队意图", 不直接执行; 并发/重试/取消仍由意图队列和 worker 池负责。
策略:
- queue:   同一触发器有活跃意图时去重 (默认);
- merge:   同一触发器有活跃意图时, 把新事件追加进该意图的 detail, 不重复入队;
- drop:    同一触发器有活跃意图时直接丢弃新事件;
- parallel: 不去重, 每个事件都入队 (谨慎使用, 可能造成事件风暴)。
"""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

from rangers.core import intents
from rangers.core.agents import get_agent
from rangers.core.state import new_id, utcnow

POLICIES = ("queue", "merge", "drop", "parallel")


def _connect(db_path: Path | str) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=15, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=15000")
    return conn


def register(db_path: Path | str, *, agent_id: str, event_kind: str,
             template: str = "", filter: dict | None = None,
             policy: str = "queue", enabled: bool = True) -> dict:
    agent_id, event_kind = (agent_id or "").strip(), (event_kind or "").strip()
    if not agent_id or not event_kind:
        raise ValueError("trigger needs agent_id and event_kind")
    spec = get_agent(agent_id)
    if spec is None:
        raise ValueError(f"Agent 不存在: {agent_id}")
    if spec.get("kind") == "role":
        raise ValueError("流程角色模板不能绑定触发器; 先克隆成自定义 Agent")
    if policy not in POLICIES:
        raise ValueError(f"未知触发策略: {policy}")
    trigger_id = new_id("trigger")
    conn = _connect(db_path)
    try:
        conn.execute(
            "INSERT INTO agent_trigger(id,agent_id,event_kind,filter_json,template,"
            "policy,enabled,created_at) VALUES (?,?,?,?,?,?,?,?)",
            (trigger_id, agent_id, event_kind,
             json.dumps(filter or {}, ensure_ascii=False), template or "",
             policy, 1 if enabled else 0, utcnow()))
        return get(db_path, trigger_id)
    finally:
        conn.close()


def get(db_path: Path | str, trigger_id: str) -> dict | None:
    conn = _connect(db_path)
    try:
        row = conn.execute("SELECT * FROM agent_trigger WHERE id=?", (trigger_id,)).fetchone()
        if row is None:
            return None
        out = dict(row)
        out["filter"] = json.loads(out.pop("filter_json") or "{}")
        out["enabled"] = bool(out["enabled"])
        return out
    finally:
        conn.close()


def list_triggers(db_path: Path | str, *, event_kind: str = "",
                  enabled_only: bool = False) -> list[dict]:
    where, params = [], []
    if event_kind:
        where.append("event_kind=?")
        params.append(event_kind)
    if enabled_only:
        where.append("enabled=1")
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    conn = _connect(db_path)
    try:
        rows = conn.execute(
            f"SELECT * FROM agent_trigger{clause} ORDER BY created_at", params).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            item["filter"] = json.loads(item.pop("filter_json") or "{}")
            item["enabled"] = bool(item["enabled"])
            out.append(item)
        return out
    finally:
        conn.close()


def delete(db_path: Path | str, trigger_id: str) -> bool:
    conn = _connect(db_path)
    try:
        return conn.execute(
            "DELETE FROM agent_trigger WHERE id=?", (trigger_id,)).rowcount == 1
    finally:
        conn.close()


def _match(filter_map: dict, payload: dict) -> bool:
    for key, expected in (filter_map or {}).items():
        if str(payload.get(key)) != str(expected):
            return False
    return True


_TEMPLATE_VAR = re.compile(r"\{([a-zA-Z0-9_]+)\}")


def render(template: str, payload: dict) -> str:
    def repl(match):
        value = payload.get(match.group(1))
        return str(value) if value is not None else match.group(0)
    return _TEMPLATE_VAR.sub(repl, template or "").strip()


def _merge_active(db_path: Path | str, dedupe: str, summary: str, detail: str) -> str | None:
    """把新事件并入活跃意图; 返回被合并的 intent id。"""
    active = next((row for row in intents.list_intents(db_path, limit=1000)
                   if row["dedupe_key"] == dedupe
                   and row["status"] in intents.ACTIVE_STATUS), None)
    if active is None:
        return None
    conn = _connect(db_path)
    try:
        old_detail = (active.get("detail") or "").strip()
        merged_detail = (old_detail + "\n---\n" + detail).strip()[-12000:]
        conn.execute(
            "UPDATE agent_intent SET summary=?, detail=?, updated_at=? WHERE id=?",
            (summary or active.get("summary") or "", merged_detail,
             utcnow(), active["id"]))
        return active["id"]
    finally:
        conn.close()


def fire(db_path: Path | str, event_kind: str, payload: dict | None = None) -> list[str]:
    """对事件触发所有匹配的触发器; 返回本次事件对应的 intent id (merge 时为被并入的意图)。"""
    payload = payload or {}
    created: list[str] = []
    for trigger in list_triggers(db_path, event_kind=event_kind, enabled_only=True):
        spec = get_agent(trigger["agent_id"])
        if spec is None or not spec.get("enabled", True):
            continue
        if not _match(trigger.get("filter") or {}, payload):
            continue
        summary = render(trigger.get("template") or "", payload)
        if not summary:
            summary = f"{event_kind} → {trigger['agent_id']}"
        detail = json.dumps(payload, ensure_ascii=False)[:8000]
        dedupe = (None if trigger["policy"] == "parallel"
                  else f"trigger:{trigger['id']}")
        if trigger["policy"] == "drop" and dedupe:
            active = intents.list_intents(db_path, limit=1000)
            if any(row["dedupe_key"] == dedupe and row["status"] in intents.ACTIVE_STATUS
                   for row in active):
                continue
        if trigger["policy"] == "merge" and dedupe:
            merged = _merge_active(db_path, dedupe, summary, detail)
            if merged:
                created.append(merged)
                continue
        result = intents.enqueue(
            db_path, kind="subagent", summary=summary,
            detail=detail,
            scope={"agent_id": trigger["agent_id"], "trigger": trigger["id"],
                   "event": event_kind, "depth": 1},
            priority=70, dedupe_key=dedupe, created_by="trigger")
        if not result["deduped"]:
            created.append(result["id"])
    return created
