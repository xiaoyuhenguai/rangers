"""多 Agent 协作的意图队列。

意图 (intent) 是并发执行单元：
- planner / 触发器 / 父 Agent 只负责 enqueue；
- N 个 worker 原子 claim，拿到租约后执行；
- 完成/失败/停止写回结果；租约过期的意图自动回队或标记失败。

所有写操作走独立的 SQLite 连接 + BEGIN IMMEDIATE，保证多个 worker 线程/进程
不会同时领到同一条意图。队列本身不依赖外部 Redis/MQ。
"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

from rangers.core.state import new_id, utcnow

ACTIVE_STATUS = ("pending", "claimed", "running")
TERMINAL_STATUS = ("done", "failed", "stopped")
DEFAULT_MAX_ATTEMPTS = 3
DEFAULT_LEASE_SECONDS = 300.0


def _connect(db_path: Path | str) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=15, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=15000")
    return conn


def _json(value: Any, default: Any) -> str:
    try:
        return json.dumps(value if value is not None else default, ensure_ascii=False)
    except (TypeError, ValueError):
        return json.dumps(default, ensure_ascii=False)


def _row(row: sqlite3.Row | None) -> dict | None:
    if row is None:
        return None
    out = dict(row)
    for key, default in (("scope_json", {}), ("result_json", None)):
        if key in out:
            try:
                out[key.removesuffix("_json")] = json.loads(out.pop(key) or "null")
            except (TypeError, ValueError):
                out[key.removesuffix("_json")] = default
    return out


def enqueue(db_path: Path | str, *, kind: str, summary: str, detail: str = "",
            scope: dict | None = None, priority: int = 50, task_id: str | None = None,
            parent_id: str | None = None, dedupe_key: str | None = None,
            max_attempts: int = DEFAULT_MAX_ATTEMPTS, created_by: str = "planner") -> dict:
    """入队；dedupe_key 命中活跃意图时直接返回已有 id。"""
    kind, summary = (kind or "").strip(), (summary or "").strip()
    if not kind or not summary:
        raise ValueError("intent needs kind and summary")
    now = utcnow()
    conn = _connect(db_path)
    try:
        if dedupe_key:
            hit = conn.execute(
                "SELECT id FROM agent_intent WHERE dedupe_key=? AND status IN (?,?,?)",
                (dedupe_key, *ACTIVE_STATUS)).fetchone()
            if hit is not None:
                return {"id": hit["id"], "deduped": True}
        intent_id = new_id("intent")
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO agent_intent(id,task_id,parent_id,kind,summary,detail,scope_json,"
                "priority,status,dedupe_key,attempts,max_attempts,created_by,created_at,updated_at)"
                " VALUES (?,?,?,?,?,?,?,?, 'pending', ?,0,?,?,?,?)",
                (intent_id, task_id, parent_id, kind, summary, detail or None,
                 _json(scope, {}), int(priority), dedupe_key, int(max_attempts),
                 created_by, now, now))
            conn.execute("COMMIT")
        except sqlite3.IntegrityError:
            conn.execute("ROLLBACK")
            hit = conn.execute(
                "SELECT id FROM agent_intent WHERE dedupe_key=? AND status IN (?,?,?)",
                (dedupe_key, *ACTIVE_STATUS)).fetchone()
            if hit is not None:
                return {"id": hit["id"], "deduped": True}
            raise
        return {"id": intent_id, "deduped": False}
    finally:
        conn.close()


def get(db_path: Path | str, intent_id: str) -> dict | None:
    conn = _connect(db_path)
    try:
        return _row(conn.execute("SELECT * FROM agent_intent WHERE id=?", (intent_id,)).fetchone())
    finally:
        conn.close()


def list_intents(db_path: Path | str, *, status: str | None = None,
                 parent_id: str | None = None, task_id: str | None = None,
                 limit: int = 200) -> list[dict]:
    where, params = [], []
    if status:
        where.append("status=?")
        params.append(status)
    if parent_id:
        where.append("parent_id=?")
        params.append(parent_id)
    if task_id:
        where.append("task_id=?")
        params.append(task_id)
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    conn = _connect(db_path)
    try:
        rows = conn.execute(
            f"SELECT * FROM agent_intent{clause} ORDER BY priority DESC, created_at ASC, id ASC"
            f" LIMIT ?", (*params, max(1, min(1000, int(limit))))).fetchall()
        return [_row(r) for r in rows]
    finally:
        conn.close()


def claim_next(db_path: Path | str, worker_id: str, *,
               lease_seconds: float = DEFAULT_LEASE_SECONDS) -> dict | None:
    """原子认领一条 pending 意图；没有可领的返回 None。"""
    worker_id = (worker_id or "").strip()
    if not worker_id:
        raise ValueError("worker_id required")
    conn = _connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT id FROM agent_intent WHERE status='pending'"
            " ORDER BY priority DESC, created_at ASC, id ASC LIMIT 1").fetchone()
        if row is None:
            conn.execute("COMMIT")
            return None
        now = utcnow()
        changed = conn.execute(
            "UPDATE agent_intent SET status='claimed', claimed_by=?, lease_until=?,"
            " attempts=attempts+1, updated_at=? WHERE id=? AND status='pending'",
            (worker_id, time.time() + max(1.0, lease_seconds), now, row["id"])).rowcount
        conn.execute("COMMIT" if changed == 1 else "ROLLBACK")
        return get(db_path, row["id"]) if changed == 1 else None
    finally:
        conn.close()


def start(db_path: Path | str, intent_id: str, worker_id: str) -> bool:
    conn = _connect(db_path)
    try:
        now = utcnow()
        changed = conn.execute(
            "UPDATE agent_intent SET status='running', started_at=COALESCE(started_at,?),"
            " updated_at=? WHERE id=? AND claimed_by=? AND status='claimed'",
            (now, now, intent_id, worker_id)).rowcount
        return changed == 1
    finally:
        conn.close()


def heartbeat(db_path: Path | str, intent_id: str, worker_id: str, *,
              lease_seconds: float = DEFAULT_LEASE_SECONDS) -> bool:
    conn = _connect(db_path)
    try:
        changed = conn.execute(
            "UPDATE agent_intent SET lease_until=?, updated_at=?"
            " WHERE id=? AND claimed_by=? AND status IN ('claimed','running')",
            (time.time() + max(1.0, lease_seconds), utcnow(), intent_id, worker_id)).rowcount
        return changed == 1
    finally:
        conn.close()


def release(db_path: Path | str, intent_id: str, worker_id: str) -> bool:
    """归还尚未开始的认领 (例如 Agent 并发额度已满), 让其他 worker 可再领取。"""
    conn = _connect(db_path)
    try:
        return conn.execute(
            "UPDATE agent_intent SET status='pending', claimed_by=NULL, lease_until=NULL,"
            " updated_at=? WHERE id=? AND status='claimed' AND claimed_by=?",
            (utcnow(), intent_id, worker_id)).rowcount == 1
    finally:
        conn.close()


def complete(db_path: Path | str, intent_id: str, result: Any = None, *,
             worker_id: str | None = None) -> bool:
    conn = _connect(db_path)
    try:
        now = utcnow()
        sql = ("UPDATE agent_intent SET status='done', result_json=?, error=NULL,"
               " finished_at=?, lease_until=NULL, updated_at=? WHERE id=? AND status IN ('claimed','running')")
        params = [_json(result, {}), now, now, intent_id]
        if worker_id:
            sql += " AND claimed_by=?"
            params.append(worker_id)
        return conn.execute(sql, params).rowcount == 1
    finally:
        conn.close()


def fail(db_path: Path | str, intent_id: str, error: str, *,
         worker_id: str | None = None, retry: bool = True) -> bool:
    """失败写回；未到重试上限且 retry=True 时回队，否则标 failed。"""
    conn = _connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT attempts,max_attempts,status FROM agent_intent WHERE id=?", (intent_id,)).fetchone()
        if row is None or row["status"] in TERMINAL_STATUS:
            conn.execute("ROLLBACK")
            return False
        now = utcnow()
        if retry and row["attempts"] < row["max_attempts"]:
            conn.execute(
                "UPDATE agent_intent SET status='pending', claimed_by=NULL, lease_until=NULL,"
                " error=?, updated_at=? WHERE id=?", (error[:1000], now, intent_id))
        else:
            conn.execute(
                "UPDATE agent_intent SET status='failed', error=?, finished_at=?,"
                " lease_until=NULL, updated_at=? WHERE id=?", (error[:1000], now, now, intent_id))
        conn.execute("COMMIT")
        return True
    finally:
        conn.close()


def stop(db_path: Path | str, intent_id: str, reason: str = "stopped") -> bool:
    conn = _connect(db_path)
    try:
        now = utcnow()
        return conn.execute(
            "UPDATE agent_intent SET status='stopped', error=?, finished_at=?,"
            " lease_until=NULL, updated_at=? WHERE id=? AND status NOT IN ('done','failed','stopped')",
            (reason[:500], now, now, intent_id)).rowcount == 1
    finally:
        conn.close()


def stop_tree(db_path: Path | str, root_id: str, reason: str = "parent stopped") -> int:
    """取消父意图及其所有后代 (未终态的)。"""
    conn = _connect(db_path)
    try:
        now = utcnow()
        before = conn.total_changes
        conn.execute(
            "WITH RECURSIVE tree(id) AS ("
            " SELECT id FROM agent_intent WHERE id=?"
            " UNION ALL SELECT i.id FROM agent_intent i JOIN tree t ON i.parent_id=t.id)"
            " UPDATE agent_intent SET status='stopped', error=?, finished_at=?,"
            " lease_until=NULL, updated_at=? WHERE id IN (SELECT id FROM tree)"
            " AND status NOT IN ('done','failed','stopped')",
            (root_id, reason[:500], now, now))
        # CTE+UPDATE 的 cursor.rowcount 在部分 SQLite 版本返回 -1, 用 total_changes 差值。
        return conn.total_changes - before
    finally:
        conn.close()


def children(db_path: Path | str, parent_id: str) -> list[dict]:
    return list_intents(db_path, parent_id=parent_id, limit=1000)


def reap_expired(db_path: Path | str, *, now: float | None = None) -> int:
    """回收过期租约: 未到上限回队，到上限标 failed。"""
    stamp = time.time() if now is None else now
    conn = _connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        rows = conn.execute(
            "SELECT id,attempts,max_attempts FROM agent_intent"
            " WHERE status IN ('claimed','running') AND lease_until IS NOT NULL AND lease_until < ?",
            (stamp,)).fetchall()
        changed = 0
        iso = utcnow()
        for row in rows:
            if row["attempts"] < row["max_attempts"]:
                conn.execute(
                    "UPDATE agent_intent SET status='pending', claimed_by=NULL, lease_until=NULL,"
                    " error='lease expired; requeued', updated_at=? WHERE id=?", (iso, row["id"]))
            else:
                conn.execute(
                    "UPDATE agent_intent SET status='failed', error='lease expired; retries exhausted',"
                    " finished_at=?, lease_until=NULL, updated_at=? WHERE id=?", (iso, iso, row["id"]))
            changed += 1
        conn.execute("COMMIT")
        return changed
    finally:
        conn.close()


def stats(db_path: Path | str) -> dict:
    conn = _connect(db_path)
    try:
        by_status = {r["status"]: r["n"] for r in conn.execute(
            "SELECT status,COUNT(*) AS n FROM agent_intent GROUP BY status")}
        by_kind = {r["kind"]: r["n"] for r in conn.execute(
            "SELECT kind,COUNT(*) AS n FROM agent_intent GROUP BY kind")}
        active = conn.execute(
            "SELECT COUNT(*) AS n FROM agent_intent WHERE status IN ('claimed','running')").fetchone()["n"]
        return {"by_status": by_status, "by_kind": by_kind, "active": active,
                "total": sum(by_status.values())}
    finally:
        conn.close()


# ---- worker run 记录 (UI 用; 与 intent 租约解耦) ----

def start_run(db_path: Path | str, intent_id: str, agent_id: str, *,
              worker: str = "", session_key: str = "") -> str:
    run_id = new_id("run")
    conn = _connect(db_path)
    try:
        conn.execute(
            "INSERT INTO agent_run(id,intent_id,agent_id,status,worker,session_key,"
            " heartbeat,started_at) VALUES (?,?,?, 'running',?,?,?,?)",
            (run_id, intent_id, agent_id, worker or None, session_key or None,
             time.time(), utcnow()))
        return run_id
    finally:
        conn.close()


def heartbeat_run(db_path: Path | str, run_id: str, *, timeout_seconds: float = 60.0) -> bool:
    conn = _connect(db_path)
    try:
        cutoff = time.time() - max(1.0, timeout_seconds)
        return conn.execute(
            "UPDATE agent_run SET heartbeat=? WHERE id=? AND status='running' AND heartbeat>=?",
            (time.time(), run_id, cutoff)).rowcount == 1
    finally:
        conn.close()


def finish_run(db_path: Path | str, run_id: str, *, status: str = "done",
               error: str | None = None, tokens_in: int = 0, tokens_out: int = 0) -> bool:
    conn = _connect(db_path)
    try:
        return conn.execute(
            "UPDATE agent_run SET status=?, error=?, tokens_in=?, tokens_out=?,"
            " finished_at=? WHERE id=?",
            (status, (error or None), int(tokens_in), int(tokens_out), utcnow(), run_id)).rowcount == 1
    finally:
        conn.close()


def agent_tokens(db_path: Path | str, agent_id: str) -> int:
    """某 Agent 累计消耗的 token (跨 run, 用于独立预算判定)。"""
    conn = _connect(db_path)
    try:
        row = conn.execute(
            "SELECT COALESCE(SUM(tokens_in + tokens_out), 0) AS n FROM agent_run"
            " WHERE agent_id=?", (agent_id,)).fetchone()
        return int(row["n"] if row else 0)
    finally:
        conn.close()


def list_runs(db_path: Path | str, *, intent_id: str | None = None,
              limit: int = 100) -> list[dict]:
    conn = _connect(db_path)
    try:
        if intent_id:
            rows = conn.execute(
                "SELECT * FROM agent_run WHERE intent_id=? ORDER BY started_at DESC LIMIT ?",
                (intent_id, max(1, min(500, int(limit))))).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM agent_run ORDER BY started_at DESC LIMIT ?",
                (max(1, min(500, int(limit))),)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()
