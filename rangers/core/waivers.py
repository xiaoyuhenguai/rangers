"""用户豁免: 跳过任务 / 跳过阶段。Agent 无权自行跳过, 只能"申请"; 用户批准后才生效。

设计要点:
- 跳过必须留痕 (谁、什么时候、为什么), 报告与复核能查;
- Agent 只能创建 pending 申请, 不能替用户批准 —— 这是它被门禁拒绝时的正确出口;
- 批准后任务直接进入终态 skipped, 不影响已完成任务, 也不伪造 done。
"""
from __future__ import annotations

import json
import time

from rangers.core.state import new_id, utcnow


def ensure_tables(repo) -> None:
    repo.db.executescript("""
        CREATE TABLE IF NOT EXISTS task_waiver (
            task_id TEXT PRIMARY KEY,
            actor TEXT,
            reason TEXT,
            created_at TEXT
        );
        CREATE TABLE IF NOT EXISTS skip_request (
            id TEXT PRIMARY KEY,
            task_id TEXT,
            reason TEXT,
            status TEXT,
            created_at REAL,
            decided_at REAL,
            decided_by TEXT
        );
        -- 批量免测申请: Agent 只能"提", 用户在界面上点批准才生效 (逐条写 user_waiver)
        CREATE TABLE IF NOT EXISTS waiver_request (
            id TEXT PRIMARY KEY,
            vuln_class TEXT,
            item_ids TEXT,
            reason TEXT,
            evidence TEXT,
            status TEXT,
            requested_by TEXT,
            created_at REAL,
            decided_at REAL,
            decided_by TEXT
        );
    """)
    repo.db.commit()


def skip_task(repo, task_id: str, reason: str, *, actor: str = "user") -> dict:
    """用户批准后真正跳过: 任务置 skipped + 留痕。"""
    ensure_tables(repo)
    task = repo.get_task(task_id)
    if task is None:
        return {"ok": False, "error": f"任务不存在: {task_id}"}
    if task["status"] in ("done", "skipped"):
        return {"ok": False, "error": f"任务已是终态: {task['status']}"}
    reason = str(reason or "").strip()[:300]
    if not reason:
        return {"ok": False, "error": "必须填写跳过理由 (会写进审计记录)"}
    repo.db.execute("INSERT INTO task_waiver(task_id,actor,reason,created_at) VALUES (?,?,?,?) "
                    "ON CONFLICT(task_id) DO UPDATE SET actor=excluded.actor, "
                    "reason=excluded.reason, created_at=excluded.created_at",
                    (task_id, actor, reason, utcnow()))
    repo.db.execute("UPDATE task SET status='skipped', summary=?, updated_at=? WHERE id=?",
                    (f"用户豁免跳过: {reason}", utcnow(), task_id))
    repo.db.commit()
    repo.add_event("task.waived", {"task": task_id, "actor": actor, "reason": reason})
    return {"ok": True, "task_id": task_id, "status": "skipped", "reason": reason}


def request_skip(repo, task_id: str, reason: str) -> dict:
    """Agent 发起跳过申请: 只创建 pending, 等用户在界面批准。"""
    ensure_tables(repo)
    task = repo.get_task(task_id)
    if task is None:
        return {"ok": False, "error": f"任务不存在: {task_id}"}
    if task["status"] in ("done", "skipped"):
        return {"ok": False, "error": f"任务已是终态: {task['status']}"}
    existing = repo.db.execute("SELECT * FROM skip_request WHERE task_id=? AND status='pending'",
                               (task_id,)).fetchone()
    if existing:
        return {"ok": True, "request_id": existing["id"], "status": "pending",
                "reused": True}
    request_id = new_id("skip")
    repo.db.execute("INSERT INTO skip_request(id,task_id,reason,status,created_at) "
                    "VALUES (?,?,?,'pending',?)", (request_id, task_id, str(reason)[:300], time.time()))
    repo.db.commit()
    repo.add_event("task.skip_requested", {"request": request_id, "task": task_id,
                                           "reason": str(reason)[:300]})
    return {"ok": True, "request_id": request_id, "status": "pending"}


def decide_skip(repo, request_id: str, allow: bool, *, actor: str = "user") -> dict:
    ensure_tables(repo)
    row = repo.db.execute("SELECT * FROM skip_request WHERE id=?", (request_id,)).fetchone()
    if row is None:
        return {"ok": False, "error": "申请不存在"}
    if row["status"] != "pending":
        return {"ok": False, "error": f"申请已处理: {row['status']}"}
    repo.db.execute("UPDATE skip_request SET status=?, decided_at=?, decided_by=? WHERE id=?",
                    ("allowed" if allow else "denied", time.time(), actor, request_id))
    repo.db.commit()
    if not allow:
        repo.add_event("task.skip_denied", {"request": request_id, "task": row["task_id"]})
        return {"ok": True, "status": "denied"}
    result = skip_task(repo, row["task_id"], row["reason"] or "用户批准跳过", actor=actor)
    return {**result, "status": "allowed"}


def pending_requests(repo) -> list[dict]:
    ensure_tables(repo)
    return [dict(r) for r in repo.db.execute(
        "SELECT * FROM skip_request WHERE status='pending' ORDER BY created_at")]


# ---- 批量免测申请 (按漏洞类) ----------------------------------------------
#
# 和"跳过任务"是同一套纪律: Agent 只能说"我建议这批别测了, 理由和证据在这",
# 真正生效必须用户在卡片上点批准 —— 不能自己投票把自己免了。

WAIVER_RETRY_HOURS = 6
_MAX_ITEMS_PER_REQUEST = 500


def eligible_items(repo, vuln_class: str) -> list[str]:
    return [row["id"] for row in repo.db.execute(
        "SELECT id FROM plan_item WHERE status='pending' AND vuln_class=?"
        " ORDER BY id LIMIT ?", (vuln_class, _MAX_ITEMS_PER_REQUEST))]


def waiver_evidence(repo, vuln_class: str, items: list[str]) -> dict:
    """给"为什么测不了"准备可核查的摘要 —— 卡片上要让人一眼判断该不该批。"""
    blocked = repo.db.execute(
        "SELECT COUNT(*) FROM task WHERE stage='domain' AND status='blocked'"
        " AND id LIKE ?", (f"%#{vuln_class}",)).fetchone()[0]
    results = {row["result"]: row["n"] for row in repo.db.execute(
        "SELECT result, COUNT(*) AS n FROM test_ledger WHERE vuln_class=?"
        " GROUP BY result", (vuln_class,))}
    confirmed = repo.db.execute(
        "SELECT COUNT(*) FROM finding WHERE vuln_class=? AND status IN ('confirmed','reproduced')",
        (vuln_class,)).fetchone()[0]
    refusals = []
    for row in repo.db.execute(
            "SELECT payload_json FROM event WHERE kind='domain.request-error'"
            " ORDER BY rowid DESC LIMIT 5"):
        try:
            err = str(json.loads(row["payload_json"]).get("error") or "")
        except (TypeError, ValueError):
            continue
        if err and err not in refusals:
            refusals.append(err[:160])
    samples = []
    for item_id in items[:3]:
        row = repo.get_plan_item(item_id)
        if row is not None:
            samples.append(row["node_id"])
    return {"items": len(items), "blocked_tasks": blocked,
            "ledger": results, "confirmed_findings": confirmed,
            "refusals": refusals[:3], "sample_nodes": samples}


def request_waiver(repo, vuln_class: str, reason: str, *,
                   requested_by: str = "agent", items: list[str] | None = None) -> dict:
    """创建/复用一条批量免测申请 (pending)。Agent 只能调这个, 不能批准。"""
    ensure_tables(repo)
    vuln_class = str(vuln_class or "").strip()
    reason = str(reason or "").strip()
    if not vuln_class or not reason:
        return {"ok": False, "error": "vuln_class 与 reason 都必须填写 (会写进审计记录)"}
    items = items or eligible_items(repo, vuln_class)
    if not items:
        return {"ok": False, "error": f"没有待测的 {vuln_class} 项 — 不需要申请"}
    existing = repo.db.execute(
        "SELECT * FROM waiver_request WHERE vuln_class=? AND status='pending'",
        (vuln_class,)).fetchone()
    if existing:
        return {"ok": True, "request_id": existing["id"], "status": "pending", "reused": True,
                "count": len(json.loads(existing["item_ids"])),
                "evidence": json.loads(existing["evidence"] or "{}")}
    denied = repo.db.execute(
        "SELECT decided_at FROM waiver_request WHERE vuln_class=? AND status='denied'"
        " ORDER BY decided_at DESC LIMIT 1", (vuln_class,)).fetchone()
    if denied and (time.time() - float(denied["decided_at"] or 0)) < WAIVER_RETRY_HOURS * 3600:
        return {"ok": False, "status": "denied_recent",
                "error": (f"用户 {WAIVER_RETRY_HOURS} 小时内已经拒绝过 {vuln_class} 的免测申请 — "
                          "继续测试或换更硬的证据再提, 不要反复弹卡片")}
    evidence = waiver_evidence(repo, vuln_class, items)
    request_id = new_id("waive")
    repo.db.execute(
        "INSERT INTO waiver_request(id,vuln_class,item_ids,reason,evidence,status,"
        "requested_by,created_at) VALUES (?,?,?,?,?,'pending',?,?)",
        (request_id, vuln_class, json.dumps(items), reason[:300],
         json.dumps(evidence, ensure_ascii=False), requested_by, time.time()))
    repo.db.commit()
    repo.add_event("waiver.requested", {"request": request_id, "class": vuln_class,
                                        "items": len(items), "reason": reason[:200],
                                        "requested_by": requested_by})
    return {"ok": True, "request_id": request_id, "status": "pending",
            "count": len(items), "evidence": evidence}


def decide_waiver(repo, request_id: str, allow: bool, *, actor: str = "user") -> dict:
    """用户批准/拒绝; 批准后逐条写 user_waiver (复测任务随之收口)。"""
    ensure_tables(repo)
    row = repo.db.execute("SELECT * FROM waiver_request WHERE id=?", (request_id,)).fetchone()
    if row is None:
        return {"ok": False, "error": "申请不存在"}
    if row["status"] != "pending":
        return {"ok": False, "error": f"申请已处理: {row['status']}"}
    repo.db.execute("UPDATE waiver_request SET status=?, decided_at=?, decided_by=? WHERE id=?",
                    ("allowed" if allow else "denied", time.time(), actor, request_id))
    repo.db.commit()
    if not allow:
        repo.add_event("waiver.denied", {"request": request_id, "class": row["vuln_class"],
                                         "actor": actor})
        return {"ok": True, "status": "denied", "vuln_class": row["vuln_class"]}
    items = json.loads(row["item_ids"] or "[]")
    done = 0
    for item_id in items:
        if repo.waive_plan_item(item_id, actor=actor, reason=row["reason"] or "用户批准免测",
                                action_id=request_id):
            done += 1
    repo.add_event("waiver.allowed", {"request": request_id, "class": row["vuln_class"],
                                      "items": done, "actor": actor})
    return {"ok": True, "status": "allowed", "items": done, "vuln_class": row["vuln_class"]}


def pending_waivers(repo) -> list[dict]:
    ensure_tables(repo)
    out = []
    for row in repo.db.execute(
            "SELECT * FROM waiver_request WHERE status='pending' ORDER BY created_at"):
        item = dict(row)
        item["count"] = len(json.loads(item.get("item_ids") or "[]"))
        try:
            item["evidence"] = json.loads(item.get("evidence") or "{}")
        except (TypeError, ValueError):
            item["evidence"] = {}
        out.append(item)
    return out
