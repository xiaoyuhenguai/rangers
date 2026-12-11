"""路线账本: 按"机理"管理攻击路线, 而不是按参数平铺。

ARTEX 的纪律里最值钱的一条是"深度优先于覆盖度, 保持 2-3 条机理不同的路线并存",
以及"走死要写清试过什么、卡在哪"。参数清单记不出这些, 所以单开一张表。
"""
from __future__ import annotations

import hashlib
import time

STATUSES = ("active", "blocked", "dead", "done")
VALUES = ("high", "medium", "low")


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def add(repo, mechanism: str, *, value: str = "medium", reachability: str = "",
        note: str = "") -> dict:
    mechanism = str(mechanism or "").strip()
    if not mechanism:
        return {"ok": False, "error": "mechanism 必填: 写清是什么机理 (如 SQLi 报错注入)"}
    value = str(value or "medium").lower()
    if value not in VALUES:
        value = "medium"
    route_id = "r-" + hashlib.sha1(mechanism.encode("utf-8")).hexdigest()[:8]
    now = _now()
    repo.db.execute(
        "INSERT INTO route(id,mechanism,value,reachability,status,note,created_at,updated_at)"
        " VALUES (?,?,?,?,'active',?,?,?)"
        " ON CONFLICT(id) DO UPDATE SET value=excluded.value,"
        " reachability=excluded.reachability, note=excluded.note, updated_at=excluded.updated_at",
        (route_id, mechanism[:200], value, str(reachability or "")[:300],
         str(note or "")[:300], now, now))
    repo.db.commit()
    repo.add_event("route.add", {"id": route_id, "mechanism": mechanism[:160], "value": value})
    return {"ok": True, "id": route_id, "mechanism": mechanism, "value": value}


def list_routes(repo, status: str | None = None) -> list[dict]:
    sql = "SELECT * FROM route"
    args: tuple = ()
    if status:
        sql += " WHERE status=?"
        args = (status,)
    sql += (" ORDER BY CASE value WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END,"
            " updated_at DESC")
    return [dict(row) for row in repo.db.execute(sql, args)]


def close(repo, route_id: str, reason: str, *, status: str = "dead") -> dict:
    """路线走死/被封: 必须写"试过什么、卡在哪"。"""
    if status not in STATUSES or status == "active":
        return {"ok": False, "error": f"status 只能是 {STATUSES} 里非 active 的值"}
    reason = str(reason or "").strip()
    if not reason:
        return {"ok": False, "error": "关闭路线必须写原因 (试过什么、卡在哪)"}
    cur = repo.db.execute(
        "UPDATE route SET status=?, block_reason=?, updated_at=? WHERE id=?",
        (status, reason[:300], _now(), route_id))
    repo.db.commit()
    if cur.rowcount == 0:
        return {"ok": False, "error": f"路线不存在: {route_id}"}
    repo.add_event("route.close", {"id": route_id, "status": status, "reason": reason[:200]})
    return {"ok": True, "id": route_id, "status": status}


def summary(repo) -> dict:
    counts = {row["status"]: row["n"] for row in
              repo.db.execute("SELECT status, COUNT(*) n FROM route GROUP BY status")}
    return {"total": sum(counts.values()), "by_status": counts,
            "active": counts.get("active", 0)}
