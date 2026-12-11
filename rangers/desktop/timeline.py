from __future__ import annotations

import json
import math
from pathlib import Path


def list_entries(repo, before="", limit=50):
    limit = max(1, min(limit, 100))
    args = []
    where = ""
    if before:
        try:
            at, stream, number = json.loads(before)
            at, stream, number = float(at), int(stream), int(number)
            if stream not in (0, 1) or not math.isfinite(at) or number < 0:
                raise ValueError()
        except (ValueError, TypeError):
            raise ValueError("Invalid timeline cursor") from None
        where = "WHERE (at,stream,number) < (?,?,?)"
        args = [at, stream, number]
    rows = repo.db.execute(f"""WITH entries AS (
        SELECT 0 AS stream,id AS number,kind,payload_json,
            COALESCE((julianday(created_at)-2440587.5)*86400,0) AS at FROM event
        UNION ALL
        SELECT 1,seq,kind,payload_json,created FROM session_event
        WHERE kind IN ('chat','job.state','turn.start','turn.end')
    ) SELECT * FROM entries {where} ORDER BY at DESC,stream DESC,number DESC LIMIT ?""", (*args, limit + 1)).fetchall()
    items = []
    for row in rows[:limit]:
        data = json.loads(row["payload_json"])
        kind = data.get("type", row["kind"]) if row["kind"] == "chat" else row["kind"]
        summary = data.get("content") or data.get("title") or data.get("label") or data.get("reason") or data.get("name") or data.get("stage") or ""
        items.append({"id": f'{row["stream"]}:{row["number"]}', "at": row["at"], "kind": kind,
                      "summary": str(summary)[:240], "state": data.get("state") or data.get("status")})
    last = rows[limit - 1] if len(rows) > limit else None
    return {"items": items, "next": json.dumps([last["at"], last["stream"], last["number"]]) if last else None}


def entry_detail(repo, identifier):
    try:
        source, number = identifier.split(":")
        number = int(number)
        table, column = {"0": ("event", "id"), "1": ("session_event", "seq")}[source]
    except (ValueError, KeyError):
        raise ValueError("Invalid timeline entry") from None
    row = repo.db.execute(f"SELECT kind,payload_json FROM {table} WHERE {column}=?", (number,)).fetchone()
    if row is None:
        return None
    if source == "1" and row["kind"] not in ("chat", "job.state", "turn.start", "turn.end"):
        return None
    payload = json.loads(row["payload_json"])
    # Job descriptors can contain inputs/credentials; the timeline shows execution state.
    payload.pop("descriptor", None)
    traffic, evidence = set(), set()
    def refs(value, key=""):
        if isinstance(value, dict):
            for k, v in value.items():
                refs(v, k)
        elif isinstance(value, list):
            for v in value:
                refs(v, key)
        elif isinstance(value, str):
            if key in ("traffic_id", "traffic_ids", "traffic", "tid"):
                traffic.add(value)
            if key in ("evidence_path", "screenshot", "screenshot_path", "image_path"):
                evidence.add(value)
    refs(payload)
    if payload.get("receipt"):
        receipt = repo.db.execute("SELECT evidence_path FROM browser_receipt WHERE id=?", (str(payload["receipt"]),)).fetchone()
        if receipt:
            evidence.add(receipt[0])
    if isinstance(payload.get("content"), str):
        try:
            refs(json.loads(payload["content"]))
        except ValueError:
            pass
    execution_id = payload.get("execution_id") or payload.get("tool_call_id")
    execution = None
    if execution_id:
        tool = repo.db.execute("SELECT * FROM tool_execution WHERE id=?", (execution_id,)).fetchone()
        if tool:
            execution = {"id": tool["id"], "name": tool["name"], "status": tool["status"],
                         "arguments": json.loads(tool["arguments_json"]),
                         "result": json.loads(tool["result_json"]) if tool["result_json"] else None}
            refs(execution)
            content = (execution.get("result") or {}).get("content")
            if isinstance(content, str):
                try:
                    refs(json.loads(content))
                except ValueError:
                    pass
    if row["kind"].startswith("http.") and payload.get("id"):
        traffic.add(str(payload["id"]))
    traffic = [tid for tid in sorted(traffic) if repo.db.execute("SELECT 1 FROM traffic WHERE id=?", (tid,)).fetchone()]
    return {"id": identifier, "kind": row["kind"], "payload": payload, "execution": execution,
            "traffic_ids": traffic[:30], "evidence_paths": sorted(evidence)[:20]}


def evidence_file(ws, value):
    root = Path(ws).resolve()
    path = (root / value).resolve()
    if not path.is_relative_to(root) or path == root:
        raise ValueError("Evidence must be inside the workspace")
    relative = path.relative_to(root)
    if relative.parts[0] not in ("evidence", "reports", "traffic", "screenshots"):
        raise ValueError("Not an evidence directory")
    if path.suffix.lower() not in (".png", ".jpg", ".jpeg", ".webp", ".gif", ".txt", ".json", ".md", ".raw"):
        raise ValueError("Unsupported evidence type")
    return path
