from __future__ import annotations

import json
import sqlite3
import time
import hashlib
from contextlib import contextmanager
from contextvars import ContextVar

ACTIVE_TURN = ContextVar("rangers_turn", default=None)


class SessionLog:
    """Append-only events; each reader owns a cursor, never a consuming queue."""

    def __init__(self, path):
        self.path = str(path)

    @contextmanager
    def connection(self):
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    @staticmethod
    def insert(conn, kind, payload):
        run = conn.execute("SELECT id FROM run LIMIT 1").fetchone()
        payload = {"run_id": run[0] if run else None, "turn_id": ACTIVE_TURN.get(), **payload}
        cursor = conn.execute(
            "INSERT INTO session_event(kind,payload_json,created) VALUES (?,?,?)",
            (kind, json.dumps(payload, ensure_ascii=False, default=str), time.time()))
        return {**payload, "seq": cursor.lastrowid}

    def append(self, kind, payload):
        with self.connection() as conn:
            return self.insert(conn, kind, payload)

    @staticmethod
    def put_blob(conn, value):
        content = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        conn.execute("INSERT OR IGNORE INTO session_blob VALUES (?,?)", (digest, content))
        return digest

    def append_request(self, payload):
        payload = dict(payload)
        with self.connection() as conn:
            payload["message_refs"] = [self.put_blob(conn, m) for m in payload.pop("messages")]
            payload["tools_ref"] = self.put_blob(conn, payload.pop("tools"))
            return self.insert(conn, "model.request", payload)

    def remember(self, memory):
        with self.connection() as conn:
            ref = self.put_blob(conn, memory)
            previous = conn.execute("SELECT payload_json FROM session_event WHERE kind='context.memory' ORDER BY seq DESC LIMIT 1").fetchone()
            if not previous or json.loads(previous[0]).get("memory_ref") != ref:
                self.insert(conn, "context.memory", {"memory_ref": ref})
        return ref

    def read(self, after=0, *, kind=None, limit=500, chat_only=False):
        with self.connection() as conn:
            sql = "SELECT seq,payload_json FROM session_event WHERE seq>?"
            args = [after]
            if kind:
                sql += " AND kind=?"
                args.append(kind)
            if chat_only:
                sql += " AND kind IN ('chat','chat.stream')"
            rows = conn.execute(sql + " ORDER BY seq LIMIT ?", (*args, limit)).fetchall()
            result = [{**json.loads(row["payload_json"]), "seq": row["seq"]} for row in rows]
            refs = {ref for item in result for ref in item.get("message_refs", [])}
            refs.update(item["tools_ref"] for item in result if "tools_ref" in item)
            blobs = {ref: json.loads(conn.execute("SELECT content_json FROM session_blob WHERE hash=?", (ref,)).fetchone()[0]) for ref in refs}
            for item in result:
                if "message_refs" in item:
                    item["messages"] = [blobs[ref] for ref in item["message_refs"]]
                    item["tools"] = blobs[item["tools_ref"]]
        return result

    def latest(self):
        with self.connection() as conn:
            return conn.execute("SELECT COALESCE(MAX(seq),0) FROM session_event").fetchone()[0]

    def chat_snapshot(self, limit=2000):
        with self.connection() as conn:
            conn.execute("BEGIN")
            seq = conn.execute("SELECT COALESCE(MAX(seq),0) FROM session_event").fetchone()[0]
            rows = conn.execute(
                "SELECT seq,payload_json FROM session_event WHERE kind='chat' "
                "ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()
        return seq, [{**json.loads(r["payload_json"]), "seq": r["seq"]} for r in reversed(rows)]
