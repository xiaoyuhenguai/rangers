from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time

from rangers.core.jobs import check_job_cancelled


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


class StageCache:
    """Reuse only explicitly requested, complete, unexpired, hash-verified results."""

    def __init__(self, path, signature, *, resume=False):
        self.path = str(path)
        self.signature = digest(signature)
        self.resume = resume
        self.reused = 0
        self.lock = threading.Lock()
        with sqlite3.connect(self.path) as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS result (key TEXT PRIMARY KEY, stage TEXT NOT NULL, content TEXT NOT NULL, hash TEXT NOT NULL, created REAL NOT NULL)")

    def call(self, stage, inputs, work, *, ttl=3600, valid=lambda value: True):
        check_job_cancelled()
        key = digest([self.signature, stage, inputs])
        with self.lock, sqlite3.connect(self.path, timeout=10) as conn:
            row = conn.execute("SELECT content,hash,created FROM result WHERE key=?", (key,)).fetchone() if self.resume else None
        if row and 0 <= time.time() - row[2] <= ttl:
            try:
                value = json.loads(row[0])
                if digest(value) == row[1] and valid(value):
                    with self.lock:
                        self.reused += 1
                    return value
            except (ValueError, TypeError, KeyError):
                pass
        value = work()
        check_job_cancelled()
        with self.lock, sqlite3.connect(self.path, timeout=10) as conn:
            if valid(value):
                conn.execute("INSERT OR REPLACE INTO result VALUES (?,?,?,?,?)",
                             (key, stage, json.dumps(value, ensure_ascii=False), digest(value), time.time()))
            else:
                conn.execute("DELETE FROM result WHERE key=?", (key,))
        return value
