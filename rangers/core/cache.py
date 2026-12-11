"""跨运行复用的 SQLite 缓存: LLM 响应 / 幂等 HTTP 请求 / 外部工具清单。

参考 上游平台 的"高命中缓存"思路, 但落成可验证的最小实现:
- 单文件 SQLite (WAL), 每个线程独立连接, 不与他人抢锁;
- key 由调用方算好的 sha256 摘要, value 为 JSON;
- TTL 到期即失效; 支持按 namespace 整体失效;
- 命中/未命中/写入计数, 供 doctor 与事件流展示真实收益 (不吹"命中率")。
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path


def cache_path(db_path: Path | str) -> Path:
    """缓存库与状态库同目录, 独立文件 — 删缓存不影响证据链。"""
    path = Path(db_path)
    return path.with_name("rangers-cache.sqlite")


def digest(value) -> str:
    payload = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class SqliteCache:
    """namespace 隔离的 KV 缓存; 线程安全 (连接按线程惰性创建)。"""

    def __init__(self, path: Path | str, *, namespace: str = "default"):
        self.path = str(path)
        self.namespace = namespace
        self.hits = 0
        self.misses = 0
        self.puts = 0
        self._lock = threading.Lock()
        self._local = threading.local()
        with self._connect() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS cache_entry ("
                " namespace TEXT NOT NULL, key TEXT NOT NULL, value_json TEXT NOT NULL,"
                " created REAL NOT NULL, expires REAL NOT NULL,"
                " PRIMARY KEY(namespace, key))")

    def _connect(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.path, timeout=10)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.row_factory = sqlite3.Row
            self._local.conn = conn
        return conn

    def get(self, key: str):
        with self._lock:
            row = self._connect().execute(
                "SELECT value_json,expires FROM cache_entry WHERE namespace=? AND key=?",
                (self.namespace, key)).fetchone()
            if row is None or row["expires"] < time.time():
                if row is not None:
                    self._connect().execute(
                        "DELETE FROM cache_entry WHERE namespace=? AND key=?",
                        (self.namespace, key))
                    self._connect().commit()
                self.misses += 1
                return None
            self.hits += 1
        try:
            return json.loads(row["value_json"])
        except (TypeError, ValueError):
            return None

    def put(self, key: str, value, *, ttl: float = 3600) -> None:
        if ttl <= 0:
            return
        now = time.time()
        with self._lock:
            conn = self._connect()
            conn.execute(
                "INSERT OR REPLACE INTO cache_entry (namespace,key,value_json,created,expires)"
                " VALUES (?,?,?,?,?)",
                (self.namespace, key, json.dumps(value, ensure_ascii=False, default=str),
                 now, now + ttl))
            conn.commit()
            self.puts += 1

    def invalidate(self, namespace: str | None = None) -> int:
        with self._lock:
            conn = self._connect()
            cur = conn.execute("DELETE FROM cache_entry WHERE namespace=?",
                               (namespace or self.namespace,))
            conn.commit()
            return cur.rowcount

    def stats(self) -> dict:
        return {"namespace": self.namespace, "hits": self.hits,
                "misses": self.misses, "puts": self.puts}