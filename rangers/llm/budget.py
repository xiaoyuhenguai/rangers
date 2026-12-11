from __future__ import annotations

import threading
import sqlite3
import json
import math
import time

from rangers.core.state import StateRepo

DEFAULT_ROLE_BUDGET = 400_000


def estimate_tokens(value) -> int:
    """保守估算 token 数 (不是厂商 tokenizer, 也不是计费口径)。

    系数按真实 DeepSeek usage 校准: 一次 45,679 tokens 的请求, 正文 157KB 里
    90% 是 ASCII (JSON 键、URL、工具结果), 旧公式 (ascii/3 + 中文×1.5) 估成
    70,342 —— 高估 54%, 直接导致压缩阈值提前触发、命中率被算低。
    ascii/4 ≈ 英文 4 字符/token, 中文 ×1.1 留一点余量 (实测约 1.0~1.1)。
    """
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    ascii_count = sum(ord(c) < 128 for c in text)
    return max(1, math.ceil(ascii_count / 4 + (len(text) - ascii_count) * 1.1))


class TokenBudget:
    """Per-role token accounting; usage recorded as workspace events."""

    def __init__(self, repo: StateRepo, limits: dict[str, int] | None = None):
        self.repo = repo
        self.limits = limits or {}
        self.spent: dict[str, int] = {}
        for row in repo.list_events(limit=1000000, kind="llm.usage"):
            data = json.loads(row["payload_json"])
            self.spent[data["role"]] = self.spent.get(data["role"], 0) + data["tokens"]
        self._lock = threading.Lock()
        self._window_started: float | None = None

    def begin_window(self) -> None:
        """Start a persisted budget window for one user turn."""
        with self._lock:
            self._window_started = time.time()

    def charge(self, role: str, tokens: int) -> None:
        with self._lock:
            self.spent[role] = self.spent.get(role, 0) + tokens
            total = self.spent[role]
        self.repo.add_event("llm.usage", {"role": role, "tokens": tokens, "total": total})

    def remaining(self, role: str) -> int:
        limit = self.limits.get(role, DEFAULT_ROLE_BUDGET)
        return max(0, limit - self.spent.get(role, 0))

    def exhausted(self, role: str) -> bool:
        return self.remaining(role) == 0

    def reserve(self, role: str, input_tokens: int, max_output: int, *, calls=50, tokens=100000, enforce=True,
                input_bytes=0, estimator="caller") -> str:
        from rangers.core.state import new_id
        amount = input_tokens + max_output
        if min(input_tokens, max_output) < 0:
            raise ValueError("Budget values must be nonnegative")
        execution_id = new_id("model")
        with sqlite3.connect(str(self.repo.db_path)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            query = ("SELECT COUNT(*),COALESCE(SUM(COALESCE(u.actual,u.reserved)),0) "
                     "FROM model_usage u LEFT JOIN model_usage_detail d ON d.id=u.id")
            params = ()
            if self._window_started is not None:
                query += " WHERE d.started >= ?"
                params = (self._window_started,)
            count, used = conn.execute(query, params).fetchone()
            if enforce and (count >= calls or used + amount > tokens):
                raise RuntimeError(f"Model budget exhausted: {count}/{calls} calls, {used}+{amount}/{tokens} tokens")
            conn.execute("INSERT INTO model_usage VALUES (?,?,?,NULL,'reserved')", (execution_id, role, amount))
            conn.execute("INSERT INTO model_usage_detail(id,input_bytes,estimated_input,estimated_output,estimator,started) VALUES (?,?,?,?,?,?)",
                         (execution_id, input_bytes, input_tokens, max_output, estimator, time.time()))
        return execution_id

    def settle(self, execution_id: str, actual: int | None, *, error: str | None = None, cancelled: bool = False):
        status = "cancelled" if cancelled else "complete" if actual is not None else "unknown"
        self.repo.db.execute("UPDATE model_usage SET actual=?,status=? WHERE id=?", (actual, status, execution_id))
        self.repo.db.execute("UPDATE model_usage_detail SET finished=?,error=? WHERE id=?", (time.time(), error, execution_id))
        self.repo.db.commit()

    def summary(self):
        row = self.repo.db.execute("SELECT COUNT(*) AS calls, COALESCE(SUM(actual),0) AS actual_tokens, "
            "COALESCE(SUM(CASE WHEN actual IS NULL THEN reserved ELSE 0 END),0) AS estimated_or_reserved_tokens, "
            "SUM(CASE WHEN actual IS NULL THEN 1 ELSE 0 END) AS unreported_calls FROM model_usage").fetchone()
        return dict(row)
