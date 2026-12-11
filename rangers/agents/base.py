from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Callable

from rangers.config import RangersConfig
from rangers.core.state import StateRepo

if TYPE_CHECKING:
    from rangers.llm.budget import TokenBudget

TERMINAL_OUTCOME = {"done", "skipped"}


@dataclass
class Outcome:
    status: str  # done | skipped
    summary: str = ""
    detail: dict = field(default_factory=dict)


@dataclass
class RunContext:
    repo: StateRepo
    ws: Path
    cfg: RangersConfig
    task_id: str
    role: str
    llm: "LlmRunner | None" = None

    def event(self, kind: str, payload: dict | None = None) -> None:
        self.repo.add_event(kind, {"task": self.task_id, **(payload or {})})


class LlmRunner:
    """Wraps a chat model with budget accounting; failures surface as exceptions.

    cache: 可选的 SqliteCache — 相同 (role, model, temperature, system, user) 的
    纯文本生成直接复用, 省 token 与延迟; 缓存命中不产生预算消耗。
    """

    def __init__(self, model, budget: "TokenBudget | None", role: str, *,
                 cache=None, cache_ttl: float = 86400):
        self.model = model
        self.budget = budget
        self.role = role
        self.cache = cache
        self.cache_ttl = cache_ttl
        self.cache_hits = 0

    def _cache_key(self, system: str, user: str) -> str:
        from rangers.core.cache import digest
        return digest({
            "role": self.role,
            "model": getattr(self.model, "model_name", "") or "",
            "temperature": getattr(self.model, "temperature", None),
            "system": system,
            "user": user,
        })

    def invoke(self, system: str, user: str) -> str:
        from langchain_core.messages import HumanMessage, SystemMessage

        key = None
        if self.cache is not None:
            key = self._cache_key(system, user)
            hit = self.cache.get(key)
            if isinstance(hit, dict) and isinstance(hit.get("text"), str):
                self.cache_hits += 1
                return hit["text"]

        resp = self.model.invoke([SystemMessage(content=system), HumanMessage(content=user)])
        usage = getattr(resp, "usage_metadata", None) or {}
        tokens = int(usage.get("total_tokens") or 0)
        if tokens == 0:
            tokens = (len(system) + len(user) + len(resp.text or "")) // 3
        if self.budget is not None:
            self.budget.charge(self.role, tokens)
        text = resp.text or ""
        if key is not None and text:
            self.cache.put(key, {"text": text}, ttl=self.cache_ttl)
        return text


Executor = Callable[[RunContext], Outcome]
