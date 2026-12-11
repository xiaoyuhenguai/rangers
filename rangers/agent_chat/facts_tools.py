"""事实黑板工具: 让 agent 边测边把"已知事实"落库, 并在开工前查已知事实避免重探。

与 workflow 工具组同构 (StructuredTool 列表)。事实是机读的 (kind/key/value + 关系边),
与自由文本 blackboard 互补: 后者放推理/假设, 这里放确认过的结构化结论。
"""
from __future__ import annotations

from langchain_core.tools import StructuredTool

from rangers.core import facts as facts_mod
from rangers.core.state import StateRepo


def make_facts_tools(repo: StateRepo) -> list[StructuredTool]:
    def fact_upsert(kind: str, key: str, value: str,
                    source: str = "", confidence: float = 0.5) -> dict:
        """Record one confirmed structured fact (deduplicated by kind/key/value).

        kind examples: asset/host/ip/port/service/technology/version/endpoint/param/
        credential/secret/subdomain/certificate/company/finding/limitation.
        Use this for things you have actually confirmed, not for hypotheses.
        Re-recording an invalidated fact reactivates it (the premise holds again).
        """
        return facts_mod.upsert_fact(repo, kind, key, value,
                                     source=source or None, confidence=confidence)

    def fact_invalidate(fact_id: str, reason: str) -> dict:
        """Mark a fact as no longer valid (kept with its reason, not deleted).

        Use when a recorded premise stops holding — expired session/token, changed
        technology, revoked credential. A concrete reason is required: without it the
        next turn cannot tell why the fact may not be reused. Re-verify before reuse.
        """
        return facts_mod.invalidate_fact(repo, fact_id, reason)

    def fact_link(src: str, dst: str, rel: str) -> dict:
        """Link two facts by id (from fact_upsert / fact_query) with a relation name."""
        return {"ok": facts_mod.link_facts(repo, src, dst, rel), "src": src, "dst": dst, "rel": rel}

    def fact_unlink(src: str, dst: str, rel: str, reason: str = "") -> dict:
        """Remove a relation between two facts (kept as invalidated, not deleted)."""
        return facts_mod.unlink_facts(repo, src, dst, rel, reason)

    def fact_query(kind: str = "", query: str = "", limit: int = 50) -> dict:
        """Query known facts before probing — do not re-discover what is already recorded."""
        return {"facts": facts_mod.list_facts(repo, kind=kind or None, query=query,
                                              limit=max(1, min(200, int(limit))))}

    def fact_summary() -> dict:
        """Counts per fact kind plus the most recent facts."""
        return facts_mod.summary(repo)

    return [StructuredTool.from_function(fn) for fn in
            (fact_upsert, fact_invalidate, fact_link, fact_unlink, fact_query, fact_summary)]