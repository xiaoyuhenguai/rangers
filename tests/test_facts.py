"""结构化事实黑板: 去重 / 失效语义 / 关系边注入。

失效语义是这一层最容易被做错的地方 —— 直接删除过期事实会让 agent 把它当成
"从没测过"而重新当作有效前提使用。这些测试锁定"失效保留原因、重新确认即复活、
失效端点不参与关系渲染"三条契约。
"""
from __future__ import annotations

import pytest

from rangers.agent_chat.facts_tools import make_facts_tools
from rangers.core import facts as facts_mod
from rangers.core.capabilities import GROUPS, select_tools


def test_upsert_dedupes_and_reactivates(repo):
    first = facts_mod.upsert_fact(repo, "technology", "server", "nginx/1.24")
    assert first["created"] is True

    again = facts_mod.upsert_fact(repo, "technology", "server", "nginx/1.24")
    assert again["created"] is False
    assert again["id"] == first["id"]
    assert len(facts_mod.list_facts(repo, kind="technology")) == 1

    facts_mod.invalidate_fact(repo, first["id"], "服务已升级")
    assert facts_mod.list_facts(repo, kind="technology") == []

    revived = facts_mod.upsert_fact(repo, "technology", "server", "nginx/1.24")
    assert revived["reactivated"] is True
    assert revived["id"] == first["id"]
    assert len(facts_mod.list_facts(repo, kind="technology")) == 1


def test_invalidate_requires_reason_and_keeps_record(repo):
    fact = facts_mod.upsert_fact(repo, "credential", "user-a", "token-abc")
    with pytest.raises(ValueError):
        facts_mod.invalidate_fact(repo, fact["id"], "   ")

    result = facts_mod.invalidate_fact(repo, fact["id"], "会话已过期")
    assert result["status"] == "deprecated"

    rows = facts_mod.list_facts(repo, include_deprecated=True)
    assert [r["id"] for r in rows] == [fact["id"]]
    assert rows[0]["reason"] == "会话已过期"
    assert facts_mod.list_facts(repo) == []


def test_invalidate_by_key_covers_whole_premise(repo):
    a = facts_mod.upsert_fact(repo, "credential", "user-a", "token-1")
    b = facts_mod.upsert_fact(repo, "credential", "user-a", "token-2")
    other = facts_mod.upsert_fact(repo, "credential", "user-b", "token-3")

    result = facts_mod.invalidate_facts_by_key(repo, "credential", "user-a", "身份被禁用")
    assert sorted(result["invalidated"]) == sorted([a["id"], b["id"]])
    remaining = [f["id"] for f in facts_mod.list_facts(repo, kind="credential")]
    assert remaining == [other["id"]]


def test_unknown_fact_cannot_be_invalidated(repo):
    with pytest.raises(ValueError):
        facts_mod.invalidate_fact(repo, "fact-missing", "whatever")


def test_edges_unlink_and_relink(repo):
    src = facts_mod.upsert_fact(repo, "service", "web", "http://t/")
    dst = facts_mod.upsert_fact(repo, "host", "t", "10.0.0.1")
    assert facts_mod.link_facts(repo, src["id"], dst["id"], "runs_on") is True
    # 重复 link 幂等 (ON CONFLICT 更新), 不应产生第二条边
    assert facts_mod.link_facts(repo, src["id"], dst["id"], "runs_on") is False
    assert len(facts_mod.list_edges(repo)) == 1

    assert facts_mod.unlink_facts(repo, src["id"], dst["id"], "runs_on", "主机已迁移")["unlinked"] is True
    assert facts_mod.list_edges(repo) == []

    assert facts_mod.link_facts(repo, src["id"], dst["id"], "runs_on") is True
    assert len(facts_mod.list_edges(repo)) == 1


def test_context_block_injects_relations(repo):
    """关系只落库不注入 = 永远看不到结构, 这是本次修复的核心。"""
    web = facts_mod.upsert_fact(repo, "service", "web", "https://t/")
    host = facts_mod.upsert_fact(repo, "host", "t", "10.0.0.1")
    facts_mod.link_facts(repo, web["id"], host["id"], "runs_on")

    text = facts_mod.context_block(repo)
    assert "Known facts" in text
    assert "relations" in text
    assert "runs_on" in text
    assert "host:t=10.0.0.1" in text


def test_context_block_hides_relations_with_invalidated_endpoint(repo):
    web = facts_mod.upsert_fact(repo, "service", "web", "https://t/")
    host = facts_mod.upsert_fact(repo, "host", "t", "10.0.0.1")
    facts_mod.link_facts(repo, web["id"], host["id"], "runs_on")
    facts_mod.invalidate_fact(repo, host["id"], "主机已下线")

    text = facts_mod.context_block(repo)
    assert "runs_on" not in text
    assert "invalidated" in text
    assert "主机已下线" in text


def test_context_block_empty_without_facts(repo):
    assert facts_mod.context_block(repo) == ""


def test_summary_reports_deprecated_and_edges(repo):
    a = facts_mod.upsert_fact(repo, "host", "t", "10.0.0.1")
    b = facts_mod.upsert_fact(repo, "service", "web", "https://t/")
    facts_mod.link_facts(repo, b["id"], a["id"], "runs_on")
    facts_mod.invalidate_fact(repo, a["id"], "已下线")

    data = facts_mod.summary(repo)
    assert data["total"] == 1
    assert data["deprecated"] == 1
    assert data["edges"] == 1


def test_fact_graph_keeps_status_for_rendering(repo):
    fact = facts_mod.upsert_fact(repo, "host", "t", "10.0.0.1")
    facts_mod.invalidate_fact(repo, fact["id"], "已下线")
    graph = facts_mod.fact_graph(repo)
    assert graph["nodes"][0]["status"] == "deprecated"
    assert graph["nodes"][0]["reason"] == "已下线"


def test_invalidation_tools_are_exposed_and_selected(repo):
    tools = {t.name for t in make_facts_tools(repo)}
    assert {"fact_invalidate", "fact_unlink"} <= tools
    assert {"fact_invalidate", "fact_unlink"} <= GROUPS["facts"]

    from rangers.core.capabilities import profile_for
    selected = {t.name for t in select_tools(make_facts_tools(repo), profile_for("recon"))}
    assert {"fact_invalidate", "fact_unlink"} <= selected


def test_schema_exposes_status_columns(repo):
    fact_cols = {r[1] for r in repo.db.execute("PRAGMA table_info(project_fact)")}
    edge_cols = {r[1] for r in repo.db.execute("PRAGMA table_info(project_fact_edge)")}
    assert {"status", "reason"} <= fact_cols
    assert {"status", "reason"} <= edge_cols