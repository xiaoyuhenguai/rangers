"""知识 frontmatter 四类索引 + 触发/退出契约 (§6.2 / §7.1 #3)。

覆盖: frontmatter 解析 / 正文剥离 / 技术栈·CWE·攻击链索引 / 投影注入 / 防御段剥离。
"""
from __future__ import annotations

import pytest

from rangers.core import knowledge as K

# 这些用例断言的是**真实语料**(行数/节数/索引)。开源版只带方法论, 没装私有知识时
# 自动跳过 —— 否则别人 clone 下来 CI 会红, 但这并不是代码问题。
pytestmark = pytest.mark.skipif(
    not K.source_exists("knowledge/01-sql-injection.md"),
    reason="私有知识未安装(开源版只有方法论): 语料完整性用例跳过")


SAMPLE_FM = """---
tech_stack: [web, php]
cwe_ids: [CWE-89]
chains_with: [lfi]
severity_boost:
  lfi: 可读文件
whenToUse: 参数进 SQL
preconditions: [有基线流量]
procedure: [引号探测]
stopConditions: [完全参数化]
---

# 标题

正文
"""


# ---- 解析 --------------------------------------------------------------------

def test_split_frontmatter_parses_meta_and_body():
    meta, body = K.split_frontmatter(SAMPLE_FM)
    assert meta["tech_stack"] == ["web", "php"]
    assert meta["severity_boost"]["lfi"] == "可读文件"
    assert body.lstrip("\n").startswith("# 标题")
    assert "tech_stack" not in body


def test_split_frontmatter_without_block_returns_original():
    meta, body = K.split_frontmatter("# 标题\n正文\n")
    assert meta == {} and body.startswith("# 标题")


def test_split_frontmatter_rejects_bad_yaml():
    with pytest.raises(ValueError, match="frontmatter"):
        K.split_frontmatter("---\nfoo: bar: baz\n---\n# x\n")


def test_read_text_strips_frontmatter_so_no_preamble_section():
    """frontmatter 是机读索引, 不该混进正文 —— 否则每篇凭空多一个 preamble 节。"""
    text = K._read_text("knowledge/11-idor.md")
    assert "tech_stack" not in text and "whenToUse" not in text
    sections = K.parse_sections(text)
    assert not any("tech_stack" in s.title for s in sections)
    assert all(s.start >= 1 for s in sections)


# ---- 索引 --------------------------------------------------------------------

def test_shipped_corpus_frontmatter_is_complete():
    """每篇登记语料都必须带完整 frontmatter (缺了 validate 会报出来)。"""
    assert K.validate_knowledge() == []


def test_corpus_sources_unions_role_and_mobile_maps():
    """两个来源表键有重叠, 语料集合必须是并集而不是被移动端覆盖。"""
    sources = set(K._corpus_sources())
    assert "knowledge/01-sql-injection.md" in sources     # injection-agent 主清单
    assert "knowledge/14-mobile-android.md" in sources    # 移动端追加
    assert len(sources) >= 40


def test_by_tech_stack_matches_language_across_docs():
    hits = {m.source for m in K.by_tech_stack("php")}
    assert "knowledge/01-sql-injection.md" in hits
    assert "knowledge/04-command-injection.md" in hits


def test_by_tech_stack_empty_needle_returns_nothing():
    assert K.by_tech_stack("") == []


def test_by_cwe_maps_identifier_to_doc_case_insensitively():
    assert [m.source for m in K.by_cwe("cwe-89")] == ["knowledge/01-sql-injection.md"]
    assert K.by_cwe("") == []


def test_chains_with_resolves_slugs_and_reasons():
    chains = K.chains_with("knowledge/01-sql-injection.md")
    by_slug = {c["slug"]: c for c in chains}
    assert by_slug["lfi"]["source"] == "knowledge/07-path-traversal.md"
    assert by_slug["lfi"]["reason"]
    assert by_slug["cmdi"]["source"] == "knowledge/04-command-injection.md"


def test_knowledge_hints_from_technologies_dedupes():
    hints = K.knowledge_hints([{"name": "PHP"}, {"name": "nginx"}])
    assert hints and any(h["source"] == "knowledge/01-sql-injection.md" for h in hints)
    first = hints[0]
    assert first["when_to_use"] and first["stop_conditions"]
    assert first["chains_with"] and first["chains_with"][0]["source"]
    sources = [h["source"] for h in hints]
    assert len(sources) == len(set(sources))


def test_knowledge_hints_empty_for_unknown_tech():
    assert K.knowledge_hints([{"name": "zzz-no-such-tech"}]) == []


# ---- 防御段剥离 (§7.1 #8) ----------------------------------------------------

def test_strip_defensive_sections_keeps_bypass_content():
    text = "## 1. 探测\nA\n\n## 2. 修复建议\nB\n\n## 3. 防御绕过\nC\n"
    out = K.strip_defensive_sections(text)
    assert "修复建议" not in out and "\nB" not in out
    assert "防御绕过" in out and "\nC" in out


def test_strip_defensive_sections_no_headings_returns_original():
    assert K.strip_defensive_sections("纯文本无标题") == "纯文本无标题"


def test_compact_read_drops_defensive_section():
    full = K.read_role_knowledge("injection-agent", "knowledge/15-prompt-injection.md", full=True)
    compact = K.read_role_knowledge("injection-agent", "knowledge/15-prompt-injection.md",
                                    full=True, compact=True)
    assert compact["compact"] is True
    assert len(compact["text"]) < len(full["text"])
    assert "防御视角" not in compact["text"]
    assert full["sha256"] == compact["sha256"]      # 摘要基于原文, 不受 compact 影响


# ---- 投影注入 ----------------------------------------------------------------

def test_projection_injects_knowledge_hints_by_technology(repo, workspace):
    from rangers.graph.projection import build_projection, render
    repo.create_run("http://t/")
    repo.add_surface_node("tech:t:php", "technology", attrs={"name": "PHP"})
    proj = build_projection(repo, workspace)
    assert proj["knowledge_hints"]
    assert any(h["source"] == "knowledge/01-sql-injection.md" for h in proj["knowledge_hints"])
    text = render(proj)
    assert "知识命中" in text and "PHP" in text