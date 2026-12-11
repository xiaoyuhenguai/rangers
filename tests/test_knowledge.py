"""角色知识注入 (参考上游实现 的四件套): 清单 / 菜单 / 三级读取 / readiness 门禁。

这些测试同时是**语料完整性检查**: 映射里的每篇文件都必须真实存在, 少了就红 ——
知识注入最怕的不是读错, 而是"配了但文件不在"却没人发现。
"""
from __future__ import annotations

import hashlib
import re

import pytest

from rangers.agent_chat.workflow import make_workflow_tools
from rangers.config import RangersConfig
from rangers.core import dag, knowledge as K
from rangers.core.state import StateRepo

import json


# 这些用例断言的是**真实语料**(行数/节数/索引)。开源版只带方法论, 没装私有知识时
# 自动跳过 —— 否则别人 clone 下来 CI 会红, 但这并不是代码问题。
pytestmark = pytest.mark.skipif(
    not K.source_exists("knowledge/01-sql-injection.md"),
    reason="私有知识未安装(开源版只有方法论): 语料完整性用例跳过")


# ---- 1. 角色知识清单 ---------------------------------------------------------

def test_every_mapped_source_exists():
    missing = []
    for role, sources in {**K.ROLE_SOURCES, **K.MOBILE_ROLE_SOURCES}.items():
        for source in sources:
            try:
                K._source_path(source)
            except ValueError:
                missing.append(f"{role}: {source}")
    assert not missing, f"知识清单指向了不存在的文件: {missing}"


def test_mobile_platform_appends_android_knowledge():
    web = K.role_sources_for("surface-agent", "web")
    mobile = K.role_sources_for("surface-agent", "mobile")
    assert mobile == web + K.MOBILE_ROLE_SOURCES["surface-agent"]
    assert any("mobile-android" in s for s in mobile)
    assert not any("mobile-android" in s for s in web)


def test_role_outside_the_map_is_always_ready(repo):
    """report-agent 不主动测试 → 任何时候都算 ready, 不该被门禁拦住。"""
    assert K.role_sources_for("report-agent") == ()
    assert K.is_role_ready(repo, "report-agent") is True


# ---- 3. 节树 / 定位 / 相邻 ----------------------------------------------------

SAMPLE = """前言一句话

# 顶层标题

## 1.1 引号探测

正文 A

## 1.2 布尔盲注

正文 B

### 1.2.1 深层小节

正文 C

# 另一个顶层
"""


def test_parse_sections_ids_and_preamble():
    sections = K.parse_sections(SAMPLE)
    ids = [s.id for s in sections]
    assert ids[0] == "preamble"          # 文件开头的前言
    assert "1.1" in ids and "1.2" in ids and "1.2.1" in ids
    first = sections[0]
    assert first.start == 1 and first.end == sections[1].start
    for section in sections:
        assert section.start < section.end <= len(SAMPLE.split("\n")) + 1


def test_section_ids_are_unique_with_suffix():
    sections = K.parse_sections("## 同名\nA\n## 同名\nB\n")
    assert [s.id for s in sections] == ["sec", "sec-2"]


def test_find_section_prefers_deepest_title_match():
    """标题查询通常指子节, 不是它的父容器 (父节正文常常只有标题本身)。"""
    sections = K.parse_sections(SAMPLE)
    hit = K.find_section(sections, "1.2")
    assert hit is not None and hit.id == "1.2"
    deep = K.find_section(sections, "深层")
    assert deep is not None and deep.id == "1.2.1"


def test_find_section_by_id_and_missing():
    sections = K.parse_sections(SAMPLE)
    assert K.find_section(sections, "1.1").title == "1.1 引号探测"
    assert K.find_section(sections, "不存在的节") is None
    assert K.find_section(sections, "") is None


def test_related_sections_are_three_before_five_after():
    sections = K.parse_sections("\n".join(f"## s{i}" for i in range(20)))
    related = K.related_sections(sections, 10)
    assert [r["id"] for r in related] == ["s7", "s8", "s9", "s11", "s12", "s13", "s14", "s15"]
    assert len(K.related_sections(sections, 0)) == 5          # 开头没有"前 3"


# ---- 2/3. 索引 / 菜单 / 三级读取 ---------------------------------------------

def test_index_reports_lines_and_sections():
    entries = K.role_knowledge_index("injection-agent")
    assert len(entries) == len(K.ROLE_SOURCES["injection-agent"])
    by_source = {e["source"]: e for e in entries}
    sql = by_source["knowledge/01-sql-injection.md"]
    assert sql["lines"] > 1000 and sql["sections"] > 50
    assert sql["title"] and not sql["missing"]


def test_menu_lists_documents_with_read_hint():
    menu = K.knowledge_menu("injection-agent")
    assert "knowledge/01-sql-injection.md" in menu
    assert "knowledge_read" in menu          # 必须告诉模型怎么读
    assert "勿一次全量" in menu


def test_read_three_levels(repo, workspace):
    index = K.read_role_knowledge("injection-agent")
    assert index["level"] == "index" and index["entries"]

    tree = K.read_role_knowledge("injection-agent", "knowledge/01-sql-injection.md")
    assert tree["level"] == "tree" and tree["sections"]
    section = tree["sections"][0]
    assert set(section) == {"id", "title", "level", "lines"}

    body = K.read_role_knowledge("injection-agent", "knowledge/01-sql-injection.md",
                                 section["id"])
    assert body["level"] == "body" and body["section"]["id"] == section["id"]
    assert body["text"].strip()
    assert body["related"]                      # 相邻节菜单

    full = K.read_role_knowledge("injection-agent", "knowledge/01-sql-injection.md", full=True)
    assert full["full"] is True and full["lines"] == tree["lines"]
    assert full["sha256"] == hashlib.sha256(full["text"].encode("utf-8")).hexdigest()


def test_read_body_matches_reported_line_range():
    tree = K.read_role_knowledge("injection-agent", "knowledge/02-xss.md")
    for section in tree["sections"][:5]:
        body = K.read_role_knowledge("injection-agent", "knowledge/02-xss.md", section["id"])
        expected_lines = section["lines"][1] - section["lines"][0] + 1
        assert len(body["text"].split("\n")) == expected_lines


@pytest.mark.parametrize("kwargs", [
    {"section": "1.1"},                                   # 没有 source 就读节
    {"source": "knowledge/01-sql-injection.md", "section": "1.1", "full": True},
])
def test_read_rejects_contradictory_input(kwargs):
    with pytest.raises(ValueError):
        K.read_role_knowledge("injection-agent", **kwargs)


def test_read_rejects_source_outside_role_list():
    with pytest.raises(ValueError, match="清单里没有"):
        K.read_role_knowledge("auth-agent", "knowledge/01-sql-injection.md")


def test_read_rejects_unknown_section():
    with pytest.raises(ValueError, match="找不到小节"):
        K.read_role_knowledge("injection-agent", "knowledge/01-sql-injection.md", "绝不存在")


def test_read_rejects_unknown_role():
    with pytest.raises(ValueError, match="没有配置知识来源"):
        K.read_role_knowledge("report-agent", None)


# ---- 4. readiness 门禁 -------------------------------------------------------

def test_prepare_records_sha256_and_is_idempotent(repo):
    result = K.prepare_role_knowledge(repo, "auth-agent")
    assert result["result"] == "ready"
    rows = repo.knowledge_readiness(role="auth-agent")
    assert len(rows) == len(K.ROLE_SOURCES["auth-agent"])
    assert all(re.fullmatch(r"[0-9a-f]{64}", row["sha256"]) for row in rows)
    assert any(row["role"] == "auth-agent" for row in repo.knowledge_checks())

    K.prepare_role_knowledge(repo, "auth-agent")           # 再跑一次不产生重复
    assert len(repo.knowledge_readiness(role="auth-agent")) == len(rows)


def test_missing_source_fails_loudly(repo, monkeypatch):
    """语料漂移必须立刻报错, 而不是"少读一篇"悄悄放过。"""
    monkeypatch.setitem(K.ROLE_SOURCES, "fake-agent", ("knowledge/99-not-here.md",))
    with pytest.raises(ValueError, match="知识文件不存在"):
        K.prepare_role_knowledge(repo, "fake-agent")


def test_readiness_report_lists_missing_documents(repo):
    report = K.readiness_report(repo, "injection-agent")
    entry = report["roles"][0]
    assert entry["ready"] is False
    assert entry["missing"] == list(K.ROLE_SOURCES["injection-agent"])
    K.prepare_role_knowledge(repo, "injection-agent")
    entry = K.readiness_report(repo, "injection-agent")["roles"][0]
    assert entry["ready"] is True and entry["missing"] == []


def test_context_role_follows_the_next_task(repo):
    repo.seed_stage_tasks(dag.TASK_SPECS)
    assert K.current_role(repo) == "surface-agent"         # 第一阶段第一个任务的角色
    repo.claim_task("surface-001", "surface-agent")
    assert K.current_role(repo) == "surface-agent"


# ---- 门禁接线: task_next 必须拦 -------------------------------------------------

def _domain_ready(repo, workspace):
    """把流程推到 domain 入口 (基线流量 + recon-summary + plan-001 完成且有 plan 项)。"""
    repo.create_run("http://t/")
    repo.add_scope_origin("http", "t", 80)
    repo.seed_stage_tasks(dag.TASK_SPECS)
    repo.record_traffic(method="GET", url="http://t/s?q=1", host="t", path="/s",
                        status=200, trusted=1)
    (workspace / "reports").mkdir(parents=True, exist_ok=True)
    (workspace / "reports" / "recon-summary.md").write_text("# recon\n", encoding="utf-8")
    repo.add_surface_node("param:t:GET:/s:q", "parameter", method="GET", url="http://t/s",
                          attrs={"name": "q", "in": "query"})
    repo.add_plan_item("param:t:GET:/s:q#sqli", "param:t:GET:/s:q", "sqli", depth=["quote"])
    for task_id in ("surface-001", "cve-001", "recon-002", "plan-001"):
        repo.complete_task(task_id, "done", "fixture")
    repo.add_plan_item("param:t:GET:/s:q#xss", "param:t:GET:/s:q", "xss", depth=["reflected"])


def test_task_next_blocks_until_role_knowledge_prepared(repo, workspace):
    _domain_ready(repo, workspace)
    tools = {t.name: t for t in make_workflow_tools(repo, workspace, RangersConfig())}

    blocked = json.loads(tools["task_next"].invoke({}))
    assert blocked.get("blocked") is True
    assert blocked["role"] == "auth-agent"          # 低危先跑: domain 第一件是 auth
    assert "knowledge_prepare" in blocked["hint"]
    assert repo.get_task("auth-001")["status"] == "pending"         # 没被放行

    K.prepare_role_knowledge(repo, "auth-agent")
    handed = json.loads(tools["task_next"].invoke({}))
    assert handed["task_id"] == "auth-001" and handed["status"] == "claimed"


def test_current_role_ignores_stale_claim_from_later_stage(repo, workspace):
    """后续阶段残留的 claimed 不能覆盖当前阶段的任务角色。

    真实事故: domain 的 retest 被 reopen 回到前面, 而 completeness-001 仍是
    claimed。current_role 旧实现优先返回"任意阶段已认领任务的角色" →
    task_next 要 auth-agent 的知识, knowledge_prepare() 却只加载
    completeness-agent 的 2 篇, 三次调用都一样, 任务被永久拦在知识门禁外。
    """
    _domain_ready(repo, workspace)
    repo.claim_task("completeness-001", "chat-agent")
    assert dag.current_stage(repo) == "domain"                 # 当前阶段仍是 domain
    assert dag.next_task(repo)["id"] == "auth-001"             # 手上这件活没变
    assert K.current_role(repo) == "auth-agent"                # 知识跟着这件活走


def test_knowledge_prepare_accepts_explicit_role(repo, workspace):
    """门禁让准备哪个角色, 就能直接准备哪个角色 (而不是反复空调用)。"""
    from rangers.agent_chat.research_tools import make_research_tools
    _domain_ready(repo, workspace)
    repo.claim_task("completeness-001", "chat-agent")
    tools = {t.name: t for t in make_research_tools(repo, workspace, RangersConfig())}
    out = tools["knowledge_prepare"].invoke({"role": "auth-agent"})
    assert out["role"] == "auth-agent" and out["result"] == "ready"
    assert K.is_role_ready(repo, "auth-agent")


def test_task_next_hint_names_the_role_to_prepare(repo, workspace):
    """被知识门禁拦住时, hint 里必须写出具体角色 —— 否则模型只会空调用。"""
    _domain_ready(repo, workspace)
    tools = {t.name: t for t in make_workflow_tools(repo, workspace, RangersConfig())}
    blocked = json.loads(tools["task_next"].invoke({}))
    assert blocked.get("blocked") is True
    assert "knowledge_prepare(role='auth-agent')" in blocked["hint"]


def test_flow_status_surfaces_role_knowledge_gate(repo, workspace):
    _domain_ready(repo, workspace)
    tools = {t.name: t for t in make_workflow_tools(repo, workspace, RangersConfig())}
    status = json.loads(tools["flow_status"].invoke({}))
    assert "未准备" in status["gates"]["role_knowledge"]
    K.prepare_role_knowledge(repo, "auth-agent")
    status = json.loads(tools["flow_status"].invoke({}))
    assert status["gates"]["role_knowledge"] is None


def test_projection_carries_the_knowledge_menu(repo, workspace):
    """菜单必须每轮都在投影里 —— 模型看得见"能读什么"才会去读。"""
    from rangers.graph.projection import build_projection, render
    repo.create_run("http://t/")
    repo.seed_stage_tasks(dag.TASK_SPECS)
    proj = build_projection(repo, workspace)
    assert proj["knowledge"]["role"] == "surface-agent"
    assert proj["knowledge"]["documents"]
    text = render(proj)
    assert "可用知识" in text and "knowledge/../" not in text
    assert "surface-agent" in text
