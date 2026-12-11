"""结构化知识规则 → 自动派生任务 (参考上游实现 的 matchKnowledgeRecord/generateKnowledgeTasks)。

覆盖要点: 匹配语义 (required/excluding/supporting × operator × 归一化)、版本区间、
去重挂接、以及两条自制纪律 (没有执行器的类不建 plan 项; 确定性模式不建任务)。
"""
from __future__ import annotations

import json

import pytest

from rangers.core import knowledge as K

# 结构化规则(knowledge-records/*.json)属私有知识, 开源版不含 → 自动跳过。
pytestmark = pytest.mark.skipif(
    not any(K.records_dir().glob("*.json")),
    reason="结构化规则未安装(开源版不含 knowledge-records)")

from rangers.core.state import StateRepo
from rangers.tools.payloadgen import mandatory_techniques


# ---- 规则载入 ----------------------------------------------------------------

def test_all_bundled_records_load():
    records = K.load_records()
    assert len(records) >= 40, f"结构化规则数量异常: {len(records)}"
    ids = {r["id"] for r in records}
    assert {"ssrf-url-param-oast", "jwt-token-alg-abuse", "lfi-path-params"} <= ids
    for record in records:
        assert record["schemaVersion"] == 1
        assert record["validation"]["role"] and record["validation"]["strategy"]
        assert record["_source"].startswith("knowledge-records/")


def test_broken_record_fails_loudly(tmp_path):
    (tmp_path / "bad.json").write_text(json.dumps({"id": "x", "title": "t"}), encoding="utf-8")
    with pytest.raises(ValueError, match="缺字段"):
        K.load_records(tmp_path)
    (tmp_path / "bad.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="解析失败"):
        K.load_records(tmp_path)
    (tmp_path / "bad.json").write_text(json.dumps(
        {"schemaVersion": 1, "id": "x", "title": "t", "signals": [], "validation": {}}),
        encoding="utf-8")
    with pytest.raises(ValueError, match="validation 缺"):
        K.load_records(tmp_path)


# ---- 匹配语义 (正例 + 噪音负例) ----------------------------------------------

def _record(**overrides) -> dict:
    record = {
        "schemaVersion": 1, "id": "demo", "title": "demo record",
        "signals": [{"kind": "parameter", "pattern": "url", "mode": "required", "weight": 40}],
        "validation": {"role": "injection-agent", "strategy": "oast", "risk": "P2"},
    }
    record.update(overrides)
    return record


def _node(node_id: str, kind: str, value: str) -> dict:
    attrs = {"name": value} if kind == "parameter" else {"path": value}
    if kind == "technology":
        attrs = {"name": value}
    return {"id": node_id, "kind": kind, "url": None,
            "attrs_json": json.dumps(attrs)}


def test_required_signal_missing_means_not_applicable():
    nodes = [_node("param:t:GET:/s:q", "parameter", "q")]
    assert K.match_record(_record(), nodes) is None


def test_required_signal_hit_and_supporting_scores():
    record = _record(signals=[
        {"kind": "parameter", "pattern": "url", "mode": "required", "weight": 40},
        {"kind": "parameter", "pattern": "callback", "mode": "supporting", "weight": 15},
        {"kind": "route", "pattern": "/proxy", "mode": "supporting", "weight": 15},
    ])
    nodes = [_node("param:t:GET:/s:url", "parameter", "url"),
             _node("param:t:GET:/s:callback", "parameter", "callback")]
    matched = K.match_record(record, nodes)
    assert matched is not None
    assert matched["score"] == 40 + 15         # /proxy 没命中, 不加分
    assert matched["matched_nodes"] == ["param:t:GET:/s:callback", "param:t:GET:/s:url"]
    assert matched["strategy"] == "oast" and matched["role"] == "injection-agent"


def test_excluding_signal_rejects_the_record():
    """excluding: 命中即排除 —— 例如"已启用了 CSRF token 的站点不适用"。"""
    record = _record(signals=[
        {"kind": "parameter", "pattern": "url", "mode": "required"},
        {"kind": "parameter", "pattern": "csrf token", "mode": "excluding"},
    ])
    nodes = [_node("param:t:GET:/s:url", "parameter", "url"),
             _node("param:t:GET:/s:csrf_token", "parameter", "csrf_token")]
    assert K.match_record(record, nodes) is None


def test_kind_must_match_node_type():
    """同名的 query 参数不能顶替 route 信号。"""
    record = _record(signals=[{"kind": "route", "pattern": "/admin", "mode": "required"}])
    assert K.match_record(record, [_node("param:t:GET:/s:admin", "parameter", "admin")]) is None
    assert K.match_record(record, [_node("route:t:GET:/admin", "route", "/admin")]) is not None


def test_normalization_and_operator():
    assert K.text_matches("Access_Token", "access token") is True      # 下划线/大小写归一
    assert K.text_matches("accessToken ", "ACCESSTOKEN") is True
    assert K.text_matches("/api/v1/users", "api", "prefix") is False   # prefix 从开头算
    assert K.text_matches("/api/v1", "/api", "prefix") is True
    assert K.text_matches("order", "order") is True
    assert K.text_matches("orders", "order", "equals") is False
    assert K.text_matches("anything", "") is False


def test_signal_without_any_node_hit_is_not_a_match():
    """全部是 supporting 且一条都没落到节点上 → 不算命中 (否则规则会满天飞)。"""
    record = _record(signals=[{"kind": "parameter", "pattern": "nonexistent",
                              "mode": "supporting"}])
    assert K.match_record(record, [_node("param:t:GET:/s:q", "parameter", "q")]) is None


# ---- 版本区间 ----------------------------------------------------------------

@pytest.mark.parametrize("observed,rng,expected", [
    ("1.18.0", ">=1.0,<2.0", True),
    ("2.1.0", ">=1.0,<2.0", False),
    ("1.0.0", "<1.0.0", False),
    ("16.1", ">=16", True),
    ("8.0.35", ">=8.0.30,<8.1", True),
])
def test_version_range(observed, rng, expected):
    assert K._version_in_range(observed, rng) is expected


def test_product_mismatch_rejects_record():
    record = _record(products=[{"name": "nginx", "versionRange": ">=9.0"}],
                     signals=[{"kind": "technology", "pattern": "nginx", "mode": "required"}])
    nodes = [_node("tech:nginx", "technology", "nginx")]
    # 没拿到版本 → unknown: 与 上游平台 同语义, **保留**该规则 (不确定不等于不适用)
    matched = K.match_record(record, nodes)
    assert matched is not None and matched["products"][0]["version_status"] == "unknown"
    # 明确落在区间外 → mismatch → 整条规则排除
    nodes[0]["attrs_json"] = json.dumps({"name": "nginx", "version": "1.18.0"})
    assert K.match_record(record, nodes) is None
    # 落在区间内 → 命中
    nodes[0]["attrs_json"] = json.dumps({"name": "nginx", "version": "9.2.0"})
    matched = K.match_record(record, nodes)
    assert matched is not None and matched["products"][0]["version_status"] == "matched"


# ---- 派生任务 (三条自制纪律) --------------------------------------------------

def _ws(tmp_path):
    ws = tmp_path / "ws"
    for sub in ("evidence", "reports", "traffic"):
        (ws / sub).mkdir(parents=True, exist_ok=True)
    return ws


def _repo(ws, task_type: str | None = None) -> StateRepo:
    repo = StateRepo(ws / "pentest-state.sqlite")
    repo.create_run("http://t/")
    if task_type:
        (ws / ".rangers-task.json").write_text(
            json.dumps({"type_id": task_type}), encoding="utf-8")
    return repo


def test_tasks_are_generated_with_objective_from_the_record(repo, workspace):
    repo.create_run("http://t/")
    repo.add_surface_node("param:t:GET:/s:file", "parameter", method="GET",
                          url="http://t/s", attrs={"name": "file", "in": "query"})
    result = K.generate_knowledge_tasks(repo, workspace)
    assert "knowledge-lfi-path-params" in result["created"]

    task = repo.get_task("knowledge-lfi-path-params")
    # 角色以类执行器为准 (lfi → file-agent), 而不是规则里写的 injection-agent
    assert task["role"] == "file-agent" and task["capability"] == "file"
    objective = task["summary"]
    assert "只读检查步骤" in objective and "证伪条件" in objective
    assert "knowledge-records/lfi-path-params.json" in objective
    # 有执行器的类 → 建 plan 项并挂接 (任务与计划项一致)
    item = repo.get_plan_item("param:t:GET:/s:file#lfi")
    assert item is not None
    assert json.loads(item["depth_json"]) == mandatory_techniques("lfi")
    links = [tuple(row) for row in repo.db.execute("SELECT * FROM task_plan_link").fetchall()]
    assert ("knowledge-lfi-path-params", "param:t:GET:/s:file#lfi") in links


def test_record_without_executor_creates_task_but_no_plan_item(repo, workspace):
    """SSRF 这类没有执行器: 建 plan 项=造永久缺口 (没人能领), 所以只建任务。"""
    repo.create_run("http://t/")
    repo.add_surface_node("param:t:GET:/s:url", "parameter", method="GET",
                          url="http://t/s", attrs={"name": "url", "in": "query"})
    result = K.generate_knowledge_tasks(repo, workspace)
    assert "knowledge-ssrf-url-param-oast" in result["created"]
    assert repo.get_task("knowledge-ssrf-url-param-oast")["role"] == "injection-agent"
    assert repo.get_plan_item("param:t:GET:/s:url#ssrf") is None
    assert repo.list_plan_items() == []


def test_existing_plan_item_is_reused_not_duplicated(repo, workspace):
    """同一 node×class 已经有 plan 项 (planner 建的) → 只挂接, 不建第二个。"""
    repo.create_run("http://t/")
    node_id = "param:t:GET:/s:file"
    repo.add_surface_node(node_id, "parameter", method="GET", url="http://t/s",
                          attrs={"name": "file", "in": "query"})
    repo.add_plan_item(f"{node_id}#lfi", node_id, "lfi", depth=["traversal"])
    result = K.generate_knowledge_tasks(repo, workspace)
    assert result["linked_to_existing_plan"] == ["knowledge-lfi-path-params"]
    items = [item["id"] for item in repo.list_plan_items()]
    assert items.count(f"{node_id}#lfi") == 1
    assert len(items) == 1
    # 深度用 planner 原来那份, 不被覆盖
    assert json.loads(repo.get_plan_item(f"{node_id}#lfi")["depth_json"]) == ["traversal"]


def test_deterministic_workspace_records_matches_without_tasks(tmp_path):
    """确定性执行器跑不了知识任务 → 不建任务 (建了会卡住流程闭合), 只留证据。"""
    ws = _ws(tmp_path)
    repo = _repo(ws, task_type="sweep")       # 非 pentest 类型 → executor=job (miniapp 已改为 agent)
    repo.add_surface_node("param:t:GET:/s:url", "parameter", method="GET",
                          url="http://t/s", attrs={"name": "url", "in": "query"})
    result = K.generate_knowledge_tasks(repo, ws)
    assert result["agent_mode"] is False
    assert result["created"] == [] and "ssrf-url-param-oast" in result["skipped_deterministic"]
    assert repo.get_task("knowledge-ssrf-url-param-oast") is None
    kinds = {row["kind"] for row in repo.list_events(limit=50)}
    assert "knowledge.match" in kinds          # 命中证据仍留档
    assert any(b["kind"] == "knowledge-match" for b in repo.list_blackboard())


def test_pentest_workspace_without_llm_does_not_create_tasks(repo, workspace):
    """pentest 工作区但这一轮没有 LLM (确定性跑法/没配 key) → 同样不建任务。

    这类任务会被**同类内置引擎**顺手跑掉, 摘要里却像真测过走私/SSRF 一样 —— 与其
    制造这种假象, 不如不建, 只留命中证据。`workspace_profile` 只看任务类型, 判不出
    运行模式, 所以由 planner 显式传 `llm_available`。
    """
    repo.create_run("http://t/")
    repo.add_surface_node("param:t:GET:/s:url", "parameter", method="GET",
                          url="http://t/s", attrs={"name": "url", "in": "query"})
    result = K.generate_knowledge_tasks(repo, workspace, llm_available=False)
    assert result["agent_mode"] is False and result["created"] == []
    assert repo.list_tasks() == []
    assert any(b["kind"] == "knowledge-match" for b in repo.list_blackboard())


def test_generation_is_idempotent(repo, workspace):
    repo.create_run("http://t/")
    repo.add_surface_node("param:t:GET:/s:file", "parameter", method="GET",
                          url="http://t/s", attrs={"name": "file", "in": "query"})
    first = K.generate_knowledge_tasks(repo, workspace)
    second = K.generate_knowledge_tasks(repo, workspace)
    assert first["created"] and second["created"] == []
    tasks = [t["id"] for t in repo.list_tasks() if t["id"].startswith("knowledge-")]
    assert len(tasks) == len(first["created"])


def test_match_records_sorted_by_score(repo):
    repo.create_run("http://t/")
    repo.add_surface_node("route:t:GET:/admin", "route", method="GET", url="http://t/admin",
                          attrs={"path": "/admin"})
    repo.add_surface_node("param:t:GET:/s:url", "parameter", method="GET", url="http://t/s",
                          attrs={"name": "url", "in": "query"})
    matches = K.match_records(repo)
    scores = [m["score"] for m in matches]
    assert scores == sorted(scores, reverse=True)
    assert {"auth-bypass-403-route", "ssrf-url-param-oast"} <= {m["id"] for m in matches}


def test_record_full_text_is_readable_through_knowledge_read():
    """任务目标里指到了规则文件 → 必须真读得到。"""
    body = K.read_role_knowledge("injection-agent", "knowledge-records/ssrf-url-param-oast.json",
                                 full=True)
    assert body["full"] is True and "CWE-918" in body["text"]
    with pytest.raises(ValueError, match="清单里没有"):
        K.read_role_knowledge("injection-agent", "knowledge/01-sql-injection.md.bak")
