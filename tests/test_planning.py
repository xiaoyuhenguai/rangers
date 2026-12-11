"""决策规划: plan_add 建任务/重开下游、查重、未覆盖候选。"""
from __future__ import annotations

import pytest
from langchain_core.language_models.chat_models import BaseChatModel, ChatResult
from langchain_core.outputs import ChatGeneration
from pydantic import Field

from rangers.agent_chat.planning_tools import make_planning_tools
from rangers.core import dag, planning
from rangers.core.paths import DB_NAME
from rangers.core.state import StateRepo

ROUTE = "route:t:GET:/search"


@pytest.fixture()
def repo_ws(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    repo = StateRepo(ws / DB_NAME)
    repo.create_run("http://t.example.com")
    repo.add_scope_origin("http", "t.example.com", 80)
    repo.seed_stage_tasks(dag.TASK_SPECS)
    repo.add_surface_node(ROUTE, "route", method="GET", url="http://t.example.com/search")
    yield repo, ws
    repo.close()


def test_add_plan_creates_domain_task_and_reopens_downstream(repo_ws):
    repo, _ = repo_ws
    for task_id in ("completeness-001", "verification-001", "correlation-001",
                    "freeattack-001", "report-001"):
        repo.complete_task(task_id, "done", "fixture")
    tools = {t.name: t for t in make_planning_tools(repo)}

    out = tools["plan_add"].invoke({"node_id": ROUTE, "vuln_class": "sqli"})
    assert out["ok"] is True and out["duplicate"] is False
    item = repo.get_plan_item(f"{ROUTE}#sqli")
    assert item is not None and item["node_id"] == ROUTE
    task = repo.get_task(f"plan-test-{ROUTE}#sqli")
    assert task is not None and task["stage"] == "domain"
    assert repo.get_task("completeness-001")["status"] == "reopened"

    again = tools["plan_add"].invoke({"node_id": ROUTE, "vuln_class": "sqli"})
    assert again["ok"] is True and again["duplicate"] is True
    assert len(repo.list_plan_items()) == 1


def test_plan_add_rejects_missing_node_and_unknown_class(repo_ws):
    repo, _ = repo_ws
    tools = {t.name: t for t in make_planning_tools(repo)}
    missing = tools["plan_add"].invoke({"node_id": "route:nope", "vuln_class": "sqli"})
    assert "error" in missing
    unknown = tools["plan_add"].invoke({"node_id": ROUTE, "vuln_class": "made-up"})
    assert unknown.get("blocked") is True


def test_plan_context_lists_untested_candidates(repo_ws):
    repo, _ = repo_ws
    repo.add_surface_node("param:t:GET:/search:q", "parameter", method="GET",
                          url="http://t.example.com/search",
                          attrs={"name": "q", "in": "query"})
    ctx = planning.plan_context(repo)
    candidates = {(c["node_id"], c["vuln_class"]) for c in ctx["untested_candidates"]}
    assert (ROUTE, "auth") in candidates
    assert ("param:t:GET:/search:q", "sqli") in candidates
    assert ctx["stage"] == "surface" and ctx["plan_total"] == 0

    planning.add_plan(repo, ROUTE, "sqli")
    ctx2 = planning.plan_context(repo)
    candidates2 = {(c["node_id"], c["vuln_class"]) for c in ctx2["untested_candidates"]}
    assert (ROUTE, "sqli") not in candidates2
    assert ctx2["plan_total"] == 1


def test_workflow_plan_tools_share_same_discipline(repo_ws):
    """workflow 的 plan_add 与决策规划走同一实现 (不再有两套逻辑)。"""
    repo, ws = repo_ws
    from rangers.agent_chat.workflow import make_workflow_tools
    from rangers.config import RangersConfig

    tools = {t.name: t for t in make_workflow_tools(repo, ws, RangersConfig())}
    import json
    out = json.loads(tools["plan_add"].invoke({"node_id": ROUTE, "vuln_class": "xss"}))
    assert out["ok"] is True
    assert repo.get_plan_item(f"{ROUTE}#xss") is not None


def test_planner_agent_is_readonly_with_plan_tools(repo_ws):
    """内置 planner 的 allow 名单: 不能主动测试, 但规划/委派工具可用。"""
    from rangers.agent_chat.collab_tools import make_collab_tools
    from rangers.agent_chat.planning_tools import make_planning_tools
    from rangers.agent_chat.tools import make_tools
    from rangers.config import RangersConfig
    from rangers.core.agents import get_agent
    from rangers.core.capabilities import restrict_tools_by_names

    repo, ws = repo_ws
    cfg = RangersConfig()
    spec = get_agent("planner")
    names = {t.name for t in restrict_tools_by_names(
        make_tools(repo, ws, cfg) + make_planning_tools(repo)
        + make_collab_tools(repo, ws, cfg),
        spec.get("allowed_tools"), spec.get("denied_tools"))}
    assert {"plan_context", "plan_list", "plan_add", "spawn_agent"} <= names
    assert "http_request" not in names and "nmap_scan" not in names
    assert "run_script" not in names and "record_finding" not in names


class _ScriptedModel(BaseChatModel):
    script: list
    seen: list = Field(default_factory=list)

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        if not self.script:
            raise AssertionError("script exhausted")
        self.seen.append(list(messages))
        return ChatResult(generations=[ChatGeneration(message=self.script.pop(0))])

    def bind_tools(self, tools, **kwargs):
        return self

    @property
    def _llm_type(self) -> str:
        return "scripted"


def test_planner_agent_supplements_plan_via_tools(repo_ws):
    """决策 Planner 用 plan_context/plan_add 真正补出一个测试点 (脚本化模型)。"""
    import asyncio

    from langchain_core.messages import AIMessage, HumanMessage

    from rangers.agent_chat.graph import build_chat_agent
    from rangers.config import RangersConfig
    from rangers.core.agents import get_agent

    repo, ws = repo_ws
    model = _ScriptedModel(script=[
        AIMessage(content="", tool_calls=[{
            "name": "plan_context", "id": "c1", "type": "tool_call", "args": {}}]),
        AIMessage(content="", tool_calls=[{
            "name": "plan_add", "id": "c2", "type": "tool_call",
            "args": {"node_id": ROUTE, "vuln_class": "sqli"}}]),
        AIMessage(content="新增 1 个 sqli 测试点"),
    ])
    spec = get_agent("planner")
    assert spec is not None and spec["agent_type"] == "planner"
    graph = build_chat_agent(RangersConfig(), repo, ws, model=model, agent=spec,
                             lease=False, checkpoint_enabled=False,
                             collab_tools=True, planning_tools=True, force_test=True)
    result = asyncio.run(graph.ainvoke(
        {"messages": [HumanMessage(content="执行一次决策规划回合")]}))
    assert result["messages"][-1].content == "新增 1 个 sqli 测试点"
    assert repo.get_plan_item(f"{ROUTE}#sqli") is not None
    assert repo.get_task(f"plan-test-{ROUTE}#sqli") is not None
