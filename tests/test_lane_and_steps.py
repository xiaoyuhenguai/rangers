"""§7.1 #5 车道纪律 + #9 LLM 分级纪律的回归测试。

两条纪律都落在"agent 实际能拿到什么"这一层, 所以既要测纯函数, 也要测图里真实的
绑定集合与停轮行为 —— 只测函数会漏掉接线错误。
"""
import asyncio

from langchain_core.messages import AIMessage, HumanMessage

from rangers.agent_chat.control import discovery_tools
from rangers.agent_chat.facts_tools import make_facts_tools
from rangers.agent_chat.graph import build_chat_agent
from rangers.agent_chat.tools import make_tools
from rangers.agent_chat.workflow import make_workflow_tools
from rangers.config import RangersConfig, resolve_step_cap
from rangers.core.capabilities import (
    AgentProfile,
    LANES,
    lane_for,
    profile_for,
    restrict_tools,
)
from rangers.core.sessions import SessionLog
from tests.test_chat_agent import ScriptedModel, agent_env
from tests.test_chat_workflow import _complete_up_to, flow_env


# ---------- #9 分级纪律: 步数上限解析 ----------

def test_resolve_step_cap_defaults_unlimited_and_resolves_by_role():
    cfg = RangersConfig()
    # 默认空表 = 全部不限 (刻意保留"单轮长迭代合法", 见 test_no_react_step_cap)
    assert resolve_step_cap(cfg, "chat") == 0
    assert resolve_step_cap(cfg, "injection-agent") == 0

    cfg.runtime.roles_steps = {"injection": 20, "default": 5}
    assert resolve_step_cap(cfg, "injection-agent") == 20   # 去掉 -agent 后缀查表
    assert resolve_step_cap(cfg, "unknown-role") == 5       # 未命中 → default
    cfg.runtime.roles_steps["injection"] = 0
    assert resolve_step_cap(cfg, "injection-agent") == 0    # 0 = 不限


def test_step_cap_stops_tool_loop_and_drops_schemas(agent_env):
    """到顶后不再绑定工具: 模型只能出文字, 循环终止。"""
    repo, ws, _ = agent_env
    cap = 2
    cfg = RangersConfig()
    cfg.runtime.roles_steps["chat"] = cap
    script = [AIMessage(content="test")]  # 意图路由
    for i in range(cap):
        script.append(AIMessage(content="", tool_calls=[{
            "name": "list_surface", "id": f"c{i}", "type": "tool_call", "args": {}}]))
    script.append(AIMessage(content="步数用尽，总结: 无发现"))
    agent = build_chat_agent(cfg, repo, ws, model=ScriptedModel(script=script))
    result = asyncio.run(agent.ainvoke({"messages": [HumanMessage(content="继续测试")]}))

    requests = [r for r in SessionLog(repo.db_path).read(kind="model.request")
                if r["role"] == "chat"]
    assert len(requests) == cap + 1          # cap 轮带工具 + 1 轮收尾
    assert requests[-1]["tools"] == []       # 收尾轮不再暴露任何工具 schema
    assert result["messages"][-1].content == "步数用尽，总结: 无发现"


def test_step_cap_exhaustion_does_not_continue(flow_env):
    """步数用尽时不再白跑 continuation: 直接 paused 并说明。"""
    _, repo, ws, _ = flow_env
    cfg = RangersConfig()
    cfg.runtime.roles_steps["chat"] = 1
    # 落一个未验证的候选发现 → turn_gap 会判"没做完", 正常应触发 continue
    repo.add_finding("Candidate", "sqli", status="candidate")
    model = ScriptedModel(script=[
        AIMessage(content="", tool_calls=[{
            "name": "record_finding", "id": "f1", "type": "tool_call",
            "args": {"title": "x", "vuln_class": "sqli", "traffic_ids": []}}]),
        AIMessage(content="已记录"),
    ])
    result = asyncio.run(build_chat_agent(cfg, repo, ws, model=model).ainvoke(
        {"messages": [HumanMessage(content="继续")]}))
    assert result["completion"] == "paused"
    assert "步数上限" in result["messages"][-1].content


# ---------- #5 车道纪律: 车道解析与工具收敛 ----------

def test_lane_is_none_without_claimed_task(agent_env):
    """自由测试/单点请求 (无认领任务) 不收紧, 否则会误伤。"""
    repo, _, _ = agent_env
    assert lane_for(repo) is None


def test_lane_is_none_when_multiple_claimed(flow_env):
    """同一阶段两个认领 = 异常状态, 不收紧 (避免误伤)。"""
    _, repo, _, _ = flow_env
    _complete_up_to(repo, "domain")
    repo.claim_task("injection-001", "chat-agent")
    repo.claim_task("auth-001", "chat-agent")
    assert lane_for(repo) is None


def test_lane_ignores_stale_claim_from_later_stage(flow_env):
    """后续阶段的残留认领不能收窄当前阶段的车道。

    真实事故: domain 的 retest 被 reopen 回到前面, 而 completeness-001 仍是
    claimed —— 车道按 completeness 收窄成 state/workflow/facts, 手上这件 auth
    活连 http_request 都调不动, agent 只能申请跳过。
    """
    _, repo, _, _ = flow_env
    _complete_up_to(repo, "domain")
    repo.claim_task("auth-001", "chat-agent")
    repo.claim_task("completeness-001", "chat-agent")      # 后续阶段残留
    lane = lane_for(repo)
    assert lane is not None
    assert set(lane.tool_groups) == set(LANES["auth"])


def test_lane_follows_claimed_task_role(flow_env):
    _, repo, _, _ = flow_env
    _complete_up_to(repo, "report")
    repo.claim_task("report-001", "chat-agent")
    lane = lane_for(repo)
    assert lane is not None
    assert set(lane.tool_groups) == set(LANES["report"])


def test_freeattack_lane_exposes_flexible_testing_tools(flow_env):
    _, repo, ws, _ = flow_env
    _complete_up_to(repo, "freeattack")
    assert repo.claim_task("freeattack-001", "chat-agent")
    profile = profile_for("pentest")
    lane = lane_for(repo)
    tools = make_tools(repo, ws, RangersConfig())
    tools += make_workflow_tools(repo, ws, RangersConfig())
    tools += make_facts_tools(repo)                 # 生产组装里 facts 工具是独立追加的
    names = {t.name for t in restrict_tools(tools, profile, lane)}

    assert {"http_request", "request_replay", "browse_navigate", "run_script",
            "oast_create", "fact_upsert", "freeattack_round_record",
            "asset_update", "task_complete"} <= names


def test_restrict_tools_keeps_discovery_but_drops_out_of_lane(agent_env):
    repo, ws, _ = agent_env
    tools = make_tools(repo, ws, RangersConfig())
    tools += make_workflow_tools(repo, ws, RangersConfig())
    tools += list(discovery_tools(tools))
    lane = AgentProfile(LANES["report"])
    names = {t.name for t in restrict_tools(tools, profile_for("pentest"), lane)}
    assert "task_complete" in names and "workspace_status" in names   # 车道骨架
    assert "tool_search" in names and "agent_pause" in names          # 发现/控制工具永不剥夺
    assert "http_request" not in names and "nmap_scan" not in names   # 跨车道能力被拒


def test_lane_discipline_blocks_out_of_lane_calls_at_execution(flow_env):
    """车道纪律改在**执行时**拦截: 工具表固定(缓存友好), 越界调用直接拒。

    工具定义在请求第 0 位, 按车道增删会让整段前缀缓存作废; 所以车道限制
    从"schema 裁剪"改成"运行时拒绝"。
    """
    import json as _json

    from langchain_core.messages import ToolMessage

    _, repo, ws, _ = flow_env
    _complete_up_to(repo, "report")
    repo.claim_task("report-001", "chat-agent")
    model = ScriptedModel(script=[
        AIMessage(content="", tool_calls=[{"id": "c1", "name": "http_request",
                                           "args": {"method": "GET", "url": "http://target.test/"}}]),
        AIMessage(content="报告阶段就绪")])
    agent = build_chat_agent(RangersConfig(), repo, ws, model=model, workflow=True)
    result = asyncio.run(agent.ainvoke({"messages": [HumanMessage(content="继续")]}))

    request = [r for r in SessionLog(repo.db_path).read(kind="model.request")
               if r["role"] == "chat"][-1]
    names = {t["function"]["name"] for t in request["tools"]}
    assert {"task_complete", "flow_status", "workspace_status"} <= names
    assert "http_request" in names          # 仍然绑定(表固定), 但执行时会被拒

    tool_msgs = [m for m in result["messages"]
                 if isinstance(m, ToolMessage) and m.name == "http_request"]
    payload = _json.loads(str(tool_msgs[-1].content))
    assert payload["result"] == "not_executed"
    assert "车道" in payload["reason"]

