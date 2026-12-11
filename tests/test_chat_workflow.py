"""workflow 模式: AI 领任务/过门禁/走流程 (上游平台 形态) 的工具层与闭环测试。"""
import asyncio
import json
from urllib.parse import urlparse

import pytest
from langchain_core.messages import AIMessage, HumanMessage

from rangers.agent_chat.graph import build_chat_agent
from rangers.agent_chat.workflow import build_workflow_prompt, make_workflow_tools
from rangers.config import RangersConfig
from rangers.core import dag
from rangers.core.state import StateRepo
from rangers.tools.payloadgen import depth_core


@pytest.fixture()
def flow_env(target_server, tmp_path):
    ws = tmp_path / "workspace" / "t"
    for sub in ("evidence", "reports", "traffic"):
        (ws / sub).mkdir(parents=True, exist_ok=True)
    repo = StateRepo(ws / "pentest-state.sqlite")
    parsed = urlparse(target_server)
    origin = f"http://{parsed.hostname}:{parsed.port}"
    repo.create_run(origin, platform="web")
    repo.add_scope_origin("http", parsed.hostname, parsed.port)
    repo.seed_stage_tasks(dag.TASK_SPECS)
    # 知识 readiness 门禁: 夹具模拟"已按 knowledge_prepare 加载过各角色知识"这一步
    # (门禁本身的拦截与放行由 tests/test_knowledge.py 覆盖)。
    from rangers.core import knowledge as knowledge_mod
    for role in knowledge_mod.ROLE_SOURCES:
        knowledge_mod.prepare_role_knowledge(repo, role)
    tools = make_workflow_tools(repo, ws, RangersConfig())
    return {t.name: t for t in tools}, repo, ws, origin


def _complete_up_to(repo, before_stage: str) -> None:
    for task_id, stage, _role, _title in dag.TASK_SPECS:
        if stage == before_stage:
            break
        repo.complete_task(task_id, "done", "test setup")


def test_task_next_claims_first_task(flow_env):
    tools, repo, ws, origin = flow_env
    result = json.loads(tools["task_next"].invoke({}))
    assert result["task_id"] == "surface-001"
    assert result["stage"] == "surface"
    assert repo.get_task("surface-001")["status"] == "claimed"


def test_task_next_complete_when_all_terminal(flow_env):
    tools, repo, ws, origin = flow_env
    for task_id, _s, _r, _t in dag.TASK_SPECS:
        repo.complete_task(task_id, "done", "x")
    result = json.loads(tools["task_next"].invoke({}))
    assert result["flow"] == "complete"


def test_entry_gate_blocks_domain_without_baseline(flow_env):
    tools, repo, ws, origin = flow_env
    _complete_up_to(repo, "domain")
    # 无流量 + 无 recon-summary → 入口门禁拦截
    result = json.loads(tools["task_next"].invoke({}))
    assert result["blocked"] is True
    assert "基线流量" in result["reason"]
    assert repo.get_task("injection-001")["status"] == "pending"


def test_exit_gate_rejects_then_accepts_after_rework(flow_env):
    """injection-001 出口深度门禁: 缺 ledger 拦截 → 补齐后放行。"""
    tools, repo, ws, origin = flow_env
    _complete_up_to(repo, "domain")
    # 满足入口门禁: 基线流量 + recon-summary + plan-001 done + plan items
    from rangers.tools.http_client import send
    from rangers.core.scope import ScopeGuard

    send(repo, ws, RangersConfig(), "GET", origin, guard=ScopeGuard(repo))
    (ws / "reports").mkdir(exist_ok=True)
    (ws / "reports" / "recon-summary.md").write_text("# recon", encoding="utf-8")
    repo.complete_task("plan-001", "done", "setup")
    node_id = "param:target:GET:/search:q"
    repo.add_surface_node(node_id, "parameter", url=origin, attrs={"name": "q"})
    repo.add_plan_item("pi-1", node_id, "sqli")
    repo.update_plan_item("pi-1", status="tested")

    # 低危先跑: domain 顺序是 auth→business→file→poc→injection, 先收掉前四件
    for tid in ("auth-001", "business-001", "file-001", "poc-001"):
        repo.complete_task(tid, "done", "setup")
    claimed = json.loads(tools["task_next"].invoke({}))
    assert claimed["task_id"] == "injection-001"
    # 派活时把该角色的**待测**计划项写进返回体 (pi-1 已 tested → 不该出现)
    assert claimed.get("must_test") == []

    r1 = json.loads(tools["task_complete"].invoke(
        {"task_id": "injection-001", "summary": "测完了"}))
    assert r1["blocked"] is True
    assert "缺口" in r1["reason"] or "missing" in r1["reason"]
    assert repo.get_task("injection-001")["status"] == "claimed"  # 保持认领

    # 返工: 补齐 sqli 深度核心技术 ledger
    for tech in depth_core("sqli"):
        repo.record_ledger(node_id, "sqli", tech, "negative")
    r2 = json.loads(tools["task_complete"].invoke(
        {"task_id": "injection-001", "summary": "sqli 全阶梯阴性"}))
    assert r2["ok"] is True
    assert repo.get_task("injection-001")["status"] == "done"


def test_plan_and_asset_tools_validation(flow_env):
    tools, repo, ws, origin = flow_env
    node_id = "param:target:GET:/search:q"
    repo.add_surface_node(node_id, "parameter", url=origin, attrs={"name": "q"})
    repo.add_plan_item("pi-1", node_id, "sqli")

    r1 = json.loads(tools["plan_list"].invoke({}))
    assert r1["count"] == 1 and r1["items"][0]["class"] == "sqli"

    r2 = json.loads(tools["plan_update"].invoke(
        {"item_id": "pi-1", "status": "inapplicable"}))
    # 声明"整体不适用"必须有证据引用, plan_update 不接受它 —— 它指向专门入口
    assert "error" in r2 and "applicability_declare" in r2["hint"]

    r3 = json.loads(tools["applicability_declare"].invoke(
        {"item_id": "pi-1", "reason": "静态资源", "evidence": []}))
    assert "error" in r3  # 空证据被拒 (不是免责声明)

    r4 = json.loads(tools["applicability_declare"].invoke(
        {"item_id": "pi-1", "reason": "该参数不进服务端查询", "evidence": [node_id]}))
    assert r4["ok"] is True and r4["item_status"] == "inapplicable"

    # plan_update 回带**真实**完成状态: 没有台账结论时仍然是 pending, 不能假装 ok
    r5 = json.loads(tools["plan_update"].invoke({"item_id": "pi-1", "status": "pending"}))
    assert r5["ok"] is True and r5["item_status"] == "pending"

    aid = repo.add_asset("credential", "admin:admin123")
    r6 = json.loads(tools["asset_update"].invoke(
        {"asset_id": aid, "status": "tested", "note": "弱口令有效"}))
    assert r6["ok"] is True
    r7 = json.loads(tools["asset_update"].invoke(
        {"asset_id": "as-nope", "status": "tested", "note": "x"}))
    assert "error" in r7


def test_flow_status_reports_gates(flow_env):
    tools, repo, ws, origin = flow_env
    result = json.loads(tools["flow_status"].invoke({}))
    assert result["current_stage"] == "surface"
    assert result["gates"]["baseline"] is not None  # 无流量


def test_workflow_prompt_contains_flow(flow_env):
    tools, repo, ws, origin = flow_env
    prompt = build_workflow_prompt(repo, ws)
    assert "task_next" in prompt and "task_complete" in prompt
    assert origin in prompt
    assert "surface → cve" in prompt.replace("\n", " ")
    assert "不要求命中固定漏洞类别或模板" in prompt
    assert "禁止对 freeattack-001 调用 `run_builtin`" in prompt
    assert "fact_upsert" in prompt


def test_plan_add_schema_is_inferred_not_kwargs(flow_env):
    """_guard 必须保留签名: plan_add 参数 schema 可推断, 模型无需 {kwargs} 嵌套调用。"""
    tools, repo, ws, origin = flow_env
    node = "route:t:GET:/x"
    repo.add_surface_node(node, "route", method="GET", url="http://t/x",
                          attrs={"path": "/x"})
    pa = tools["plan_add"]
    fields = list(pa.args_schema.model_fields.keys())
    assert {"node_id", "vuln_class"} <= set(fields), fields
    # 直接结构化调用成功 (老 bug: schema 空 → unexpected keyword 'kwargs')
    r = json.loads(pa.invoke({"node_id": node, "vuln_class": "sqli"}))
    assert r.get("ok") is True
    assert repo.get_plan_item("route:t:GET:/x#sqli") is not None


def test_agent_plan_add_via_graph(flow_env):
    """agent 经图真实调用 plan_add: 不 Unknown tool, 计划项落库 (回归 b1acfaf 后的链路)。"""
    from tests.test_chat_agent import ScriptedModel
    tools, repo, ws, origin = flow_env
    node = "route:t:GET:/plan"
    repo.add_surface_node(node, "route", method="GET", url="http://t/plan",
                          attrs={"path": "/plan"})
    model = ScriptedModel(script=[
        AIMessage(content="test"),
        AIMessage(content="", tool_calls=[{
            "name": "plan_add", "id": "pa1", "type": "tool_call",
            "args": {"node_id": node, "vuln_class": "xss"}}]),
        AIMessage(content="已把 /plan 加入 xss 计划"),
    ])
    agent = build_chat_agent(RangersConfig(), repo, ws, model=model, workflow=True)
    asyncio.run(agent.ainvoke({"messages": [HumanMessage(content="走流程, plan_add /plan 的 xss")]}))
    assert repo.get_plan_item(node + "#xss") is not None


def test_agent_drives_flow_with_builtin(flow_env):
    """脚本化 agent: task_next → run_builtin(surface-001) → task_complete 闭环。"""
    tools, repo, ws, origin = flow_env
    from tests.test_chat_agent import ScriptedModel

    model = ScriptedModel(script=[
        AIMessage(content="test"),  # 意图路由
        AIMessage(content="", tool_calls=[{
            "name": "task_next", "id": "c1", "type": "tool_call", "args": {}}]),
        AIMessage(content="", tool_calls=[{
            "name": "run_builtin", "id": "c2", "type": "tool_call",
            "args": {"task_id": "surface-001"}}]),
        AIMessage(content="", tool_calls=[{
            "name": "task_complete", "id": "c3", "type": "tool_call",
            "args": {"task_id": "surface-001", "summary": "基线采集完成",
                     "status": "done"}}]),
        AIMessage(content="surface 阶段完成, 建议进入 cve 阶段"),
        AIMessage(content="仍建议进入下一阶段"),
        AIMessage(content="建议继续"),
    ])
    agent = build_chat_agent(RangersConfig(), repo, ws, model=model, workflow=True)
    result = asyncio.run(agent.ainvoke({"messages": [HumanMessage(content="走完整流程")]}))

    assert result["completion"] == "paused"
    assert result["continuation_count"] == 2
    assert "cve-001" in result["messages"][-1].content
    assert repo.get_task("surface-001")["status"] == "done"
    assert repo.count_traffic() > 0  # run_builtin 真实爬取了靶机


def test_chain_list_and_update(flow_env):
    """correlation 后的攻击链: 结构化验证步骤可读, 前置证明后状态可推进。"""
    tools, repo, ws, origin = flow_env
    # 两个 confirmed finding → 链组合 (SSRF→RCE 等)
    from rangers.graph.guards import chainable_combinations
    repo.add_finding("f-ssrf", "ssrf", status="confirmed")
    repo.add_finding("f-rce", "rce", status="confirmed")
    assert chainable_combinations(repo)

    from rangers.agents.correlation import run_correlation
    from rangers.agents.base import RunContext
    from tests.test_m4_agents import _ctx
    outcome = run_correlation(_ctx(repo, flow_env[2], task_id="correlation-001",
                                   role="correlation-agent"))
    assert outcome.status == "done"

    # chain_list: 每步有 verify 条件与 target
    chains = json.loads(tools["chain_list"].invoke({}))["chains"]
    assert chains, "应有攻击路径"
    path = chains[0]
    assert path["status"] == "candidate"
    assert all(s.get("verify") and s.get("class") for s in path["steps"])
    # 步骤按 sequence 有序且引用 finding
    seqs = [s["seq"] for s in path["steps"]]
    assert seqs == sorted(seqs)
    assert {"ssrf", "rce"} <= {s["class"] for s in path["steps"]}

    # chain_update: validated 推进
    pid = outcome.detail["created"][0]
    r = json.loads(tools["chain_update"].invoke(
        {"path_id": pid, "status": "validated",
         "note": "OAST 确认 SSRF 可达内网 RCE 服务, 前置已证"}))
    assert r["ok"] is True
    after = json.loads(tools["chain_list"].invoke({}))["chains"]
    target = next(c for c in after if c.get("path_id") == pid)
    assert target["status"] == "validated"
    row = repo.db.execute("SELECT status FROM attack_path WHERE id=?", (pid,)).fetchone()
    assert row["status"] == "validated"
    # 非法状态拒绝
    r2 = json.loads(tools["chain_update"].invoke(
        {"path_id": outcome.detail["created"][0], "status": "nope"}))
    assert "error" in r2


# ---------- 流程播报: 用户在"酷酷调工具"的过程里也要看得到它在干嘛 ----------

def test_task_next_and_complete_carry_notice(flow_env):
    tools, repo, ws, origin = flow_env
    claimed = json.loads(tools["task_next"].invoke({}))
    assert claimed["notice"].startswith("【领取】")

    done = json.loads(tools["task_complete"].invoke(
        {"task_id": "surface-001", "summary": "爬取 10 页, 登记 13 条路由", "status": "done"}))
    assert done["notice"].startswith("【完成】") or done["notice"].startswith("【返工】")


def test_run_builtin_every_branch_carries_notice(flow_env):
    """run_builtin 的每条返回路径都必须带 notice, 否则用户会看到一段静默。"""
    tools, repo, ws, origin = flow_env
    missing = json.loads(tools["run_builtin"].invoke({"task_id": "no-such-task"}))
    assert "【注意】" in missing["notice"] and "不存在" in missing["notice"]

    # 尚未领取 → require_current 拦下 (blocked 分支)
    blocked = json.loads(tools["run_builtin"].invoke({"task_id": "cve-001"}))
    assert blocked["blocked"] is True
    assert blocked["notice"].startswith("【拦住】")


def test_freeattack_workflow_uses_agent_not_fixed_builtin(flow_env):
    tools, repo, ws, origin = flow_env
    _complete_up_to(repo, "freeattack")
    claim = json.loads(tools["task_next"].invoke({}))
    assert claim["task_id"] == "freeattack-001"

    result = json.loads(tools["run_builtin"].invoke({"task_id": "freeattack-001"}))

    assert result["blocked"] is True
    assert "自主探索" in result["reason"]
    assert repo.db.execute(
        "SELECT COUNT(*) FROM event WHERE kind='freeattack.round'").fetchone()[0] == 0


def test_freeattack_round_record_requires_current_task_and_concrete_summary(flow_env):
    tools, repo, ws, origin = flow_env
    inactive = json.loads(tools["freeattack_round_record"].invoke(
        {"summary": "A sufficiently detailed exploration record with evidence and outcome."}))
    assert inactive["blocked"] is True
    assert repo.db.execute(
        "SELECT COUNT(*) FROM event WHERE kind='freeattack.round'").fetchone()[0] == 0

    _complete_up_to(repo, "freeattack")
    tools["task_next"].invoke({})
    vague = json.loads(tools["freeattack_round_record"].invoke({"summary": "看了下"}))
    assert "error" in vague
    recorded = json.loads(tools["freeattack_round_record"].invoke({
        "summary": "Hypothesis: JS route exposes admin data. GET returned 403 (traffic t-1), so this route is protected; next test will compare sibling API routes."
    }))
    assert recorded["ok"] is True and recorded["round"] == 1
    event = repo.list_events(kind="freeattack.round", limit=1)[0]
    payload = json.loads(event["payload_json"])
    assert payload["round"] == 1 and "traffic t-1" in payload["summary"]


def test_run_builtin_reports_inner_events_as_notices(flow_env):
    """执行期间产生的事件 (发现/复核/知识命中…) 要翻成人话播报出来。"""
    tools, repo, ws, origin = flow_env
    json.loads(tools["task_next"].invoke({}))          # 领取 surface-001
    result = json.loads(tools["run_builtin"].invoke({"task_id": "surface-001"}))
    assert result["ok"] is True
    assert isinstance(result["notices"], list)
    # 自己造一条"执行期间"的发现事件, 验证切片→播报通路
    from rangers.core.narrate import narrate_since
    watermark = repo.max_event_id()
    repo.add_finding("SQL 注入 @ /search?q=", "sqli", severity="high",
                     node_id="route:t:GET:/search", status="confirmed")
    lines = narrate_since(repo, watermark)
    assert any(line.startswith("【发现】") and "sqli" in line for line in lines)


def test_report_export_refusal_carries_notice(flow_env):
    """报告门禁拦截时也要播报 (不能只在事件流里留痕)。"""
    tools, repo, ws, origin = flow_env
    refused = json.loads(tools["report_export"].invoke({"final": True}))
    assert refused["blocked"] is True
    assert refused["notice"].startswith("【拦报告】")


def test_blocked_tasks_are_not_handed_out(flow_env):
    """blocked 不进待办 —— 否则每次 task_next 都再撞一次被 WAF 封的目标。"""
    tools, repo, ws, origin = flow_env
    repo.db.execute("UPDATE task SET status='blocked' WHERE id='surface-001'")
    repo.db.commit()

    assert dag.next_task(repo) is None
    result = json.loads(tools["task_next"].invoke({}))
    assert result["blocked"] is True
    assert result["blocked_count"] == 1
    assert "不会自动重试" in result["reason"]
    assert "rangers reopen" in result["hint"]
    assert repo.get_task("surface-001")["status"] == "blocked"


def test_refusal_cooldown_stops_domain_dispatch(flow_env, monkeypatch):
    """目标连续拒绝连接时先不派任务 —— 重试只会把封禁续上。"""
    tools, repo, ws, origin = flow_env
    from rangers.agent_chat import workflow as wf

    monkeypatch.setattr(wf.dag, "current_stage", lambda _repo: "domain")
    monkeypatch.setattr(wf, "check_entry_gates", lambda *a, **k: None)
    for _ in range(3):
        repo.add_event("domain.request-error", {
            "item": "x", "technique": "sql-error",
            "error": "Server disconnected without sending a response"})

    assert wf._refusal_cooldown(repo)          # 有值 = 正在冷却

    before = repo.get_task("injection-001")["status"]
    result = json.loads(tools["task_next"].invoke({}))
    assert result["blocked"] is True and result.get("cooldown_minutes") == 10
    assert "冷却" in result["notice"]
    assert repo.get_task("injection-001")["status"] == before   # 没有认领


def test_pending_for_role_filters_by_role_and_status(flow_env):
    _, repo, _ws, _origin = flow_env
    from rangers.core.planning import pending_for_role

    repo.add_surface_node("n1", "parameter", url="http://t/s", attrs={"name": "q"})
    repo.add_plan_item("pi-a", "n1", "sqli")
    repo.add_plan_item("pi-b", "n1", "idor")
    mine = pending_for_role(repo, "injection-agent")
    assert [item["plan_item"] for item in mine] == ["pi-a"]

    repo.update_plan_item("pi-a", status="tested")
    assert pending_for_role(repo, "injection-agent") == []
