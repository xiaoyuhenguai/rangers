"""阶段 0 修复的专项回归 (每一项都对应 OPTIMIZATION_ROADMAP.md 里的一条)。

覆盖:
- claim_task 的原子性 (不同 owner 不能抢占、同 owner 幂等续跑)
- 静态资源不制造假覆盖缺口 (planner 与 crawler 用同一规则)
- 强制深度清单不含条件性技术 (waf-bypass / dom)
- inapplicable 需要可核查证据; plan_update 回带真实状态
- param_target 必须挑到"真正含该参数"的基线 (而不是同 URL 上最新的一条无关流量)
"""
import json

import pytest

from rangers.agents.base import RunContext
from rangers.agents.domain import param_target
from rangers.agents.planner import plan_items_for
from rangers.config import RangersConfig
from rangers.core.completion import item_result
from rangers.core.state import StateRepo
from rangers.core.surface import is_static_asset_path
from rangers.tools.payloadgen import CONDITIONAL_TECHNIQUES, DEPTH_CORE, mandatory_techniques


@pytest.fixture()
def repo(tmp_path):
    value = StateRepo(tmp_path / "state.sqlite")
    yield value
    value.close()


# ---- claim_task: 原子认领 ----------------------------------------------------

def test_claim_task_is_atomic_per_owner(repo):
    repo.add_task("t1", "domain", "auth-agent", "probe", capability="auth")
    assert repo.claim_task("t1", "auth-agent") is True
    # 同 owner 幂等: 中断后续跑必须还能认领 (否则 chat 工作流无法恢复)
    assert repo.claim_task("t1", "auth-agent") is True
    # 不同 owner 不能抢占已被认领的任务 (旧实现会两家都成功并各插一条 running attempt)
    assert repo.claim_task("t1", "chat-agent") is False
    assert repo.get_task("t1")["claimed_by"] == "auth-agent"
    running = repo.db.execute(
        "SELECT COUNT(*) AS n FROM task_execution WHERE task_id='t1' AND status='running'"
    ).fetchone()["n"]
    assert running == 2  # 两次同 owner 认领 = 两次尝试记录, 没有第三方混入

    repo.add_task("t2", "domain", "auth-agent", "probe2", capability="auth")
    assert repo.claim_task("t2", "auth-agent") is True
    assert repo.claim_task("t2", "chat-agent") is False
    assert repo.db.execute(
        "SELECT COUNT(*) AS n FROM task_execution WHERE task_id='t2' AND status='running'"
    ).fetchone()["n"] == 1


# ---- 静态资源: 不制造假覆盖缺口 ----------------------------------------------

def test_static_asset_rule_is_shared():
    for path in ("/static/app.js", "/a/b.css", "/sitemap.xml", "/x.WOFF2"):
        assert is_static_asset_path(path) is True
    for path in ("/admin", "/api/orders/list", "/search", "/download"):
        assert is_static_asset_path(path) is False


def test_planner_skips_static_assets_without_coverage_rows(repo, tmp_path):
    repo.create_run("http://t/")
    repo.add_surface_node("route:t:GET:/static/app.js", "route", method="GET",
                          url="http://t/static/app.js", attrs={"path": "/static/app.js"})
    repo.add_surface_node("route:t:GET:/admin", "route", method="GET",
                          url="http://t/admin", attrs={"path": "/admin"})

    items, stats = plan_items_for(repo, tmp_path)

    assert stats["static_skipped"] == 1
    assert not any("app.js" in node for node, _ in items)
    assert any("/admin" in node for node, _ in items)
    # 关键: 静态资源不能被写进覆盖台账 —— 否则它永远 untested 并锁死报告门禁
    assert repo.get_coverage("route:t:GET:/static/app.js") is None
    notes = [b["content"] for b in repo.list_blackboard() if b["kind"] == "coverage-note"]
    assert notes and "静态资源" in notes[0]


# ---- 强制深度清单: 不含条件性技术 --------------------------------------------

def test_mandatory_techniques_exclude_conditional_ones():
    sqli = mandatory_techniques("sqli")
    # 强制清单 = 任何目标、任何方言下都能给出判定的技术
    assert sqli == ["quote", "boolean", "time"]
    assert "waf-bypass" not in sqli  # 无 WAF 的目标上只能是 inapplicable
    assert "error" not in sqli       # SQLite 等方言没有经典报错注入, 无从判定
    xss = mandatory_techniques("xss")
    assert xss == ["reflected", "filter-bypass"]
    assert "dom" not in xss  # HTTP 探测判不了, 确认通道是浏览器
    # 没有 DEPTH_CORE 的类用整条阶梯 (这些技术必然产出 positive/negative)
    assert mandatory_techniques("lfi") == ["traversal", "php-filter", "data-wrapper"]
    assert mandatory_techniques("auth") == []
    assert DEPTH_CORE["sqli"] == ["quote", "boolean", "time"]
    # 条件性技术仍会尝试并记台账 (有报错就 positive), 只是不参与闭合判定
    assert CONDITIONAL_TECHNIQUES["sqli"] == ["waf-bypass", "error"]


def test_conditional_technique_does_not_block_completion(repo):
    """waf-bypass 记 inapplicable 后, 只要强制技术都有判定, 该项必须能闭合。"""
    repo.add_plan_item("pi", "node", "sqli", depth=mandatory_techniques("sqli"))
    repo.add_surface_node("node", "parameter", method="GET", url="http://t/s",
                          attrs={"name": "q", "in": "query"})
    from rangers.core.traffic import persist_exchange
    from rangers.core.requests import Request
    tid = persist_exchange(repo, repo.db_path.parent, Request("GET", "http://t/s?q=1"),
                           status=200, response_body=b"ok")
    for technique in mandatory_techniques("sqli"):
        repo.record_ledger("node", "sqli", technique, "negative", param="q")
    repo.record_ledger("node", "sqli", "waf-bypass", "inapplicable",
                       note="未观测到 WAF 拦截 (无 403/阻断)")
    repo.record_ledger("node", "sqli", "error", "positive", param="q", traffic_id=tid)
    repo.update_plan_item("pi", status="tested")
    assert item_result(repo, repo.get_plan_item("pi"))["status"] == "tested"


# ---- inapplicable 需要证据 ---------------------------------------------------

def test_inapplicable_requires_evidence_and_reports_real_status(repo, tmp_path):
    repo.add_plan_item("pi", "node", "auth")
    item = repo.get_plan_item("pi")
    ctx = RunContext(repo, tmp_path, RangersConfig(), "t", "auth-agent")
    from rangers.agents.domain import finish_item

    # 无证据 → 降级 blocked (agent 不能自己声明"不适用")
    finish_item(repo, item, "inapplicable", "看起来不适用")
    assert repo.get_plan_item("pi")["status"] == "blocked"
    assert not repo.db.execute("SELECT * FROM applicability").fetchall()

    # 有可核查证据引用 → 记 applicability 并保持 inapplicable
    finish_item(repo, item, "inapplicable", "该路由无入参", applicability_evidence=["node"])
    assert repo.get_plan_item("pi")["status"] == "inapplicable"
    record = repo.db.execute("SELECT * FROM applicability WHERE item_id='pi'").fetchone()
    assert record and json.loads(record["evidence_json"]) == ["node"]
    assert item_result(repo, repo.get_plan_item("pi"))["status"] == "inapplicable"

    with pytest.raises(ValueError):
        repo.record_applicability("pi", reason="", evidence=["node"])
    with pytest.raises(ValueError):
        repo.record_applicability("pi", reason="why", evidence=[])


def test_report_export_blocks_with_gate_reason(repo, tmp_path):
    from rangers.agent_chat.workflow import make_workflow_tools
    tools = {t.name: t for t in make_workflow_tools(repo, tmp_path, RangersConfig())}

    draft = json.loads(tools["report_export"].invoke({"final": False}))
    assert draft["ok"] and draft["draft"] is True

    final = json.loads(tools["report_export"].invoke({"final": True}))
    assert final["blocked"] is True and final["gate_reason"]
    assert not (tmp_path / "reports" / "butian-submission.md").exists()


# ---- param_target: 基线必须真的含该参数 --------------------------------------

def _form_target_setup(repo):
    route = "route:t:POST:/login"
    repo.add_surface_node(route, "route", method="POST", url="http://t/login",
                          attrs={"path": "/login", "form": True,
                                 "request_template": {
                                     "version": 1, "method": "POST", "url": "http://t/login",
                                     "headers": [["Content-Type", "application/x-www-form-urlencoded"]],
                                     "body_base64": "dXNlcm5hbWU9JnBhc3N3b3JkPQ==",  # username=&password=
                                     "session": "anonymous", "identity": None,
                                     "source_traffic": None}})
    repo.add_surface_node("param:t:POST:/login:password", "parameter", method="POST",
                          url="http://t/login",
                          attrs={"name": "password", "in": "form", "parent": route, "value": ""})
    return route


def test_param_target_prefers_baseline_that_contains_the_parameter(repo):
    route = _form_target_setup(repo)
    from rangers.core.requests import Request
    from rangers.core.traffic import persist_exchange

    # 同 URL 上先来一条"无关 POST" (业务逻辑阶段的空 body 探测) —— 它是最新的一条,
    # 旧实现会挑中它, 导致所有参数探测都因 "Parameter occurrence not found" 被 blocked,
    # 复测任务反复返工并卡死整条流水线。
    persist_exchange(repo, repo.db_path.parent, Request("POST", "http://t/login", body=b""),
                     status=200, response_body=b"welcome")

    node = repo.get_surface_node("param:t:POST:/login:password")
    target = param_target(repo, node)
    assert target is not None
    assert target["baseline_value"] == ""
    assert b"password=" in target["request"].body
    assert route  # 表单模板来自父路由


def test_param_target_skips_traffic_that_lacks_the_parameter(repo):
    """父路由没有 request_template 时, 必须逐条核对历史流量, 跳过不含该参数的请求。"""
    route = "route:t:POST:/login"
    repo.add_surface_node(route, "route", method="POST", url="http://t/login",
                          attrs={"path": "/login"})  # 注意: 没有 request_template
    node_id = "param:t:POST:/login:password"
    repo.add_surface_node(node_id, "parameter", method="POST", url="http://t/login",
                          attrs={"name": "password", "in": "form", "parent": route})
    from rangers.core.requests import Request
    from rangers.core.traffic import persist_exchange
    # 先有含该参数的真实表单提交
    persist_exchange(repo, repo.db_path.parent,
                     Request("POST", "http://t/login", body=b"username=a&password="),
                     status=200, response_body=b"ok")
    # 再来一条更新的、缺该参数的 POST (业务逻辑阶段的空 body 探测) —— 旧实现会挑中它
    persist_exchange(repo, repo.db_path.parent, Request("POST", "http://t/login", body=b""),
                     status=200, response_body=b"welcome")

    target = param_target(repo, repo.get_surface_node(node_id))
    assert target is not None
    assert b"password=" in target["request"].body
    assert b"username=a" in target["request"].body  # 证明挑的是含该参数的那一条


def test_param_target_synthesizes_query_baseline_without_traffic(repo):
    """URL 里没有该参数时补上它作为基线 —— 而不是让 mutate 抛错把该项打成 blocked。"""
    repo.add_surface_node("route:t:GET:/s", "route", method="GET", url="http://t/s",
                          attrs={"path": "/s"})
    repo.add_surface_node("param:t:GET:/s:q", "parameter", method="GET", url="http://t/s",
                          attrs={"name": "q", "in": "query"})
    target = param_target(repo, repo.get_surface_node("param:t:GET:/s:q"))
    assert target is not None and target["url"] == "http://t/s?q="
    from rangers.core.requests import mutate
    assert mutate(target["request"], "query", "q", "1'").url.endswith("q=1%27")
