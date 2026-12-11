"""协作运行时: planner 归并/去重 + 并发 worker + 任务闭环。"""
from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from rangers.agents.base import Outcome
from rangers.agent_chat.collab_tools import make_collab_tools
from rangers.config import RangersConfig
from rangers.core import dag, intents
from rangers.core.collab import CURRENT_INTENT, CollaborativeRunner
from rangers.core.paths import DB_NAME
from rangers.core.state import StateRepo


@pytest.fixture()
def flow(tmp_path: Path):
    ws = tmp_path / "ws"
    ws.mkdir()
    repo = StateRepo(ws / DB_NAME)
    repo.create_run("http://t.example.com")
    repo.seed_stage_tasks(dag.TASK_SPECS)
    yield repo, ws
    repo.close()


def add_plan(repo, task_id: str, item_id: str, node_id: str, vuln_class: str = "sqli"):
    repo.db.execute(
        "INSERT INTO plan_item(id,node_id,vuln_class,status,updated_at)"
        " VALUES (?,?,?,'pending','2026-11-20T10:00:00')",
        (item_id, node_id, vuln_class))
    repo.db.execute("INSERT INTO task_plan_link VALUES (?,?)", (task_id, item_id))
    repo.db.commit()


def test_decision_planner_defaults_on(flow):
    """决策规划不再需要手动打开: 协作 runner 默认就带。"""
    repo, ws = flow
    runner = CollaborativeRunner(repo, ws, RangersConfig())
    assert runner.decision_planner is True
    assert runner.status()["decision_planner"] is True


def test_planner_groups_plan_items_per_task_and_dedupes(flow):
    repo, ws = flow
    add_plan(repo, "surface-001", "surface-001#sqli", "route:t:GET:/search")
    add_plan(repo, "surface-001", "surface-001#xss", "route:t:GET:/search", "xss")
    add_plan(repo, "cve-001", "cve-001#cve", "tech:nginx", "cve")
    runner = CollaborativeRunner(repo, ws, RangersConfig())

    # 阶段纪律: 只调度当前阶段 (surface), 不越过到 cve
    assert runner.planner_tick() == 1
    assert runner.planner_tick() == 0          # 活跃意图 dedupe
    rows = intents.list_intents(repo.db_path)
    assert len(rows) == 1
    surface = rows[0]
    assert surface["kind"] == "role" and surface["dedupe_key"] == "task:surface-001"
    assert len(surface["scope"]["plan_items"]) == 2
    assert set(surface["scope"]["vuln_classes"]) == {"sqli", "xss"}

    # 前序阶段闭合后才推进到 cve
    repo.complete_task("surface-001", "done", "fixture")
    assert runner.planner_tick() == 1
    rows = intents.list_intents(repo.db_path)
    assert len(rows) == 2
    cve = next(r for r in rows if r["task_id"] == "cve-001")
    assert cve["scope"]["stage"] == "cve" and cve["scope"]["vuln_classes"] == ["cve"]


def test_planner_bootstraps_stage_tasks_without_plan_items(flow):
    """新工作区没有 plan_item 时, planner 也能按阶段把任务跑起来。"""
    repo, ws = flow
    runner = CollaborativeRunner(repo, ws, RangersConfig())
    assert runner.planner_tick() == 1          # surface-001
    repo.complete_task("surface-001", "done", "fixture")
    assert runner.planner_tick() == 1          # cve-001
    for task_id in ("cve-001", "recon-002", "plan-001"):
        repo.complete_task(task_id, "done", "fixture")
    assert runner.planner_tick() == 5          # 5 个 domain 任务并发入队
    assert {r["task_id"] for r in intents.list_intents(repo.db_path)} >= {
        "injection-001", "auth-001", "file-001", "business-001", "poc-001"}
    assert runner.planner_tick() == 0


def test_planner_blocks_task_after_three_failed_intents(flow):
    repo, ws = flow
    runner = CollaborativeRunner(repo, ws, RangersConfig())
    for _ in range(3):
        result = intents.enqueue(repo.db_path, kind="role", summary="重试",
                                 task_id="surface-001", dedupe_key="task:surface-001")
        assert result["deduped"] is False
        intents.claim_next(repo.db_path, "w")
        intents.start(repo.db_path, result["id"], "w")
        intents.fail(repo.db_path, result["id"], "boom", worker_id="w", retry=False)
    assert runner.planner_tick() == 0
    assert repo.get_task("surface-001")["status"] == "blocked"


def test_decision_planner_enqueues_on_state_change(flow):
    """决策规划: 状态变化才入队, 同类活跃意图去重, 完成后同状态不重复跑。"""
    repo, ws = flow
    for task_id in ("surface-001", "cve-001", "recon-002"):
        repo.complete_task(task_id, "done", "fixture")
    from rangers.core import dag
    assert dag.current_stage(repo) == "plan"

    runner = CollaborativeRunner(repo, ws, RangersConfig(), decision_planner=True,
                                 planner_cooldown=5.0)
    assert runner.decision_tick() == 1
    assert runner.decision_tick() == 0        # 活跃 planner 意图去重
    rows = intents.list_intents(repo.db_path)
    planner = next(r for r in rows if r["kind"] == "planner")
    assert planner["scope"]["agent_id"] == "planner"
    assert planner["dedupe_key"] == "planner:plan"

    intents.claim_next(repo.db_path, "w")
    intents.start(repo.db_path, planner["id"], "w")
    intents.complete(repo.db_path, planner["id"], {"content": "ok"}, worker_id="w")
    assert runner.decision_tick() == 0        # 状态签名未变 + 冷却中

    runner.planner_cooldown = 0.0            # 测试里去掉冷却, 只看签名
    repo.add_surface_node("route:t:GET:/new", "route", method="GET", url="http://t/new")
    assert runner.decision_tick() == 1        # 攻击面变化 → 再规划一轮
    assert intents.stats(repo.db_path)["by_status"].get("runtime", 0) == 0


def test_worker_executes_role_intent_and_closes_task(flow, monkeypatch):
    repo, ws = flow
    add_plan(repo, "surface-001", "surface-001#sqli", "route:t:GET:/search")
    monkeypatch.setattr("rangers.graph.nodes.check_entry_gates", lambda *a, **k: None)
    monkeypatch.setattr("rangers.graph.nodes.check_exit_gates", lambda *a, **k: None)

    seen = []
    def fake(ctx):
        seen.append(ctx.task_id)
        return Outcome("done", "fake surface done")

    runner = CollaborativeRunner(repo, ws, RangersConfig(),
                                 executors={"surface": fake},
                                 poll_seconds=0.01, planner_seconds=0.5)
    status = runner.run_once(2)
    assert seen == ["surface-001"]
    assert status["queue"]["by_status"].get("done") == 1
    assert repo.get_task("surface-001")["status"] == "done"
    done = intents.list_intents(repo.db_path, status="done")
    assert done[0]["result"]["task_id"] == "surface-001"


def test_two_workers_run_different_tasks_concurrently(flow, monkeypatch):
    repo, ws = flow
    add_plan(repo, "surface-001", "surface-001#sqli", "route:t:GET:/search")
    add_plan(repo, "cve-001", "cve-001#cve", "tech:nginx", "cve")
    intents.enqueue(repo.db_path, kind="role", summary="surface",
                    task_id="surface-001", dedupe_key="task:surface-001")
    intents.enqueue(repo.db_path, kind="role", summary="cve",
                    task_id="cve-001", dedupe_key="task:cve-001")
    monkeypatch.setattr("rangers.graph.nodes.check_entry_gates", lambda *a, **k: None)
    monkeypatch.setattr("rangers.graph.nodes.check_exit_gates", lambda *a, **k: None)

    barrier = threading.Barrier(2, timeout=5)
    lock = threading.Lock()
    active = 0
    max_active = 0

    def fake(ctx):
        nonlocal active, max_active
        with lock:
            active += 1
            max_active = max(max_active, active)
        barrier.wait()
        time.sleep(0.05)
        with lock:
            active -= 1
        return Outcome("done", f"{ctx.task_id} done")

    runner = CollaborativeRunner(repo, ws, RangersConfig(),
                                 executors={"surface": fake, "cve": fake},
                                 poll_seconds=0.01, planner_seconds=0.5)
    status = runner.run_once(2)
    assert max_active >= 2
    assert status["queue"]["by_status"].get("done") == 2
    assert repo.get_task("surface-001")["status"] == "done"
    assert repo.get_task("cve-001")["status"] == "done"


def test_worker_failure_requeues_then_marks_failed(flow, monkeypatch):
    repo, ws = flow
    add_plan(repo, "surface-001", "surface-001#sqli", "route:t:GET:/search")
    monkeypatch.setattr("rangers.graph.nodes.check_entry_gates", lambda *a, **k: None)
    monkeypatch.setattr("rangers.graph.nodes.check_exit_gates", lambda *a, **k: None)

    def boom(ctx):
        raise RuntimeError("executor exploded")

    runner = CollaborativeRunner(repo, ws, RangersConfig(),
                                 executors={"surface": boom},
                                 poll_seconds=0.01, planner_seconds=0.5)
    runner.run_once(1)
    row = intents.list_intents(repo.db_path)[0]
    # 默认 max_attempts=3: 第一次失败回队, 不会静默丢失
    assert row["status"] in ("pending", "failed")
    assert "executor exploded" in (row.get("error") or "")


def test_agent_timeout_is_enforced(flow, monkeypatch):
    repo, ws = flow
    runner = CollaborativeRunner(repo, ws, RangersConfig(), poll_seconds=0.01,
                                 planner_seconds=0.5)

    def slow(intent, cancel_event=None, usage=None):
        time.sleep(3)
        return {"late": True}

    monkeypatch.setattr(runner, "_execute", slow)
    started = time.time()
    with pytest.raises(TimeoutError):
        runner._execute_with_timeout({"id": "i-timeout"},
                                     {"timeout_seconds": 1}, threading.Event())
    assert time.time() - started < 2.5


def test_timeout_executor_preserves_intent_context(flow, monkeypatch):
    """timeout 走独立执行线程时, CURRENT_INTENT 必须随上下文带过去 (委派树不断)。"""
    repo, ws = flow
    runner = CollaborativeRunner(repo, ws, RangersConfig())
    seen = {}

    def fake(intent, cancel_event=None, usage=None):
        seen["intent"] = CURRENT_INTENT.get()
        return {"ok": True}

    monkeypatch.setattr(runner, "_execute", fake)
    token = CURRENT_INTENT.set({"id": "parent-intent"})
    try:
        runner._execute_with_timeout({"id": "child"}, {"timeout_seconds": 10},
                                     threading.Event())
    finally:
        CURRENT_INTENT.reset(token)
    assert seen["intent"]["id"] == "parent-intent"


def test_failed_subagent_run_still_charges_tokens(flow, monkeypatch):
    """失败/超时的 run 也要把已用 token 计入 agent_run, 否则独立预算可被绕过。"""
    repo, ws = flow
    import rangers.core.collab as collab
    spec = {"id": "charge-agent", "builtin": False, "agent_type": "worker",
            "budget_tokens": 1000, "timeout_seconds": 0, "max_concurrency": 1}
    monkeypatch.setattr(collab, "get_agent",
                        lambda aid: spec if aid == "charge-agent" else None)
    captured = {}

    class FakeGraph:
        def ainvoke(self, payload):
            captured["sink"].append(50)
            raise RuntimeError("boom")

    def fake_build(cfg, repo, ws, **kwargs):
        captured["sink"] = kwargs["usage_sink"]
        return FakeGraph()

    monkeypatch.setattr("rangers.agent_chat.graph.build_chat_agent", fake_build)
    item = intents.enqueue(repo.db_path, kind="subagent", summary="计费",
                           scope={"agent_id": "charge-agent"}, max_attempts=1)
    runner = CollaborativeRunner(repo, ws, RangersConfig(), poll_seconds=0.01,
                                 planner_seconds=0.5)
    runner.run_once(1, plan=False)
    runs = intents.list_runs(repo.db_path, intent_id=item["id"])
    assert runs and runs[0]["status"] == "failed" and runs[0]["tokens_in"] == 50
    assert intents.agent_tokens(repo.db_path, "charge-agent") == 50


def test_agent_budget_blocks_new_runs(flow, monkeypatch):
    repo, ws = flow
    import rangers.core.collab as collab
    spec = {"id": "budget-agent", "builtin": False, "agent_type": "worker",
            "budget_tokens": 100, "timeout_seconds": 0, "max_concurrency": 1}
    monkeypatch.setattr(collab, "get_agent",
                        lambda aid: spec if aid == "budget-agent" else None)
    db = repo.db_path
    intents.enqueue(db, kind="subagent", summary="预算测试",
                    scope={"agent_id": "budget-agent"})
    seed = intents.start_run(db, "seed-intent", "budget-agent")
    intents.finish_run(db, seed, tokens_in=100)

    runner = CollaborativeRunner(repo, ws, RangersConfig(), poll_seconds=0.01,
                                 planner_seconds=0.5)
    runner.run_once(1, plan=False)
    row = intents.list_intents(db)[0]
    assert row["status"] == "failed" and "预算" in (row["error"] or "")
    assert intents.agent_tokens(db, "budget-agent") == 100


def test_custom_agent_max_concurrency_is_enforced(flow, monkeypatch):
    repo, ws = flow
    import rangers.core.collab as collab
    spec = {"id": "slow-agent", "builtin": False, "agent_type": "worker",
            "budget_tokens": 0, "timeout_seconds": 0, "max_concurrency": 1}
    monkeypatch.setattr(collab, "get_agent",
                        lambda aid: spec if aid == "slow-agent" else None)
    db = repo.db_path
    for i in range(2):
        intents.enqueue(db, kind="subagent", summary=f"并发 {i}",
                        scope={"agent_id": "slow-agent"})

    lock = threading.Lock()
    state = {"active": 0, "max": 0}

    def fake(intent, cancel_event=None, usage=None):
        with lock:
            state["active"] += 1
            state["max"] = max(state["max"], state["active"])
        time.sleep(0.2)
        with lock:
            state["active"] -= 1
        return {"ok": True}

    runner = CollaborativeRunner(repo, ws, RangersConfig(), poll_seconds=0.01,
                                 planner_seconds=0.5)
    monkeypatch.setattr(runner, "_run_subagent", fake)
    runner.run_once(2, plan=False)
    assert state["max"] == 1
    assert intents.stats(db)["by_status"].get("done") == 2


def test_cancel_intent_signals_running_worker(flow, monkeypatch):
    repo, ws = flow
    import rangers.core.collab as collab
    spec = {"id": "cancel-agent", "builtin": False, "agent_type": "worker",
            "budget_tokens": 0, "timeout_seconds": 0, "max_concurrency": 1}
    monkeypatch.setattr(collab, "get_agent",
                        lambda aid: spec if aid == "cancel-agent" else None)
    item = intents.enqueue(repo.db_path, kind="subagent", summary="可取消任务",
                           scope={"agent_id": "cancel-agent"})
    started = threading.Event()
    seen = {}

    def fake(intent, cancel_event=None, usage=None):
        started.set()
        for _ in range(200):
            if cancel_event is not None and cancel_event.is_set():
                seen["cancelled"] = True
                raise RuntimeError("cancelled")
            time.sleep(0.02)
        return {"ok": True}

    runner = CollaborativeRunner(repo, ws, RangersConfig(), poll_seconds=0.01,
                                 planner_seconds=0.5)
    monkeypatch.setattr(runner, "_run_subagent", fake)
    runner.start(1, planner=False)
    try:
        assert started.wait(3), "worker 未开始执行"
        assert runner.cancel_intent(item["id"]) == 1
        deadline = time.time() + 5
        while time.time() < deadline:
            # 状态先翻 stopped、worker 下一轮才看到 cancel_event (每轮睡 20ms),
            # 只等状态会有竞态 —— 两个条件都满足再断言。
            if (seen.get("cancelled")
                    and intents.get(repo.db_path, item["id"])["status"] in ("stopped", "failed")):
                break
            time.sleep(0.05)
        assert seen.get("cancelled") is True
        assert intents.get(repo.db_path, item["id"])["status"] in ("stopped", "failed")
    finally:
        runner.stop()


def test_worker_runs_real_surface_executor_on_local_target(tmp_path, target_server,
                                                           monkeypatch):
    """协作 worker 用真实 executor 打本地靶场: 产生流量/攻击面并把任务收口。"""
    from urllib.parse import urlparse
    from rangers.core import dag

    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    ws = tmp_path / "ws"
    for sub in ("evidence", "reports", "traffic"):
        (ws / sub).mkdir(parents=True, exist_ok=True)
    repo = StateRepo(ws / DB_NAME)
    try:
        repo.create_run(target_server)
        parsed = urlparse(target_server)
        repo.add_scope_origin(parsed.scheme, parsed.hostname, parsed.port, note="collab e2e")
        repo.seed_stage_tasks(dag.TASK_SPECS)
        repo.grant_approval("P2", "domain testing", uses=50)
        intents.enqueue(repo.db_path, kind="role", summary="surface real",
                        task_id="surface-001", dedupe_key="task:surface-001")
        runner = CollaborativeRunner(repo, ws, RangersConfig(),
                                     poll_seconds=0.01, planner_seconds=5.0)
        runner.run_once(1, plan=False)
        deadline = time.time() + 60
        row = None
        while time.time() < deadline:
            row = next(r for r in intents.list_intents(repo.db_path)
                       if r["task_id"] == "surface-001")
            if row["status"] in ("done", "failed", "stopped"):
                break
            time.sleep(0.2)
        assert row and row["status"] == "done", row
        assert repo.get_task("surface-001")["status"] == "done"
        assert repo.count_traffic() > 0
        assert repo.list_surface_nodes()
    finally:
        repo.close()


def test_collab_pipeline_reaches_report_stage_on_local_target(tmp_path, target_server,
                                                             monkeypatch):
    """阶段感知 planner 从空工作区一路推进: 侦察 → 计划 → 并发测试 → 验证。"""
    from urllib.parse import urlparse
    from rangers.core import dag

    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    ws = tmp_path / "ws-full"
    for sub in ("evidence", "reports", "traffic"):
        (ws / sub).mkdir(parents=True, exist_ok=True)
    repo = StateRepo(ws / DB_NAME)
    try:
        repo.create_run(target_server)
        parsed = urlparse(target_server)
        repo.add_scope_origin(parsed.scheme, parsed.hostname, parsed.port, note="collab pipeline")
        repo.seed_stage_tasks(dag.TASK_SPECS)
        repo.grant_approval("P2", "domain testing", uses=200)
        runner = CollaborativeRunner(repo, ws, RangersConfig(),
                                     poll_seconds=0.05, planner_seconds=0.2)
        runner.start(2)
        try:
            deadline = time.time() + 120
            stage = dag.current_stage(repo)
            while time.time() < deadline and stage not in (None, "report"):
                time.sleep(0.2)
                stage = dag.current_stage(repo)
        finally:
            runner.stop()
        assert stage in ("report", None), f"阶段未推进到 report: {stage}"
        assert repo.get_task("injection-001")["status"] in ("done", "blocked")
        assert repo.get_task("verification-001")["status"] in ("done", "blocked")
        assert len(repo.list_findings()) >= 3
        assert repo.count_traffic() > 10
        assert len(repo.list_surface_nodes()) > 5
    finally:
        repo.close()


def test_spawn_agent_tool_enqueues_child_and_waits(flow):
    repo, ws = flow
    tools = {t.name: t for t in make_collab_tools(repo, ws, RangersConfig())}

    first = tools["spawn_agent"].invoke({
        "agent_id": "auto", "summary": "检查 /admin 的会话", "detail": "只读检查"})
    assert first["deduped"] is False and first["depth"] == 1
    row = intents.get(repo.db_path, first["intent_id"])
    assert row["kind"] == "subagent" and row["scope"]["agent_id"] == "auto"

    second = tools["spawn_agent"].invoke({
        "agent_id": "auto", "summary": "检查 /admin 的会话", "detail": "只读检查"})
    assert second["deduped"] is True and second["intent_id"] == first["intent_id"]

    intents.claim_next(repo.db_path, "test-worker")
    intents.complete(repo.db_path, first["intent_id"], {"content": "没问题"})
    waited = tools["agent_wait"].invoke({"intent_id": first["intent_id"]})
    assert waited["status"] == "done" and waited["result"]["content"] == "没问题"

    listed = tools["agent_intents"].invoke({})
    assert listed["count"] == 1 and listed["items"][0]["kind"] == "subagent"

    # 内置流程角色不能直接委派; 深度上限生效
    try:
        tools["spawn_agent"].invoke({"agent_id": "role:surface-agent", "summary": "x"})
        raise AssertionError("role template should be rejected")
    except Exception as exc:
        assert "克隆" in str(exc)
    token = CURRENT_INTENT.set({"id": "parent", "scope": {"depth": 3}})
    try:
        try:
            tools["spawn_agent"].invoke({"agent_id": "auto", "summary": "太深"})
            raise AssertionError("depth limit should be enforced")
        except Exception as exc:
            assert "层级" in str(exc)
    finally:
        CURRENT_INTENT.reset(token)


def test_target_refusal_blocks_task_instead_of_requeue(flow, monkeypatch):
    """目标拒连 → 任务直接 blocked, 不放回 pending 反复重撞。"""
    repo, ws = flow
    add_plan(repo, "surface-001", "surface-001#sqli", "route:t:GET:/search")
    monkeypatch.setattr("rangers.graph.nodes.check_entry_gates", lambda *a, **k: None)
    monkeypatch.setattr("rangers.graph.nodes.check_exit_gates", lambda *a, **k: None)

    def refused(ctx):
        from rangers.agents.domain import ProbeBlocked
        raise ProbeBlocked("Server disconnected without sending a response")

    runner = CollaborativeRunner(repo, ws, RangersConfig(),
                                 executors={"surface": refused},
                                 poll_seconds=0.01, planner_seconds=0.5)
    runner.run_once(1)
    assert repo.get_task("surface-001")["status"] == "blocked"


def test_consecutive_refusals_pause_the_run(flow):
    """连续 3 次目标拒连 → 整轮停下来, 不再让剩下的任务挨个撞封禁。"""
    repo, ws = flow
    runner = CollaborativeRunner(repo, ws, RangersConfig())
    from rangers.agents.domain import ProbeBlocked

    for _ in range(2):
        runner._note_target_refusal(ProbeBlocked("Server disconnected"))
    assert not runner.status()["paused_reason"] and not runner._stop.is_set()

    runner._note_target_refusal(ProbeBlocked("Server disconnected"))
    assert runner._stop.is_set()
    assert "连续 3 次拒绝连接" in runner.status()["paused_reason"]


def test_wrapped_probe_blocked_is_recognised(flow):
    """执行器抛的 ProbeBlocked 被包成 RuntimeError 后, 仍要认成"目标拒连"。"""
    from rangers.core.collab import _is_target_refusal

    wrapped = RuntimeError("task surface-001 执行异常: ProbeBlocked('Server disconnected')")
    assert _is_target_refusal(wrapped) is True
    assert _is_target_refusal(RuntimeError("executor exploded")) is False


def test_waiver_closes_linked_retest_task(flow):
    """豁免一个计划项时, 它的复测任务要一起收口 —— 否则阶段永远卡在 domain。"""
    repo, ws = flow
    add_plan(repo, "auth-001", "param:t:GET:/x#idor", "param:t:GET:/x", "idor")
    repo.add_task("coverage-param:t:GET:/x#idor", "domain", "auth-agent", "Retest")
    assert repo.get_task("coverage-param:t:GET:/x#idor")["status"] == "pending"

    repo.waive_plan_item("param:t:GET:/x#idor", actor="me", reason="WAF 封 IP", action_id="ua-1")
    assert repo.get_task("coverage-param:t:GET:/x#idor")["status"] == "skipped"
