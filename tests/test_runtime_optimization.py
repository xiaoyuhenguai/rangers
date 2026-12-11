import asyncio
import json
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from pydantic import Field

from rangers.agent_chat.context import remember_context
from rangers.agent_chat.graph import build_chat_agent
from rangers.agent_chat.tools import make_tools
from rangers.config import RangersConfig
from rangers.core.jobs import ACTIVE_JOB_CANCEL, JobCancelled, JobManager, submit_job_work
from rangers.core.paths import DB_NAME
from rangers.core.sessions import SessionLog
from rangers.core.stage_cache import StageCache
from rangers.core.state import StateRepo
from rangers.desktop.chat_service import ChatSession
from rangers.llm.budget import TokenBudget, estimate_tokens
from tests.test_chat_agent import ScriptedModel
from tests.test_recon import mock_sources


@pytest.fixture
def repo(tmp_path):
    value = StateRepo(tmp_path / DB_NAME)
    yield value
    value.close()


def test_report_pagination_search_and_unicode(repo, tmp_path):
    (tmp_path / "reports").mkdir()
    content = "abc\n" * 1500 + "尾部结论 STRASSE\n"
    (tmp_path / "reports" / "recon-report.md").write_text(content, encoding="utf-8")
    tool = next(t for t in make_tools(repo, tmp_path, RangersConfig()) if t.name == "read_report")
    offset, chunks = 0, []
    while True:
        page = json.loads(tool.invoke({"name": "recon", "offset": offset, "limit": 997}))
        chunks.append(page["content"])
        assert page["total_characters"] == len(content)
        offset = page["next_offset"]
        if offset is None:
            break
    assert "".join(chunks) == content
    found = json.loads(tool.invoke({"name": "recon", "query": "尾部结论"}))
    assert found["offset"] == 6000 and found["matched"]
    assert not json.loads(tool.invoke({"name": "recon", "query": "missing"}))["matched"]
    assert "error" in json.loads(tool.invoke({"name": "../recon"}))


def test_middle_user_constraint_is_persisted_for_memory(repo):
    history = [HumanMessage(content="Initial goal"), HumanMessage(content="Never modify records")]
    for i in range(15):
        history.extend([AIMessage(content="", tool_calls=[{"id": str(i), "name": "read", "args": {}}]),
                        ToolMessage(content="x" * 3000, tool_call_id=str(i))])
    history.append(HumanMessage(content="Continue"))
    memory = remember_context(repo, history)
    assert memory["user_requirements"][0]["content"] == "Never modify records"
    remember_context(repo, history)
    assert len(SessionLog(repo.db_path).read(kind="context.memory")) == 1


def test_send_derives_auto_scope_from_message(repo, tmp_path, monkeypatch):
    """统一驾驶: 流程词 → 连续推进; 具体指令 → 只做这一轮。"""
    from rangers.desktop.chat_service import ChatSession, is_flow_command
    assert is_flow_command("继续")
    assert is_flow_command("开始")
    assert is_flow_command("走完整流程")
    assert is_flow_command("继续推进")
    assert not is_flow_command("测一下 /api/user 的越权")
    assert not is_flow_command("看看 /login 返回什么")
    assert not is_flow_command("开始测试 /api/user 越权")
    assert not is_flow_command("继续测一下登录")

    s = ChatSession(repo, tmp_path, RangersConfig(), workflow=True)
    monkeypatch.setattr(s, "_run", lambda *a, **k: None)
    s.send("继续")
    assert s.auto_drive is True and s.busy is True
    s.busy = False
    s.send("看一下 /api/user 的返回")
    assert s.auto_drive is False


def test_fast_model_follows_selected_provider(repo, tmp_path, monkeypatch):
    """切到自定义厂商后, 分类器必须跟着同一厂商 (否则会偷偷花默认厂商的余额 → 402)。"""
    from rangers.config import LLMProvider
    from rangers.llm.factory import get_fast_model_by_spec

    cfg = RangersConfig()
    cfg.llm.providers["relay"] = LLMProvider(
        url="https://relay.example.com/v1", api_key="sk-relay",
        model="m1", weak_model="m1-fast")
    fast = get_fast_model_by_spec(cfg, "relay:m1")
    assert fast.openai_api_base == "https://relay.example.com/v1"
    assert fast.model_name == "m1-fast"

    seen = {}

    def fake_build(cfg_, repo_, ws_, **kwargs):
        seen.update(kwargs)
        return object()

    monkeypatch.setattr("rangers.agent_chat.graph.build_chat_agent", fake_build)
    s = ChatSession(repo, tmp_path, cfg, workflow=True)
    s.model_spec = "relay:m1"
    s._ensure_agent()
    assert seen["classifier_model"].openai_api_base == "https://relay.example.com/v1"


def test_tool_table_is_identical_across_turns_and_scopes(repo, tmp_path):
    """驾驶轮次直接把 browse_* 绑上 (不必先 tool_search); 单点指令不绑, 也不塞走查提示。"""

    class Recorder(ScriptedModel):
        bound: list = Field(default_factory=list)

        def bind_tools(self, tools, **kwargs):
            self.bound = [t.name for t in tools]
            return self

    def run(scope):
        model = Recorder(script=[AIMessage(content="ok")] * 6)
        agent = build_chat_agent(RangersConfig(), repo, tmp_path, model=model,
                                 workflow=True, force_test=True)
        asyncio.run(agent.ainvoke({
            "messages": [HumanMessage(content="继续")], "goal_scope": scope}))
        return model

    # 走查提示只在信息收集阶段出现 → 需要有一个未完成的 surface 任务
    repo.add_task("surface-001", "surface", "surface-agent", "攻击面发现与基线流量采集")

    driving = run("workflow")
    assert {"browse_navigate", "browse_snapshot"} <= set(driving.bound)
    assert any("Browser walk first" in str(m.content) for m in driving.seen[0])

    single = run("turn")
    # 工具定义在请求第 0 位: 换 scope 就换工具表 = 整段前缀作废。
    # 所以两种 scope 绑同一份工具, 差别只放在末尾提示里。
    assert set(single.bound) == set(driving.bound)
    assert any("single instruction" in str(m.content) for m in single.seen[0])


def test_unified_session_picks_goal_scope_per_message(repo, tmp_path, monkeypatch):
    """统一驾驶: 流程词 → goal_scope=workflow (连续推进); 具体指令 → turn (只做一轮)。"""
    import time as _time

    class ScopeAgent:
        def __init__(self):
            self.scopes = []

        async def astream(self, inputs, config=None, stream_mode=None):
            self.scopes.append(inputs.get("goal_scope"))
            if False:            # 空异步生成器: 只记录, 不吐事件
                yield None

    s = ChatSession(repo, tmp_path, RangersConfig(), workflow=True)
    agent = ScopeAgent()
    monkeypatch.setattr(s, "_ensure_agent", lambda: agent)

    def run(text):
        assert s.send(text)["ok"]
        deadline = _time.time() + 5
        while s.busy and _time.time() < deadline:
            _time.sleep(0.02)
        _time.sleep(0.4)          # 让自动续推线程自行判停, 不干扰下一轮

    run("继续")
    run("看一下 /api/user 的返回")
    assert agent.scopes == ["workflow", "turn"]


def test_history_stays_append_only_until_compaction(repo, tmp_path):
    """学 dsh: 平时只追加, 不在中途折叠/改写 —— 保前缀缓存命中。"""
    big = "证据" * 1500                      # 每条约 9KB (UTF-8)
    history = [HumanMessage(content="original-objective")]
    for i in range(30):
        history.extend([AIMessage(content="", tool_calls=[{"id": f"call-{i}", "name": "read", "args": {}}]),
                        ToolMessage(content=f"{i}-" + big, tool_call_id=f"call-{i}")])
    history.append(HumanMessage(content="继续"))
    model = ScriptedModel(script=[AIMessage(content="done")])
    agent = build_chat_agent(RangersConfig(), repo, tmp_path, model=model)
    asyncio.run(agent.ainvoke({"messages": list(history)}))

    assert len(model.seen) == 1
    sent = model.seen[0]
    assert len(sent) == len(history) + 2          # 消息一条不少 (+ system + 末尾上下文块)
    tools = [m for m in sent if isinstance(m, ToolMessage)]
    assert len(tools) == 30                       # 工具调用配对完整
    assert not any(str(m.content).startswith("[已清空]") for m in tools)  # 未到压缩点不折
    assert sum(len(str(m.content).encode()) for m in sent) > 100_000       # 历史原样保留
    assert any(m.content == "original-objective" for m in sent)


def test_request_storage_deduplicates_and_replays(repo):
    log = SessionLog(repo.db_path)
    payload = {"messages": [{"type": "human", "data": {"content": "common"}}], "tools": [{"name": "same"}]}
    log.append_request({"request_id": "one", **payload})
    log.append_request({"request_id": "two", **payload})
    assert repo.db.execute("SELECT COUNT(*) FROM session_blob").fetchone()[0] == 2
    raw = repo.db.execute("SELECT payload_json FROM session_event LIMIT 1").fetchone()[0]
    assert "common" not in raw
    assert [e["messages"] for e in log.read(kind="model.request")] == [payload["messages"]] * 2


def test_budget_estimates_are_distinct_from_bytes_and_reported_usage(repo, tmp_path):
    model = ScriptedModel(script=[AIMessage(content="chat"), AIMessage(content="response",
        usage_metadata={"input_tokens": 10, "output_tokens": 4, "total_tokens": 14})])
    agent = build_chat_agent(RangersConfig(), repo, tmp_path, model=model)
    asyncio.run(agent.ainvoke({"messages": [HumanMessage(content="hello" * 100)]}))
    rows = repo.db.execute("SELECT * FROM model_usage_detail").fetchall()
    assert all(r["estimated_input"] < r["input_bytes"] for r in rows)
    assert all(r["finished"] >= r["started"] for r in rows)
    summary = TokenBudget(repo).summary()
    assert summary["actual_tokens"] == 14 and summary["unreported_calls"] == 1
    # ASCII ≈ 4 字符/token; 中文按 1.1 (与真实 DeepSeek usage 校准过)
    assert estimate_tokens("x" * 400) == 100
    assert 90 <= estimate_tokens("汉" * 100) <= 115


def test_reasoning_coalescing_preserves_tail_and_done_order(repo, tmp_path):
    session = ChatSession(repo, tmp_path, RangersConfig())
    session._reasoning_last_flush = time.monotonic()
    for i in range(100):
        session._push_reasoning(f"{i:03d}|")
    session._emit({"type": "done"})
    events = SessionLog(repo.db_path).read(chat_only=True)
    assert "".join(e["content"] for e in events if e["type"] == "reasoning_delta") == "".join(f"{i:03d}|" for i in range(100))
    assert events[-1]["type"] == "done" and len(events) < 10


def test_cancel_is_persisted_before_worker_cleanup(repo, tmp_path):
    manager = JobManager()
    entered, release = threading.Event(), threading.Event()
    def work(*args):
        entered.set()
        assert release.wait(3)
    manager.submit(tmp_path, "waiting", work)
    try:
        assert entered.wait(3)
        assert manager.cancel(tmp_path)
        assert manager.status(tmp_path)["state"] == "cancelling"
        assert JobManager().status(tmp_path)["state"] == "cancelling"
    finally:
        release.set()
    deadline = time.monotonic() + 3
    while manager.running(tmp_path) and time.monotonic() < deadline:
        time.sleep(.01)
    assert manager.status(tmp_path)["state"] == "cancelled"


def test_thread_pool_propagates_cancel_before_queued_work():
    cancel = threading.Event()
    token = ACTIVE_JOB_CANCEL.set(cancel)
    try:
        cancel.set()
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = submit_job_work(pool, lambda: pytest.fail("cancelled operation ran"))
            with pytest.raises(JobCancelled):
                future.result()
    finally:
        ACTIVE_JOB_CANCEL.reset(token)


def test_cache_rejects_corruption_expiry_and_changed_inputs(tmp_path):
    path = tmp_path / "cache.sqlite"
    calls = []
    def work():
        calls.append(True)
        return {"ok": True}
    cache = StageCache(path, {"config": "one"})
    cache.call("probe", "host", work)
    cache = StageCache(path, {"config": "one"}, resume=True)
    cache.call("probe", "host", work)
    assert len(calls) == 1 and cache.reused == 1
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE result SET content='{}'")
    cache.call("probe", "host", work)
    assert len(calls) == 2
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE result SET created=0")
    cache.call("probe", "host", work)
    StageCache(path, {"config": "two"}, resume=True).call("probe", "host", work)
    assert len(calls) == 4


def test_recon_retry_reuses_completed_work_and_fresh_query_does_not(tmp_path, mock_sources):
    from rangers.modules.recon import service
    kwargs = {"depth": 0, "same_ip_limit": 0, "icp_reverse_limit": 0, "delay": 0}
    first = service.run_recon(["example.com"], tmp_path, **kwargs)[0]
    count = len(mock_sources["probe"])
    second = service.run_recon(["example.com"], tmp_path, resume=True, **kwargs)[0]
    assert first["counts"] == second["counts"]
    assert second["reused_steps"] > 0 and len(mock_sources["probe"]) == count
    service.run_recon(["example.com"], tmp_path, **kwargs)
    assert len(mock_sources["probe"]) > count


def test_recon_resume_after_stage_interruption(tmp_path, mock_sources):
    from rangers.modules.recon import service
    kwargs = {"depth": 0, "same_ip_limit": 0, "icp_reverse_limit": 0, "delay": 0}
    def progress(stage):
        if stage == "probe":
            raise JobCancelled()
    with pytest.raises(JobCancelled):
        service.run_recon(["example.com"], tmp_path, progress=progress, **kwargs)
    previous = mock_sources["aizhan"]
    assert not mock_sources["probe"]
    resumed = service.run_recon(["example.com"], tmp_path, resume=True, **kwargs)[0]
    assert mock_sources["aizhan"] == previous
    assert mock_sources["probe"] and resumed["reused_steps"] > 0


def test_v12_upgrade_keeps_usage_and_creates_backup(tmp_path):
    from rangers.core.migrations import VERSION

    path = tmp_path / DB_NAME
    db = StateRepo(path)
    db.db.execute("INSERT INTO model_usage VALUES ('old','chat',10,8,'complete')")
    db.db.execute("DROP TABLE model_usage_detail")
    db.db.execute("DROP TABLE session_blob")
    db.db.execute("PRAGMA user_version=12")
    db.db.commit()
    db.close()
    restored = StateRepo(path)
    try:
        assert restored.db.execute("SELECT actual FROM model_usage WHERE id='old'").fetchone()[0] == 8
        # 断言"升到当前版本"而不是写死数字: 版本号会随 schema 演进, 写死会让每次
        # 加列都误报一次失败 (本次 evaluator 列就是这样暴露的)。
        assert restored.db.execute("PRAGMA user_version").fetchone()[0] == VERSION
        assert list(tmp_path.glob(f"*.pre-v{VERSION}.*.bak"))
        TokenBudget(restored).reserve("new", 10, 10)
    finally:
        restored.close()


def test_output_cut_triggers_one_bigger_retry(repo, tmp_path):
    """推理占满输出额度 (incomplete=max_output_tokens) 时自动加倍重试, 而不是直接报错。"""
    from langchain_core.messages import AIMessage

    cut = AIMessage(content="", response_metadata={
        "incomplete_details": {"reason": "max_output_tokens"}, "finish_reason": None})
    ok = AIMessage(content="done")
    model = ScriptedModel(script=[cut, ok])
    agent = build_chat_agent(RangersConfig(), repo, tmp_path, model=model,
                             workflow=True, force_test=True)
    res = asyncio.run(agent.ainvoke({
        "messages": [HumanMessage(content="继续")], "goal_scope": "turn"}))
    assert len(model.seen) == 2                      # 第一次被截断 → 自动重试一次
    assert any(getattr(m, "content", "") == "done" for m in res["messages"])


def test_output_cut_triggers_one_bigger_retry(repo, tmp_path):
    """推理占满输出额度 (incomplete=max_output_tokens) 时自动加倍重试, 而不是直接报错。"""
    from langchain_core.messages import AIMessage

    cut = AIMessage(content="", response_metadata={
        "incomplete_details": {"reason": "max_output_tokens"}, "finish_reason": None})
    ok = AIMessage(content="done")
    model = ScriptedModel(script=[cut, ok])
    agent = build_chat_agent(RangersConfig(), repo, tmp_path, model=model,
                             workflow=True, force_test=True)
    res = asyncio.run(agent.ainvoke({
        "messages": [HumanMessage(content="继续")], "goal_scope": "turn"}))
    assert len(model.seen) == 2                      # 第一次被截断 → 自动重试一次
    assert any(getattr(m, "content", "") == "done" for m in res["messages"])


def test_compact_messages_keeps_recent_and_explains_dropped():
    """静默压缩: 只保留最近消息, 切在 HumanMessage 边界, 并明确告知可本地检索。"""
    from rangers.agent_chat.graph import _compact_messages

    messages = []
    for i in range(30):
        messages += [HumanMessage(content=f"q{i}"), AIMessage(content=f"a{i}")]
    out, dropped, _dropped_msgs = _compact_messages(messages, keep=10)
    assert dropped == 50
    assert out[0].content.startswith("【上下文已压缩】")
    assert "history_search" in out[0].content
    assert len(out) == 11
    assert out[-1].content == "a29"
    assert all(isinstance(m, (HumanMessage, AIMessage)) for m in out)


def test_fold_tool_outputs_keeps_recent_and_points_to_original():
    """较早的工具输出折叠成一行, 最近 N 条保留全文, 折叠行带可回读的 execution_id。"""
    from rangers.agent_chat.graph import _fold_tool_outputs

    messages = [ToolMessage(content="x" * 2000, tool_call_id=f"t{i}", name="http_request")
                for i in range(10)]
    out, folded = _fold_tool_outputs(messages, keep=6, batch=2)
    assert folded == 4
    assert out[0].content.startswith("[已清空] http_request")
    assert "tool_result_read" in out[0].content and "t0" in out[0].content
    assert out[-1].content == "x" * 2000          # 最近一条不动
    assert out[5].content == "x" * 2000           # 第 6 条起保留全文
    assert messages[0].content == "x" * 2000      # 不改原状态

    small = [ToolMessage(content="ok", tool_call_id="a", name="x") for _ in range(8)]
    _, n = _fold_tool_outputs(small, keep=2, batch=2)
    assert n == 0                                 # 小输出折叠没收益, 不动

    # 攒不够一批就不动 (每条都改前缀会作废 KV-cache)
    few = [ToolMessage(content="x" * 2000, tool_call_id=f"f{i}", name="http_request")
           for i in range(9)]
    _, n = _fold_tool_outputs(few, keep=6, batch=8)
    assert n == 0
    huge = [ToolMessage(content="x" * 12_000, tool_call_id=f"h{i}", name="http_request")
            for i in range(7)]
    out, n = _fold_tool_outputs(huge, keep=6, batch=8)
    assert n == 1
    assert len(out[0].content) < 300
    assert out[-1].content == huge[-1].content
    _, n = _fold_tool_outputs(few, keep=6, batch=3)
    assert n == 3

    # keep=0 means no full tool output is retained; avoid Python's indexes[-0:] == indexes.
    out, n = _fold_tool_outputs(few, keep=0, batch=3)
    assert n == len(few)
    assert all(m.content.startswith("[已清空]") for m in out)


def test_stage_agent_is_picked_automatically(repo, tmp_path, monkeypatch):
    """走到某阶段时, 自动用该阶段绑定的 Agent —— 不需要用户手动切换。"""
    from rangers.core import agents as A
    from rangers.core import dag

    monkeypatch.setattr(dag, "current_stage", lambda _repo: "11")
    monkeypatch.setattr(repo, "list_tasks", lambda: [
        {"stage": "11", "status": "pending", "role": "100"},
        {"stage": "11", "status": "done", "role": "auto"},
    ])
    monkeypatch.setattr(A, "get_agent", lambda i: {
        "id": "100", "name": "漏洞流量追溯", "kind": "custom", "enabled": True,
    } if i == "100" else None)

    s = ChatSession(repo, tmp_path, RangersConfig(), workflow=True)
    s.agent_id = "auto"
    assert s._effective_agent_id() == "100"

    s.agent_id = "planner"          # 用户手选了别的 → 尊重用户
    assert s._effective_agent_id() == "planner"


def test_duplicate_builtin_agent_hidden_from_selector():
    from rangers.core.agents import selectable_agents
    ids = {a["id"] for a in selectable_agents()}
    assert "auto" in ids and "pentest" not in ids   # 两个完全一样的选项只留一个


def test_planner_skips_when_nothing_unplanned(repo, tmp_path, monkeypatch):
    """计划阶段已铺满时, 决策 AI 不再入队空转 (实测 423 条计划下每轮都白跑)。"""
    from rangers.core import dag, planning
    from rangers.core.collab import CollaborativeRunner

    monkeypatch.setattr(dag, "current_stage", lambda _repo: "domain")
    # 计划已铺满(423 条)且没有新候选 = 决策 AI 无事可做
    monkeypatch.setattr(planning, "plan_context",
                        lambda _repo: {"candidates": [], "by_status": {"pending": 423}})

    calls: list[dict] = []
    monkeypatch.setattr("rangers.core.intents.enqueue",
                        lambda *a, **k: calls.append(k) or {"deduped": False, "id": "i1"})
    runner = CollaborativeRunner(repo, tmp_path, RangersConfig(), planner_cooldown=0)
    assert runner.decision_tick() == 0
    assert calls == []

    monkeypatch.setattr(planning, "plan_context",
                        lambda _repo: {"candidates": [{"node_id": "n1", "vuln_class": "sqli"}]})
    runner._last_planner_sig = None
    assert runner.decision_tick() == 1          # 有缺口 → 正常入队


def test_planner_has_the_tools_its_prompt_names():
    """提示词点名的工具必须在白名单里, 否则它只能空转 (本次空转的根因之一)。"""
    from rangers.core.agents import get_agent
    spec = get_agent("planner")
    for name in ("plan_context", "plan_add", "spawn_agent", "agent_wait"):
        assert name in spec["allowed_tools"], name


def test_slim_history_drops_old_reasoning_and_args():
    """旧推理块/旧工具参数/旧正文不该每一步重发 (实测占上下文 60%+)。"""
    from rangers.agent_chat.graph import _slim_history

    long_text = "分析" * 500
    big_args = {"code": "print('x')\n" * 200}
    old = AIMessage(content=long_text, tool_calls=[{"id": "c1", "name": "run_script", "args": big_args}],
                    additional_kwargs={"reasoning_content": "思考" * 800})
    fresh = AIMessage(content="最近一条", additional_kwargs={"reasoning_content": "也要剥掉"})
    out, dropped = _slim_history([old, fresh], keep_ai=1, batch=1)

    assert dropped["reasoning"] > 0 and dropped["args"] > 0
    assert "reasoning_content" not in (out[0].additional_kwargs or {})
    assert "正文已折叠" in out[0].content
    assert out[0].tool_calls[0]["args"].get("_trimmed")
    assert out[1].content == "最近一条"                    # 最近一条正文不动
    assert "reasoning_content" not in (out[1].additional_kwargs or {})


def test_compact_works_inside_one_long_turn():
    """单轮里几百次工具调用时, 压缩必须真的生效 (以前找不到 HumanMessage 边界就放弃了)。"""
    from rangers.agent_chat.graph import _compact_messages

    messages = [HumanMessage(content="go")]
    for i in range(120):
        messages.append(AIMessage(content="", tool_calls=[{"id": f"c{i}", "name": "t", "args": {}}]))
        messages.append(ToolMessage(content="x" * 4000, tool_call_id=f"c{i}", name="t"))
    out, dropped, _dropped_msgs = _compact_messages(messages, keep=12)
    assert dropped > 0 and len(out) <= 13
    assert out[0].content.startswith("【上下文已压缩】")
    assert not isinstance(out[1], ToolMessage)                     # 开头不能是孤儿工具结果
    ids = {c["id"] for m in out if isinstance(m, AIMessage) for c in (m.tool_calls or [])}
    assert all(m.tool_call_id in ids for m in out if isinstance(m, ToolMessage))




def test_compact_note_carries_deterministic_digest(repo):
    """压缩后的提示要带"库里的事实摘要"(已确认/未完成/计划), 不靠模型编。"""
    from rangers.agent_chat.graph import _compact_messages, _run_digest

    fid = repo.add_finding("越权读取评课记录", "auth", evidence=[])
    repo.db.execute("UPDATE finding SET status='confirmed' WHERE id=?", (fid,))
    repo.add_task("t-open", "domain", "auth-agent", "认证测试")
    repo.db.commit()

    digest = _run_digest(repo)
    assert "已确认" in digest and fid in digest
    assert "t-open" in digest

    messages = [HumanMessage(content="go")]
    for i in range(40):
        messages += [AIMessage(content="a" * 900), HumanMessage(content=f"q{i}")]
    out, dropped, _dropped_msgs = _compact_messages(messages, keep=6)
    assert dropped > 0 and out[0].content.startswith("【上下文已压缩】")
    assert digest.startswith("已确认")            # 摘要独立生成, 由调用方放到末尾


def test_session_window_is_clamped_to_provider_limit(repo, tmp_path):
    """会话选 1M、厂商实际 256K 时必须按 256K 算, 否则压缩永远不触发。"""
    from rangers.config import LLMProvider

    cfg = RangersConfig()
    cfg.llm.providers["ds"] = LLMProvider(url="https://api.deepseek.com", model="deepseek-flash",
                                          context_window=262144)
    s = ChatSession(repo, tmp_path, cfg, workflow=True)
    s.model_spec = "ds:deepseek-flash"
    s.context_window = 1_048_576
    assert s._effective_window() == 262144
    s.context_window = 131072
    assert s._effective_window() == 131072      # 会话设得比厂商小 → 用会话的


def test_slim_history_folds_in_batches_to_protect_cache():
    """旧正文/参数要攒够一批再折: 每步折一条会让中段前缀一直变, 缓存永远命中不了。"""
    from rangers.agent_chat.graph import _slim_history

    def mk(i):
        return AIMessage(content="x" * 900, id=f"m{i}",
                         tool_calls=[{"id": f"c{i}", "name": "run_script", "args": {"code": "y" * 900}}])

    few = [mk(i) for i in range(3)] + [AIMessage(content="fresh", id="fresh")]
    _, dropped = _slim_history(few, keep_ai=1, batch=8)
    assert dropped["content"] == 0 and dropped["args"] == 0     # 攒不够, 不动

    many = [mk(i) for i in range(9)] + [AIMessage(content="fresh", id="fresh")]
    _, dropped = _slim_history(many, keep_ai=1, batch=8)
    assert dropped["content"] > 0 and dropped["args"] > 0


def test_compact_trigger_prefers_cost_line():
    """成本线必须能压过热缓存的保护: 连续对话 idle<600s 时也要压。"""
    from rangers.agent_chat.graph import _should_compact

    assert _should_compact(450_000, 1_048_576, 300_000, idle=20) is True   # 成本线, 热缓存也压
    assert _should_compact(200_000, 1_048_576, 300_000, idle=20) is False
    assert _should_compact(1_000_000, 1_048_576, 0, idle=20) is False     # 95-98% 且热缓存 → 缓一缓
    assert _should_compact(1_000_000, 1_048_576, 0, idle=3600) is True    # 冷缓存 → 压
    assert _should_compact(1_030_000, 1_048_576, 0, idle=20) is True      # >=98%, 热缓存也压
    assert _should_compact(940_000, 1_048_576, 0, idle=20) is False        # 90% 热缓存 → 不压
    assert _should_compact(940_000, 1_048_576, 0, idle=3600) is False      # 未到 95%, 冷也不压


def test_state_card_is_independent_from_history(repo):
    """状态卡从库里取事实: 已确认/当前进度/待办, 压缩多少次都在。"""
    from rangers.agent_chat.graph import _state_card

    fid = repo.add_finding("越权读取评课记录", "auth", evidence=[])
    repo.db.execute("UPDATE finding SET status='confirmed' WHERE id=?", (fid,))
    repo.add_task("t-open", "domain", "auth-agent", "认证测试")
    repo.db.commit()

    card = _state_card(repo, [AIMessage(content="正在验证注册接口的 userType 是否可控")])
    assert "当前进度" in card and "userType" in card
    assert fid in card and "已确认" in card
    assert "t-open" in card and "待办" in card


def test_compact_line_is_min_of_cap_and_window_ratio():
    """触发线 = min(绝对上限, 窗口×比例): 换小窗口自动降, 换大窗口成本兜底。"""
    from rangers.agent_chat.graph import _should_compact

    assert _should_compact(700_000, 1_048_576, 700_000, 20, 0.7) is True
    assert _should_compact(690_000, 1_048_576, 700_000, 20, 0.7) is False
    # 256K 窗口: 0.7 → 183.5K, 不再等 700K
    assert _should_compact(190_000, 262_144, 700_000, 20, 0.7) is True
    assert _should_compact(180_000, 262_144, 700_000, 20, 0.7) is False
    # 4M 窗口: 仍由 700K 绝对上限兜住
    assert _should_compact(700_000, 4_194_304, 700_000, 20, 0.7) is True
    assert _should_compact(690_000, 4_194_304, 700_000, 20, 0.7) is False


def test_large_tool_output_is_digested_not_pasted():
    """源头控水: 大输出进上下文时只留结构摘要(+条数/字段/样例), 原文可回读。"""
    import json as _json

    from rangers.core.runtime import shrink_tool_content

    payload = _json.dumps({"count": 423, "items": [
        {"id": f"item-{i}", "class": "idor", "status": "pending",
         "note": "x" * 200} for i in range(423)]})
    out = shrink_tool_content(payload, "t-big")
    data = _json.loads(out)
    assert data["execution_id"] == "t-big"
    assert data["total_characters"] == len(payload)
    assert "list 423" in data["digest"]           # 条数看得见
    assert "idor" in data["digest"]               # 样例值看得见
    assert len(out) < 1500                         # 进上下文的部分很小
    assert "tool_result_read" in out               # 细节靠回读

    assert shrink_tool_content('{"ok":true}', "t-small") == '{"ok":true}'   # 小结果不动


def test_tool_table_does_not_grow_after_tool_search(repo, tmp_path):
    """tool_search 之后不能再"补绑"工具: 工具表在请求第 0 位, 增删会让前缀全废。"""
    from langchain_core.messages import AIMessage

    class Recorder(ScriptedModel):
        bound: list = Field(default_factory=list)
        snapshots: list = Field(default_factory=list)

        def bind_tools(self, tools, **kwargs):
            self.bound = [t.name for t in tools]
            self.snapshots.append(tuple(self.bound))
            return self

    script = [
        AIMessage(content="", tool_calls=[{"id": "c1", "name": "tool_search",
                                           "args": {"query": "sqlmap"}}]),
        AIMessage(content="done"),
    ]
    model = Recorder(script=script)
    agent = build_chat_agent(RangersConfig(), repo, tmp_path, model=model, force_test=True)
    asyncio.run(agent.ainvoke({"messages": [HumanMessage(content="go")], "goal_scope": "turn"}))
    assert len(model.snapshots) >= 2
    assert len({len(s) for s in model.snapshots}) == 1          # 大小不变
    assert model.snapshots[0] == model.snapshots[-1]            # 顺序也不变


def test_prefix_audit_points_at_the_break():
    """前缀审计: 能指出断点是"工具/系统提示/历史改写"里的哪一类。"""
    from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage

    from rangers.agent_chat.graph import _describe_prefix_break, _prefix_signature

    S, H = SystemMessage(content="sys"), HumanMessage(content="go")
    pair = [AIMessage(content="", tool_calls=[{"id": "c1", "name": "t", "args": {}}]),
            ToolMessage(content="ok", tool_call_id="c1")]
    base = [S, H] + pair
    sig = lambda ms, tools=("t",): _prefix_signature(ms, [{"name": x} for x in tools])  # noqa: E731

    prev = sig(base)
    assert _describe_prefix_break(prev, sig(base + pair)) == ""        # 纯追加
    assert "工具定义" in _describe_prefix_break(prev, sig(base, ("t", "u")))
    assert "系统提示" in _describe_prefix_break(prev, sig([SystemMessage(content="sys2")] + base[1:]))

    rewritten = [S, H, AIMessage(content="", tool_calls=[{"id": "c1", "name": "t", "args": {}}]),
                 ToolMessage(content="changed", tool_call_id="c1"), *pair]
    assert "被改写" in _describe_prefix_break(prev, sig(rewritten))


def test_tool_table_does_not_grow_after_tool_search(repo, tmp_path):
    """tool_search 之后不能再"补绑"工具: 工具表在请求第 0 位, 增删会让前缀全废。"""
    from langchain_core.messages import AIMessage

    class Recorder(ScriptedModel):
        bound: list = Field(default_factory=list)
        snapshots: list = Field(default_factory=list)

        def bind_tools(self, tools, **kwargs):
            self.bound = [t.name for t in tools]
            self.snapshots.append(tuple(self.bound))
            return self

    script = [
        AIMessage(content="", tool_calls=[{"id": "c1", "name": "tool_search",
                                           "args": {"query": "sqlmap"}}]),
        AIMessage(content="done"),
    ]
    model = Recorder(script=script)
    agent = build_chat_agent(RangersConfig(), repo, tmp_path, model=model, force_test=True)
    asyncio.run(agent.ainvoke({"messages": [HumanMessage(content="go")], "goal_scope": "turn"}))
    assert len(model.snapshots) >= 2
    assert len({len(s) for s in model.snapshots}) == 1          # 大小不变
    assert model.snapshots[0] == model.snapshots[-1]            # 顺序也不变


def test_prefix_audit_points_at_the_break():
    """前缀审计: 能指出断点是"工具/系统提示/历史改写"里的哪一类。"""
    from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage

    from rangers.agent_chat.graph import _describe_prefix_break, _prefix_signature

    S, H = SystemMessage(content="sys"), HumanMessage(content="go")
    pair = [AIMessage(content="", tool_calls=[{"id": "c1", "name": "t", "args": {}}]),
            ToolMessage(content="ok", tool_call_id="c1")]
    base = [S, H] + pair
    sig = lambda ms, tools=("t",): _prefix_signature(ms, [{"name": x} for x in tools])  # noqa: E731

    prev = sig(base)
    assert _describe_prefix_break(prev, sig(base + pair)) == ""        # 纯追加
    assert "工具定义" in _describe_prefix_break(prev, sig(base, ("t", "u")))
    assert "系统提示" in _describe_prefix_break(prev, sig([SystemMessage(content="sys2")] + base[1:]))

    rewritten = [S, H, AIMessage(content="", tool_calls=[{"id": "c1", "name": "t", "args": {}}]),
                 ToolMessage(content="changed", tool_call_id="c1"), *pair]
    assert "被改写" in _describe_prefix_break(prev, sig(rewritten))


def test_knowledge_read_is_not_gutted_by_water_control():
    """知识小节是要逐字读的: 4K 阈值不能把它压成结构摘要。"""
    from rangers.core.runtime import TOOL_CONTEXT_LIMITS, shrink_tool_content

    section = '{"source": "knowledge/01-sqli.md", "section_id": "2.1", "text": "' + "payload' " * 1200 + '"}'
    assert len(section) > 4000
    assert shrink_tool_content(section, "t-1",
                               max_chars=TOOL_CONTEXT_LIMITS["knowledge_read"]) == section
    # 整篇 20KB 仍然会被压(并提示按小节读), 但预算是 12K 而不是 4K
    full = '{"text": "' + "x" * 30000 + '"}'
    out = shrink_tool_content(full, "t-2", max_chars=TOOL_CONTEXT_LIMITS["knowledge_read"])
    assert '"digest"' in out


def test_compaction_keeps_system_and_shrinks_state(repo, tmp_path):
    """压缩必须: ① 保留 system 提示 ② 真正把旧消息从 state 删掉(否则每步重压)。"""
    from langchain_core.messages import SystemMessage

    from langchain_core.messages import SystemMessage

    from rangers.agent_chat.graph import _compact_messages
    from rangers.config import RuntimeConfig

    msgs = [SystemMessage(content="SYS")]
    for i in range(60):
        msgs += [HumanMessage(content=f"q{i}"), AIMessage(content="a")]
    out, dropped, dropped_msgs = _compact_messages(msgs, keep=8)
    assert isinstance(out[0], SystemMessage) and out[0].content == "SYS"
    assert dropped > 0 and len(dropped_msgs) == dropped
    assert len(out) <= 10

    # 图里真的会把 state 缩回去
    class Rec(ScriptedModel):
        def bind_tools(self, tools, **kwargs):
            return self

    model = Rec(script=[AIMessage(content="ok")] * 4)
    cfg = RangersConfig(runtime=RuntimeConfig(compact_at_tokens=200))
    agent = build_chat_agent(cfg, repo, tmp_path, model=model, force_test=True,
                             context_window=100_000)
    before = [SystemMessage(content="S")] + [
        m for i in range(40) for m in (HumanMessage(content=f"q{i}" * 20),
                                       AIMessage(content="a" * 20))]
    result = asyncio.run(agent.ainvoke({"messages": before, "goal_scope": "turn"}))
    after = result["messages"]
    assert len(after) < len(before)                    # state 收缩了(不会每步重压)
    # 请求本身必须始终带着 system 提示(压缩不能把它切掉)
    sent = model.seen[0]
    assert isinstance(sent[0], SystemMessage) and sent[0].content.strip()


def test_compaction_keeps_system_and_shrinks_state(repo, tmp_path):
    """压缩必须: ① 保留 system 提示 ② 真正把旧消息从 state 删掉(否则每步重压)。"""
    from langchain_core.messages import SystemMessage

    from langchain_core.messages import SystemMessage

    from rangers.agent_chat.graph import _compact_messages
    from rangers.config import RuntimeConfig

    msgs = [SystemMessage(content="SYS")]
    for i in range(60):
        msgs += [HumanMessage(content=f"q{i}"), AIMessage(content="a")]
    out, dropped, dropped_msgs = _compact_messages(msgs, keep=8)
    assert isinstance(out[0], SystemMessage) and out[0].content == "SYS"
    assert dropped > 0 and len(dropped_msgs) == dropped
    assert len(out) <= 10

    # 图里真的会把 state 缩回去
    class Rec(ScriptedModel):
        def bind_tools(self, tools, **kwargs):
            return self

    model = Rec(script=[AIMessage(content="ok")] * 4)
    cfg = RangersConfig(runtime=RuntimeConfig(compact_at_tokens=200))
    agent = build_chat_agent(cfg, repo, tmp_path, model=model, force_test=True,
                             context_window=100_000)
    before = [SystemMessage(content="S")] + [
        m for i in range(40) for m in (HumanMessage(content=f"q{i}" * 20),
                                       AIMessage(content="a" * 20))]
    result = asyncio.run(agent.ainvoke({"messages": before, "goal_scope": "turn"}))
    after = result["messages"]
    assert len(after) < len(before)                    # state 收缩了(不会每步重压)
    # 请求本身必须始终带着 system 提示(压缩不能把它切掉)
    sent = model.seen[0]
    assert isinstance(sent[0], SystemMessage) and sent[0].content.strip()


def test_compaction_does_not_repeat_every_step(repo, tmp_path):
    """一次任务里只该压一次: state 收缩后不会再超阈值(以前每步都重压)。"""
    from rangers.agent_chat.graph import build_chat_agent as _b
    from rangers.config import RuntimeConfig

    big = "填充" * 400

    class Rec(ScriptedModel):
        def bind_tools(self, tools, **kwargs):
            return self

    script = []
    for i in range(4):
        script += [AIMessage(content="", tool_calls=[{"id": f"c{i}", "name": "http_request",
                                                      "args": {"method": "GET",
                                                               "url": "http://127.0.0.1:9/x"}}])]
    script += [AIMessage(content="done")]
    model = Rec(script=script)
    cfg = RangersConfig(runtime=RuntimeConfig(compact_at_tokens=20_000))
    agent = _b(cfg, repo, tmp_path, model=model, force_test=True, context_window=50_000)

    history = [HumanMessage(content="start")]
    for i in range(40):
        history += [HumanMessage(content=f"q{i} {big}"), AIMessage(content=f"a{i} {big}")]
    asyncio.run(agent.ainvoke({"messages": history, "goal_scope": "turn"}))

    events = repo.db.execute("SELECT COUNT(*) FROM event WHERE kind='ctx.compacted'").fetchone()[0]
    assert events == 1, f"压缩发生了 {events} 次"


def test_compaction_checkpoint_is_the_compacted_history(repo, tmp_path):
    """恢复点必须写压缩后的历史。

    真实事故: run_agent 先 save_checkpoint(全量) 再压缩, 下一轮 chat_service
    又从 checkpoint 捞回全量 → 每轮重压一次(实测 42 次)、前缀每轮都变
    (67 次 cache_break), 压缩等于没做。
    """
    from rangers.agent_chat.graph import build_chat_agent as _b
    from rangers.config import RuntimeConfig
    from rangers.core.runtime import load_checkpoint

    big = "填充" * 400

    class Rec(ScriptedModel):
        def bind_tools(self, tools, **kwargs):
            return self

    model = Rec(script=[AIMessage(content="done")])
    cfg = RangersConfig(runtime=RuntimeConfig(compact_at_tokens=20_000))
    agent = _b(cfg, repo, tmp_path, model=model, force_test=True, context_window=50_000)

    history = [HumanMessage(content="start")]
    for i in range(40):
        history += [HumanMessage(content=f"q{i} {big}"), AIMessage(content=f"a{i} {big}")]
    asyncio.run(agent.ainvoke({"messages": history, "goal_scope": "turn"}))

    restored = load_checkpoint(repo)
    assert restored, "压缩后必须留下恢复点"
    assert len(restored) < len(history), (
        f"恢复点仍是全量历史 ({len(restored)} >= {len(history)}) — 下一轮会重新压一遍")


def test_second_turn_starts_from_compacted_history(repo, tmp_path):
    """第二轮用恢复点当历史 (chat_service 就是这么做的) 时, 不该再压一次。"""
    from rangers.agent_chat.graph import build_chat_agent as _b
    from rangers.config import RuntimeConfig
    from rangers.core.runtime import load_checkpoint

    big = "填充" * 400

    class Rec(ScriptedModel):
        def bind_tools(self, tools, **kwargs):
            return self

    model = Rec(script=[AIMessage(content="done"), AIMessage(content="done")])
    cfg = RangersConfig(runtime=RuntimeConfig(compact_at_tokens=20_000))
    agent = _b(cfg, repo, tmp_path, model=model, force_test=True, context_window=50_000)

    history = [HumanMessage(content="start")]
    for i in range(40):
        history += [HumanMessage(content=f"q{i} {big}"), AIMessage(content=f"a{i} {big}")]
    asyncio.run(agent.ainvoke({"messages": history, "goal_scope": "turn"}))

    follow = load_checkpoint(repo) + [HumanMessage(content="继续")]
    asyncio.run(agent.ainvoke({"messages": follow, "goal_scope": "turn"}))

    events = repo.db.execute("SELECT COUNT(*) FROM event WHERE kind='ctx.compacted'").fetchone()[0]
    assert events == 1, f"第二轮又压了一次 (共 {events} 次) — 每轮重压, 缓存和钱都白花"


def test_cache_metrics_use_provider_input_tokens(repo, tmp_path):
    """命中率的分母必须是厂商回的 input_tokens, 不是我们自己的估算。

    以前拿 estimated_input 当分母: 估算偏高 54%, 同一个请求显示 60% 命中
    (真实 93.6%), 于是又去"优化"一个并不存在的问题。
    """
    model = ScriptedModel(script=[AIMessage(content="ok", usage_metadata={
        "input_tokens": 1000, "output_tokens": 10, "total_tokens": 1010,
        "input_token_details": {"cache_read": 900}})])
    agent = build_chat_agent(RangersConfig(), repo, tmp_path, model=model, force_test=True)
    asyncio.run(agent.ainvoke({"messages": [HumanMessage(content="hello " * 500)]}))

    row = repo.db.execute(
        "SELECT payload_json FROM event WHERE kind='llm.cache' ORDER BY rowid DESC LIMIT 1"
    ).fetchone()
    data = json.loads(row[0])
    assert data["cache_hit"] == 900 and data["cache_miss"] == 100
    assert data["input_tokens"] == 1000


def test_prefix_audit_ignores_ephemeral_tail_blocks():
    """尾部注入块每步都变, 不算"历史被改写" —— 否则每步都误报缓存断裂。"""
    from langchain_core.messages import SystemMessage

    from rangers.agent_chat.graph import (
        _describe_prefix_break, _prefix_signature, _with_late_context)

    base = [SystemMessage(content="SYS"), HumanMessage(content="q"), AIMessage(content="a")]
    first = _with_late_context(base, "[Live turn state] 第 1 步")
    first = _with_late_context(first, "[Workspace records] 记录 v1")
    second = _with_late_context(base + [HumanMessage(content="q2")], "[Live turn state] 第 2 步")
    second = _with_late_context(second, "[Workspace records] 记录 v2")

    reason = _describe_prefix_break(_prefix_signature(first, []), _prefix_signature(second, []))
    assert reason == "", reason


def test_cache_metrics_use_provider_input_tokens(repo, tmp_path):
    """命中率的分母必须是厂商回的 input_tokens, 不是我们自己的估算。

    以前拿 estimated_input 当分母: 估算偏高 54%, 同一个请求显示 60% 命中
    (真实 93.6%), 于是又去"优化"一个并不存在的问题。
    """
    model = ScriptedModel(script=[AIMessage(content="ok", usage_metadata={
        "input_tokens": 1000, "output_tokens": 10, "total_tokens": 1010,
        "input_token_details": {"cache_read": 900}})])
    agent = build_chat_agent(RangersConfig(), repo, tmp_path, model=model, force_test=True)
    asyncio.run(agent.ainvoke({"messages": [HumanMessage(content="hello " * 500)]}))

    row = repo.db.execute(
        "SELECT payload_json FROM event WHERE kind='llm.cache' ORDER BY rowid DESC LIMIT 1"
    ).fetchone()
    data = json.loads(row[0])
    assert data["cache_hit"] == 900 and data["cache_miss"] == 100
    assert data["input_tokens"] == 1000


def test_prefix_audit_ignores_ephemeral_tail_blocks():
    """尾部注入块每步都变, 不算"历史被改写" —— 否则每步都误报缓存断裂。"""
    from langchain_core.messages import SystemMessage

    from rangers.agent_chat.graph import (
        _describe_prefix_break, _prefix_signature, _with_late_context)

    base = [SystemMessage(content="SYS"), HumanMessage(content="q"), AIMessage(content="a")]
    first = _with_late_context(base, "[Live turn state] 第 1 步")
    first = _with_late_context(first, "[Workspace records] 记录 v1")
    second = _with_late_context(base + [HumanMessage(content="q2")], "[Live turn state] 第 2 步")
    second = _with_late_context(second, "[Workspace records] 记录 v2")

    reason = _describe_prefix_break(_prefix_signature(first, []), _prefix_signature(second, []))
    assert reason == "", reason


def test_cache_summary_prefers_events_with_real_input_tokens(repo):
    """界面上的「缓存 xx%」用真实 input_tokens 口径, 旧事件只在没有新事件时才回退。

    旧事件的 miss = 我们的估算 - 命中 (估算偏高 54%), 混进来命中率会凭空掉一半。
    """
    from rangers.core.diagnostics import cache_summary

    for hit, miss in ((900, 100), (950, 50), (0, 1200), (980, 20)):
        repo.add_event("llm.cache", {"role": "chat", "cache_hit": hit, "cache_miss": miss,
                                     "input_tokens": hit + miss})
    repo.add_event("llm.cache", {"role": "legacy", "cache_hit": 10, "cache_miss": 5000})

    data = cache_summary(repo)
    assert data["samples"] == 4 and not data["stale"]          # 旧事件不计入
    assert data["hit"] == 2830 and data["miss"] == 1370
    assert data["last"] == {"hit": 980, "miss": 20, "input": 1000, "rate": 98.0}
    assert data["recent"]["rate"] == 67.4


def test_cache_summary_falls_back_to_legacy_events(repo):
    """老工作区一条新事件都没有时不能显示 0% —— 退回旧口径, 并标记 stale。"""
    from rangers.core.diagnostics import cache_summary

    repo.add_event("llm.cache", {"role": "chat", "cache_hit": 300, "cache_miss": 100})
    data = cache_summary(repo)
    assert data["stale"] is True and data["rate"] == 75.0 and data["samples"] == 1


def test_cache_summary_prefers_events_with_real_input_tokens(repo):
    """界面上的「缓存 xx%」用真实 input_tokens 口径, 旧事件只在没有新事件时才回退。

    旧事件的 miss = 我们的估算 - 命中 (估算偏高 54%), 混进来命中率会凭空掉一半。
    """
    from rangers.core.diagnostics import cache_summary

    for hit, miss in ((900, 100), (950, 50), (0, 1200), (980, 20)):
        repo.add_event("llm.cache", {"role": "chat", "cache_hit": hit, "cache_miss": miss,
                                     "input_tokens": hit + miss})
    repo.add_event("llm.cache", {"role": "legacy", "cache_hit": 10, "cache_miss": 5000})

    data = cache_summary(repo)
    assert data["samples"] == 4 and not data["stale"]          # 旧事件不计入
    assert data["hit"] == 2830 and data["miss"] == 1370
    assert data["last"] == {"hit": 980, "miss": 20, "input": 1000, "rate": 98.0}
    assert data["recent"]["rate"] == 67.4


def test_cache_summary_falls_back_to_legacy_events(repo):
    """老工作区一条新事件都没有时不能显示 0% —— 退回旧口径, 并标记 stale。"""
    from rangers.core.diagnostics import cache_summary

    repo.add_event("llm.cache", {"role": "chat", "cache_hit": 300, "cache_miss": 100})
    data = cache_summary(repo)
    assert data["stale"] is True and data["rate"] == 75.0 and data["samples"] == 1


def test_chat_session_forwards_live_cache_event(repo, tmp_path):
    """图里发的 ("cache", …) 必须原样变成 SSE 的 cache 事件 —— 界面那颗胶囊靠它实时跳。"""
    from rangers.desktop.chat_service import ChatSession

    session = ChatSession(repo, tmp_path, RangersConfig())
    session.auto_drive = True
    seen: list[dict] = []
    session._emit = lambda ev: seen.append(ev)   # 只验转发, 不落盘

    class FakeAgent:
        async def astream(self, *args, **kwargs):
            yield ("custom", ("cache", {"hit": 900, "miss": 100,
                                        "input": 1000, "role": "chat"}))

    asyncio.run(session._astream(FakeAgent(), [], 0))
    cache = [e for e in seen if e.get("type") == "cache"]
    assert cache and cache[-1]["hit"] == 900 and cache[-1]["miss"] == 100
