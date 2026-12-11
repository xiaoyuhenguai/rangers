"""协作运行时: 确定性 planner + 并发 worker 池。

- planner 把"未完成的任务 × 计划项"归并成一条 role intent (按 task 去重);
- worker 从意图队列原子认领, 用现有角色执行器或子 Agent 执行;
- 每个 worker 独立上下文/独立 run, 不占 workspace 独占 lease, 不写交互 checkpoint;
- 租约心跳、失败重试、取消与状态查询全部走 core.intents。
"""
from __future__ import annotations

import asyncio
import contextvars
import json
import threading
import time
from contextvars import ContextVar
from pathlib import Path
from typing import Callable

from rangers.agents import CAPABILITY_EXECUTORS
from rangers.config import RangersConfig
from rangers.core import intents
from rangers.core.agents import get_agent
from rangers.core.state import StateRepo, utcnow
from rangers.graph.nodes import RangersApp

TERMINAL_TASK = {"done", "skipped"}

# 当前正在执行的意图; spawn_agent 用它建立父子关系与深度限制。
CURRENT_INTENT: ContextVar[dict | None] = ContextVar("rangers_intent", default=None)


# 连接层失败的特征串 (与 agents/domain.BLOCKED_HINTS 同源, 但去掉 timeout ——
# 那是执行超时, 不一定是目标在拒连)。
_REFUSAL_MARKERS = ("server disconnected", "connection reset", "connection refused",
                    "remote protocol", "eof occurred", "temporarily unavailable",
                    "too many requests", "probeblocked")


def _is_target_refusal(exc: Exception) -> bool:
    """这个失败是不是"目标在拒连"。

    执行器抛出的 ProbeBlocked 常被上一层包成 RuntimeError("... ProbeBlocked(...)"),
    只判 isinstance 会漏 —— 漏判的代价是任务回队重试, 也就是再撞一次封禁。
    """
    try:
        from rangers.agents.domain import ProbeBlocked
        if isinstance(exc, ProbeBlocked):
            return True
    except Exception:
        pass
    text = f"{type(exc).__name__}: {exc}".lower()
    return any(marker in text for marker in _REFUSAL_MARKERS)


class CollaborativeRunner:
    def __init__(self, repo: StateRepo, ws: Path, cfg: RangersConfig, *,
                 executors: dict | None = None, poll_seconds: float = 0.5,
                 planner_seconds: float = 5.0, decision_planner: bool = True,
                 planner_agent_id: str = "", planner_cooldown: float = 60.0):
        self.repo = repo
        self.ws = Path(ws)
        self.cfg = cfg
        self.db_path = repo.db_path
        self.executors = executors or CAPABILITY_EXECUTORS
        self.poll_seconds = max(0.05, poll_seconds)
        self.planner_seconds = max(0.5, planner_seconds)
        self.decision_planner = bool(decision_planner)
        self.planner_agent_id = str(planner_agent_id or "")
        self.planner_cooldown = max(5.0, float(planner_cooldown))
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self.workers = 0
        self._lock = threading.Lock()
        self._agent_sems: dict[str, threading.Semaphore] = {}
        self._cancel_events: dict[str, threading.Event] = {}
        self._last_planner_at = 0.0
        self._last_planner_sig: tuple | None = None
        self.last_plan_count = 0
        # 连续的"目标拒连"计数: 到阈值就整轮停下 —— 一个被封的 IP 上把 400 个复测
        # 任务挨个撞一遍, 只会把封禁一直续着。
        self._blocked_streak = 0
        self.paused_reason = ""

    # ---- planner ----

    def planner_tick(self) -> int:
        """按阶段推进: 只调度当前阶段 pending 的任务, 同阶段内并发入队。

        - 阶段顺序沿用确定性 DAG (`dag.STAGES`), 前序阶段未闭合不会越过;
        - 同一 task 归并 pending 计划项成一条 role intent (dedupe by task);
        - surface/cve/plan 等无计划项的阶段任务单独入队;
        - domain 阶段的任务把关联计划项写进 scope, 由执行器逐项测试。
        """
        from rangers.core import dag

        stage = dag.current_stage(self.repo)
        if stage is None:
            self.last_plan_count = 0
            return 0
        tasks = self.repo.db.execute(
            "SELECT id,title,role FROM task WHERE stage=? AND status IN ('pending','reopened')"
            " ORDER BY rowid", (stage,)).fetchall()
        plan_rows = self.repo.db.execute(
            "SELECT l.task_id, pi.id AS item_id, pi.node_id, pi.vuln_class"
            " FROM plan_item pi JOIN task_plan_link l ON l.item_id=pi.id"
            " WHERE pi.status='pending' ORDER BY pi.updated_at").fetchall()
        by_task: dict[str, list] = {}
        for row in plan_rows:
            by_task.setdefault(row["task_id"], []).append(row)

        created = 0
        for task in tasks:
            dedupe = f"task:{task['id']}"
            # 连续 3 个意图都失败 → 标记 blocked, 不再无限重试拖住整个阶段。
            recent = self.repo.db.execute(
                "SELECT status FROM agent_intent WHERE dedupe_key=?"
                " ORDER BY created_at DESC LIMIT 3", (dedupe,)).fetchall()
            if len(recent) >= 3 and all(r["status"] == "failed" for r in recent):
                changed = self.repo.db.execute(
                    "UPDATE task SET status='blocked', updated_at=?"
                    " WHERE id=? AND status IN ('pending','reopened')",
                    (utcnow(), task["id"])).rowcount
                self.repo.db.commit()
                if changed:
                    self.repo.add_event("collab.task_blocked", {
                        "task": task["id"], "stage": stage,
                        "reason": "连续 3 个意图失败, 已停止自动重试"})
                continue
            items = by_task.get(task["id"], [])
            if items:
                summary = (f"{task['title']} · {len(items)} 个计划项 "
                           f"({', '.join(sorted({r['vuln_class'] for r in items}))})")
                detail = ("只执行这一个任务, 完成后用 record_ledger / record_finding 写回证据, "
                          "最后 task_complete 收口。计划项: "
                          + ", ".join(r["item_id"] for r in items))
                scope = {"task_id": task["id"], "stage": stage,
                         "plan_items": [r["item_id"] for r in items],
                         "node_ids": [r["node_id"] for r in items],
                         "vuln_classes": [r["vuln_class"] for r in items]}
            else:
                summary = f"{task['title']} ({stage})"
                detail = ("只执行这一个任务, 完成后用 record_ledger / record_finding 写回证据, "
                          "最后 task_complete 收口。")
                scope = {"task_id": task["id"], "stage": stage}
            result = intents.enqueue(
                self.db_path, kind="role", summary=summary, detail=detail,
                scope=scope, priority=60, task_id=task["id"],
                dedupe_key=dedupe, created_by="planner")
            if not result["deduped"]:
                created += 1
                self.repo.add_event("collab.intent", {
                    "intent": result["id"], "kind": "role", "task": task["id"],
                    "stage": stage, "summary": summary[:300]})
        self.last_plan_count = created
        return created

    # ---- 决策规划 Agent ----

    def _planner_agent(self) -> dict | None:
        """优先用用户自定义的 planner Agent; 否则用内置 'planner'。"""
        if self.planner_agent_id:
            spec = get_agent(self.planner_agent_id)
            return spec if spec and spec.get("enabled", True) else None
        from rangers.core.agents import worker_agents
        for spec in worker_agents():
            if spec.get("kind") == "custom" and spec.get("agent_type") == "planner":
                return spec
        spec = get_agent("planner")
        return spec if spec and spec.get("enabled", True) else None

    def _planner_signature(self, stage: str) -> tuple:
        def count(sql: str) -> int:
            row = self.repo.db.execute(sql).fetchone()
            return int(row[0] if row else 0)
        return (stage,
                count("SELECT COUNT(*) FROM plan_item"),
                count("SELECT COUNT(*) FROM finding"),
                count("SELECT COUNT(*) FROM surface_node"),
                count("SELECT COUNT(*) FROM task"))

    def decision_tick(self) -> int:
        """状态变化时入队一次决策规划意图; 由 planner Agent 补充测试点/委派子任务。"""
        if not self.decision_planner:
            return 0
        from rangers.core import dag
        stage = dag.current_stage(self.repo)
        if stage not in ("plan", "domain"):
            return 0
        now = time.time()
        if now - self._last_planner_at < self.planner_cooldown:
            return 0
        signature = self._planner_signature(stage)
        if signature == self._last_planner_sig:
            return 0
        # 没有任何"未纳入计划"的候选 → 决策 AI 无事可做, 别花钱让它复述一遍计划。
        # 实测: 计划阶段已把 route×class 全部铺满, 423 条计划下 planner 每轮都是空转。
        try:
            from rangers.core import planning
            ctx = planning.plan_context(self.repo)
            candidates = ctx.get("candidates") or []
            planned_total = sum((ctx.get("by_status") or {}).values())
            suspicious = (planning.audit_plans(self.repo).get("suspicious") or []
                          if not candidates else [])
            # 只有"计划已经铺过、且没有新候选、也没有可疑项"才算无事可做;
            # 计划表为空时是首轮规划, 必须让它跑。
            if planned_total and not candidates and not suspicious:
                self._last_planner_sig = signature
                self.repo.add_event("collab.planner_skip", {"stage": stage,
                                                            "reason": "no candidates / nothing to audit"})
                return 0
        except Exception:
            pass
        spec = self._planner_agent()
        if spec is None:
            return 0
        result = intents.enqueue(
            self.db_path, kind="planner",
            summary=f"决策规划 · {stage}",
            detail=("读取攻击面/计划/发现, 补充未覆盖的测试点; 需要独立验证时委派子 Agent。"
                    "只做规划, 不直接对目标发测试请求。"),
            scope={"agent_id": spec["id"], "stage": stage},
            priority=55, dedupe_key=f"planner:{stage}", created_by="planner",
            max_attempts=1)
        if result["deduped"]:
            return 0
        self._last_planner_at = now
        self._last_planner_sig = signature
        self.repo.add_event("collab.planner_agent", {
            "intent": result["id"], "agent": spec["id"], "stage": stage})
        return 1

    # ---- worker ----

    def _role_agent(self, task: dict) -> dict | None:
        """查找接管该阶段角色的自定义执行型 Agent (worker/reporter/retester)。"""
        role = str(task.get("role") or "")
        if not role:
            return None
        wanted = {role, role.removesuffix("-agent")}
        from rangers.core.agents import list_agents
        for spec in list_agents():
            if spec.get("kind") != "custom" or not spec.get("enabled", True):
                continue
            if spec.get("agent_type") not in ("worker", "reporter", "retester"):
                continue
            if (str(spec.get("role") or "") in wanted
                    or str(spec.get("id") or "") == role):
                return spec
        return None

    def _agent_for_intent(self, intent: dict) -> tuple[str, dict | None]:
        """意图 → (agent 标识, Agent 规格); 用于独立预算/超时/并发上限。"""
        scope = intent.get("scope") or {}
        agent_id = str(scope.get("agent_id") or "")
        if intent["kind"] == "planner":
            spec = get_agent(agent_id) if agent_id else self._planner_agent()
            return (agent_id or (spec or {}).get("id") or ""), spec
        if intent["kind"] == "subagent":
            return agent_id, (get_agent(agent_id) if agent_id else None)
        if intent["kind"] == "role":
            task_id = intent.get("task_id") or scope.get("task_id")
            task = self.repo.get_task(task_id) if task_id else None
            task_data = dict(task) if task else {}
            custom = self._role_agent(task_data) if task_data else None
            if custom is not None:
                return custom["id"], custom
            role = task_data.get("role") or ""
            if role:
                spec = get_agent(f"role:{role}")
                if spec is not None:
                    return (agent_id or f"role:{role}"), spec
            return agent_id, (get_agent(agent_id) if agent_id else None)
        return agent_id, (get_agent(agent_id) if agent_id else None)

    def _agent_semaphore(self, agent_key: str, spec: dict | None) -> threading.Semaphore | None:
        # 内置流程角色模板只作为展示/克隆来源, 不承担并发闸门; 其余 Agent 按自身上限限流。
        if not agent_key or (spec or {}).get("kind") == "role":
            return None
        limit = max(1, min(16, int((spec or {}).get("max_concurrency") or 1)))
        with self._lock:
            sem = self._agent_sems.get(agent_key)
            if sem is None:
                sem = threading.Semaphore(limit)
                self._agent_sems[agent_key] = sem
            return sem

    def _execute_guarded(self, intent: dict, cancel_event: threading.Event,
                         usage: list | None = None) -> dict:
        """把取消事件挂到 ACTIVE_CANCEL, 让 HTTP/脚本等工具在超时/停止时尽快退出。"""
        from rangers.core.runtime import ACTIVE_CANCEL
        token = ACTIVE_CANCEL.set(cancel_event)
        try:
            return self._execute(intent, cancel_event, usage)
        finally:
            ACTIVE_CANCEL.reset(token)

    def _execute_with_timeout(self, intent: dict, spec: dict | None,
                              cancel_event: threading.Event,
                              usage: list | None = None) -> dict:
        timeout = int((spec or {}).get("timeout_seconds") or 0)
        if timeout <= 0:
            return self._execute_guarded(intent, cancel_event, usage)
        box: dict = {}
        ctx = contextvars.copy_context()   # CURRENT_INTENT 等上下文要带进执行线程

        def run():
            try:
                box["result"] = ctx.run(self._execute_guarded, intent, cancel_event, usage)
            except BaseException as exc:  # noqa: BLE001 - 原样回抛给 worker
                box["error"] = exc

        thread = threading.Thread(target=run, daemon=True,
                                  name=f"intent-{intent['id']}-exec")
        thread.start()
        thread.join(timeout)
        if thread.is_alive():
            cancel_event.set()
            raise TimeoutError(f"Agent 超时 ({timeout}s), 已标记失败并释放任务")
        if "error" in box:
            raise box["error"]
        return box.get("result") or {}

    def _execute(self, intent: dict, cancel_event: threading.Event | None = None,
                 usage: list | None = None) -> dict:
        if intent["kind"] == "role":
            task_id = intent.get("task_id") or (intent.get("scope") or {}).get("task_id")
            if not task_id:
                raise ValueError("role intent 缺少 task_id")
            task = self.repo.get_task(task_id)
            if task is None:
                raise ValueError(f"task 不存在: {task_id}")
            if task["status"] in TERMINAL_TASK:
                return {"skipped": True, "reason": f"task already {task['status']}"}
            if task["status"] == "claimed":
                return {"skipped": True, "reason": "task already claimed"}
            task_data = dict(task)
            custom = self._role_agent(task_data)
            if custom is not None:
                return self._run_role_agent(intent, task_data, custom, cancel_event, usage)
            app = RangersApp(self.repo, self.ws, self.cfg, executors=self.executors)
            result = app._run_one_task(task_id)
            if result.get("halted") or result.get("rework"):
                raise RuntimeError(result.get("halted") or result.get("rework") or "task failed")
            return {"task_id": task_id, "result": result}

        if intent["kind"] == "subagent":
            return self._run_subagent(intent, cancel_event, usage)

        if intent["kind"] == "planner":
            return self._run_planner(intent, cancel_event, usage)

        raise ValueError(f"暂不支持的 intent kind: {intent['kind']}")

    def _run_role_agent(self, intent: dict, task: dict, spec: dict,
                        cancel_event=None, usage: list | None = None) -> dict:
        """用注册表里的自定义 Agent 接管一个阶段任务 (协作模式可插拔执行器)。

        仍走同一条纪律: 先认领任务, 用真实工具测试, 由 task_complete 的出口门禁
        决定能否闭合; Agent 必须自己把任务做到 done, 否则本次意图失败回队重试。
        """
        from langchain_core.messages import HumanMessage
        from rangers.agent_chat.graph import build_chat_agent
        from rangers.agent_chat.task_tools import make_task_tools

        task_id = task["id"]
        if not self.repo.claim_task(task_id, task["role"]):
            current = self.repo.get_task(task_id)
            if current is not None and current["status"] in TERMINAL_TASK:
                return {"skipped": True, "reason": f"task already {current['status']}"}
            raise RuntimeError(f"任务 {task_id} 已被其他执行者认领")

        control = make_task_tools(self.repo, self.ws, self.cfg, task_id)
        items = [dict(r) for r in self.repo.db.execute(
            "SELECT pi.id, pi.node_id, pi.vuln_class FROM plan_item pi"
            " JOIN task_plan_link l ON l.item_id=pi.id WHERE l.task_id=?"
            " ORDER BY pi.id", (task_id,)).fetchall()]
        budget = int(spec.get("budget_tokens") or 0)
        spent = intents.agent_tokens(self.db_path, spec["id"]) if budget else 0
        remaining = max(0, budget - spent) if budget else 0
        usage = usage if usage is not None else []
        graph = build_chat_agent(self.cfg, self.repo, self.ws, agent=spec,
                                 lease=False, checkpoint_enabled=False,
                                 collab_tools=True, force_test=True,
                                 cancel_event=cancel_event, extra_tools=control,
                                 max_tokens=remaining, usage_sink=usage)
        plan_text = "\n".join(
            f"- {r['id']} ({r['vuln_class']} @ {r['node_id']})" for r in items) \
            or "- (无计划项, 按角色职责执行)"
        prompt = (
            f"你在协作模式中接管任务 {task_id}。\n"
            f"任务: {task['title']}\n角色: {task['role']} | 阶段: {task['stage']}\n"
            f"计划项:\n{plan_text}\n\n"
            "# 纪律\n"
            f"1. 只操作任务 {task_id}；不要调用 task_next 认领其他任务。\n"
            "2. 所有结论必须有证据：测试过程用 record_ledger 记录，"
            "发现用 record_finding（至少两个不同的真实 traffic_id）。\n"
            "3. 完成后必须调用 task_complete(summary=\"...\") 提交本任务。\n"
            "4. 出口门禁拒绝时按返回的 reason 补齐后重试；无法完成就如实说明阻塞，不要假装完成。\n"
            "5. 对 scope 外目标不要发请求。"
        )
        try:
            result = asyncio.run(graph.ainvoke({"messages": [HumanMessage(content=prompt)]}))
        except BaseException as exc:
            try:
                exc.tokens = sum(usage)
            except Exception:
                pass
            raise
        messages = result.get("messages") or []
        content = ""
        tokens = 0
        for message in messages:
            usage_meta = getattr(message, "usage_metadata", None) or {}
            tokens += int(usage_meta.get("total_tokens") or 0)
            if getattr(message, "type", "") == "ai" and getattr(message, "content", ""):
                content = str(message.content)
        after = self.repo.get_task(task_id)
        if after is None or after["status"] not in TERMINAL_TASK:
            raise RuntimeError(
                f"Agent 未闭合任务 {task_id} (status={after['status'] if after else 'missing'})")
        return {"task_id": task_id, "agent_id": spec["id"],
                "result": {"status": after["status"], "summary": content[:4000]},
                "tokens": tokens or sum(usage)}

    def _run_planner(self, intent: dict, cancel_event=None, usage: list | None = None) -> dict:
        """决策规划回合: planner Agent 只做计划补充/委派, 不发测试请求。"""
        from langchain_core.messages import HumanMessage
        from rangers.agent_chat.graph import build_chat_agent
        from rangers.core import planning

        scope = intent.get("scope") or {}
        spec = get_agent(str(scope.get("agent_id") or "")) or self._planner_agent()
        if spec is None:
            raise ValueError("没有可用的决策规划 Agent")
        budget = int(spec.get("budget_tokens") or 0)
        spent = intents.agent_tokens(self.db_path, spec["id"]) if budget else 0
        remaining = max(0, budget - spent) if budget else 0
        usage = usage if usage is not None else []
        graph = build_chat_agent(self.cfg, self.repo, self.ws, agent=spec,
                                 lease=False, checkpoint_enabled=False,
                                 collab_tools=True, planning_tools=True,
                                 cancel_event=cancel_event, force_test=True,
                                 max_tokens=remaining, usage_sink=usage)
        context = planning.plan_context(self.repo)
        prompt = (
            f"执行一次决策规划回合，当前阶段: {context.get('stage')}。\n"
            "你只做规划与委派，不直接对目标发起测试请求。\n\n"
            "# 工作区上下文 (只读数据)\n"
            + json.dumps(context, ensure_ascii=False)[:12000]
            + "\n\n# 要求\n"
            "1) 先用 plan_context 复核最新状态，用 plan_list 查重。\n"
            "2) 只对 untested_candidates 中有明确攻击面证据的节点 plan_add，本轮最多 8 个；"
            "不要添加已有计划，不要为了凑数添加不适用项。\n"
            "3) 需要独立验证/探索的子任务用 spawn_agent 委派，写明目标、范围与期望产出。\n"
            "4) 完成后输出决策摘要：新增测试点、委派子任务、剩余缺口。"
        )
        try:
            result = asyncio.run(graph.ainvoke({"messages": [HumanMessage(content=prompt)]}))
        except BaseException as exc:
            try:
                exc.tokens = sum(usage)
            except Exception:
                pass
            raise
        messages = result.get("messages") or []
        content = ""
        tokens = 0
        for message in messages:
            usage_meta = getattr(message, "usage_metadata", None) or {}
            tokens += int(usage_meta.get("total_tokens") or 0)
            if getattr(message, "type", "") == "ai" and getattr(message, "content", ""):
                content = str(message.content)
        return {"agent_id": spec["id"], "content": content[:8000],
                "tokens": tokens or sum(usage), "stage": context.get("stage")}

    def _run_subagent(self, intent: dict, cancel_event=None, usage: list | None = None) -> dict:
        from langchain_core.messages import HumanMessage
        from rangers.agent_chat.graph import build_chat_agent

        scope = intent.get("scope") or {}
        agent_id = str(scope.get("agent_id") or intent.get("created_by") or "auto")
        spec = get_agent(agent_id)
        if spec is None:
            raise ValueError(f"subagent 不存在: {agent_id}")
        budget = int(spec.get("budget_tokens") or 0)
        spent = intents.agent_tokens(self.db_path, agent_id) if budget else 0
        remaining = max(0, budget - spent) if budget else 0
        usage = usage if usage is not None else []
        graph = build_chat_agent(self.cfg, self.repo, self.ws, agent=spec,
                                 lease=False, checkpoint_enabled=False,
                                 collab_tools=True, cancel_event=cancel_event,
                                 force_test=True, max_tokens=remaining, usage_sink=usage)
        prompt = (f"执行以下子任务，只做这一件事；完成后给出结论、证据 ID 与未解决条件。\n"
                  f"任务: {intent['summary']}\n"
                  + (f"细节: {intent['detail']}\n" if intent.get("detail") else "")
                  + (f"范围: {json.dumps(scope, ensure_ascii=False)}\n" if scope else ""))
        try:
            result = asyncio.run(graph.ainvoke({"messages": [HumanMessage(content=prompt)]}))
        except BaseException as exc:
            # 失败/预算耗尽/超时也必须把已消耗 token 写回 agent_run, 否则预算可被绕过。
            try:
                exc.tokens = sum(usage)
            except Exception:
                pass
            raise
        messages = result.get("messages") or []
        content = ""
        tokens = 0
        for message in messages:
            usage = getattr(message, "usage_metadata", None) or {}
            tokens += int(usage.get("total_tokens") or 0)
            if getattr(message, "type", "") == "ai" and getattr(message, "content", ""):
                content = str(message.content)
        return {"agent_id": agent_id, "content": content[:8000], "tokens": tokens}

    def _heartbeat_loop(self, intent_id: str, worker_id: str, stop: threading.Event):
        while not stop.wait(30):
            if not intents.heartbeat(self.db_path, intent_id, worker_id, lease_seconds=120):
                return

    def _release_task(self, intent: dict, *, blocked: bool = False) -> None:
        """执行失败时把被本次 run 认领的任务放回去。

        普通失败 → pending (还能重试); 目标拒连 (WAF/封 IP) → blocked: 重试不会变好,
        只会把封禁续上 (实测 423 个复测任务逐个撞, 一分钟内撞了 300 多个)。
        """
        task_id = intent.get("task_id")
        if not task_id:
            return
        status = "blocked" if blocked else "pending"
        self.repo.db.execute(
            "UPDATE task SET status=?, claimed_by=NULL, updated_at=?"
            " WHERE id=? AND status='claimed'", (status, utcnow(), task_id))
        self.repo.db.commit()

    def _worker_loop(self, worker_id: str, once: bool):
        while not self._stop.is_set():
            item = intents.claim_next(self.db_path, worker_id, lease_seconds=120)
            if item is None:
                if once:
                    return
                self._stop.wait(self.poll_seconds)
                continue
            intent_id = item["id"]
            agent_key, spec = self._agent_for_intent(item)
            # 独立预算: 已累计消耗达到上限就不再执行 (跨 run 统计)。
            budget = int((spec or {}).get("budget_tokens") or 0)
            if budget and agent_key:
                spent = intents.agent_tokens(self.db_path, agent_key)
                if spent >= budget:
                    self._release_task(item)
                    intents.fail(self.db_path, intent_id,
                                 f"Agent token 预算已用尽: {spent}/{budget}")
                    self.repo.add_event("collab.budget_exhausted", {
                        "intent": intent_id, "agent": agent_key,
                        "spent": spent, "budget": budget})
                    continue
            # 每个 Agent 独立并发上限; 满额时归还认领, 让其他 worker 先干别的。
            sem = self._agent_semaphore(agent_key, spec)
            if sem is not None and not sem.acquire(blocking=False):
                if once:
                    if not sem.acquire(timeout=60):
                        intents.release(self.db_path, intent_id, worker_id)
                        return
                else:
                    intents.release(self.db_path, intent_id, worker_id)
                    self._stop.wait(self.poll_seconds)
                    continue
            try:
                heartbeat_stop = threading.Event()
                heartbeat = threading.Thread(
                    target=self._heartbeat_loop, args=(intent_id, worker_id, heartbeat_stop),
                    daemon=True)
                heartbeat.start()
                scope = item.get("scope") or {}
                run_agent = agent_key or str(scope.get("agent_id") or item.get("task_id")
                                             or item.get("kind") or "role")
                run_id = intents.start_run(self.db_path, intent_id, run_agent, worker=worker_id)
                token = CURRENT_INTENT.set(item)
                cancel_event = threading.Event()
                usage_sink: list[int] = []
                with self._lock:
                    self._cancel_events[intent_id] = cancel_event
                try:
                    intents.start(self.db_path, intent_id, worker_id)
                    result = self._execute_with_timeout(item, spec, cancel_event, usage_sink)
                    with self._lock:
                        self._blocked_streak = 0
                    if not intents.complete(self.db_path, intent_id, result, worker_id=worker_id):
                        self.repo.add_event("collab.discard", {
                            "intent": intent_id, "worker": worker_id,
                            "reason": "intent no longer active (stopped?)"})
                    tokens = int(result.get("tokens") or sum(usage_sink)) if isinstance(result, dict) else sum(usage_sink)
                    intents.finish_run(self.db_path, run_id, status="done", tokens_in=tokens)
                except Exception as exc:
                    blocked = _is_target_refusal(exc)
                    self._release_task(item, blocked=blocked)
                    # 目标拒连 → 不重试 (重试只是把同一份错误再刷两遍), 记为 blocked。
                    intents.fail(self.db_path, intent_id,
                                 f"{type(exc).__name__}: {exc}", retry=not blocked)
                    if blocked:
                        self.repo.add_event("collab.target_blocked", {
                            "intent": intent_id, "worker": worker_id,
                            "error": f"{type(exc).__name__}: {exc}"[:300]})
                        self._note_target_refusal(exc)
                    tokens_used = max(sum(usage_sink), int(getattr(exc, "tokens", 0) or 0))
                    intents.finish_run(self.db_path, run_id, status="failed",
                                       error=f"{type(exc).__name__}: {exc}"[:1000],
                                       tokens_in=tokens_used)
                    self.repo.add_event("collab.worker_error", {
                        "intent": intent_id, "worker": worker_id,
                        "error": f"{type(exc).__name__}: {exc}"[:500]})
                finally:
                    CURRENT_INTENT.reset(token)
                    with self._lock:
                        self._cancel_events.pop(intent_id, None)
                    heartbeat_stop.set()
                    heartbeat.join(1)
            finally:
                if sem is not None:
                    sem.release()

    def run_once(self, workers: int = 2, *, plan: bool = True) -> dict:
        """同步跑一轮: planner + N 个 worker 直到队列空 (测试/手动触发)。"""
        if plan:
            self.planner_tick()
            if self.decision_planner:
                self.decision_tick()
        self._stop.clear()
        self.workers = max(1, min(16, int(workers)))
        threads = [threading.Thread(target=self._worker_loop, args=(f"once-{i}", True), daemon=True)
                   for i in range(self.workers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(max(1.0, self.planner_seconds * 4))
        return self.status()

    def start(self, workers: int = 2, *, planner: bool = True) -> dict:
        with self._lock:
            if any(t.is_alive() for t in self._threads):
                return {"ok": True, "already": True, **self.status()}
            self._stop.clear()
            self.workers = max(1, min(16, int(workers)))
            self._threads = []
            self._last_planner_sig = None
            for i in range(self.workers):
                t = threading.Thread(target=self._worker_loop, args=(f"worker-{i}", False),
                                     daemon=True)
                t.start()
                self._threads.append(t)
            if planner:
                planner_thread = threading.Thread(target=self._planner_loop, daemon=True)
                planner_thread.start()
                self._threads.append(planner_thread)
        return {"ok": True, **self.status()}

    def _planner_loop(self):
        while not self._stop.is_set():
            try:
                self.planner_tick()
                self.decision_tick()
            except Exception as exc:
                self.repo.add_event("collab.planner_error", {"error": repr(exc)[:500]})
            self._stop.wait(self.planner_seconds)

    def stop(self) -> dict:
        self._stop.set()
        intents.reap_expired(self.db_path)
        return {"ok": True, **self.status()}

    def _active_cancel_events(self, intent_ids: list[str]) -> list[threading.Event]:
        with self._lock:
            return [event for i in intent_ids
                    if (event := self._cancel_events.get(i)) is not None]

    def cancel_intent(self, intent_id: str) -> int:
        """单个意图取消: 置位执行线程的 cancel_event + 标记 stopped。

        LLM/工具在下一次检查点退出; 已在进行的阻塞调用可能还要等自身超时,
        但 complete() 会因状态已 stopped 而被拒绝, 不会写回成功。
        """
        for event in self._active_cancel_events([intent_id]):
            event.set()
        return int(intents.stop(self.db_path, intent_id, reason="cancelled by user"))

    def cancel_tree(self, intent_id: str) -> int:
        """级联取消: 先收集整棵子树, 置位所有活跃 cancel_event, 再标记 stopped。"""
        ids, queue = [intent_id], [intent_id]
        seen = {intent_id}
        while queue:
            for child in intents.children(self.db_path, queue.pop()):
                if child["id"] not in seen:
                    seen.add(child["id"])
                    ids.append(child["id"])
                    queue.append(child["id"])
        for event in self._active_cancel_events(ids):
            event.set()
        return intents.stop_tree(self.db_path, intent_id)

    def _note_target_refusal(self, exc: Exception) -> None:
        """连续 N 次目标拒连 → 停止整轮派发 (不再让剩余任务挨个去撞)。"""
        with self._lock:
            self._blocked_streak += 1
            streak = self._blocked_streak
        if streak < 3 or self._stop.is_set():
            return
        self.paused_reason = (
            f"目标连续 {streak} 次拒绝连接 ({type(exc).__name__}) — 疑似 IP 被封/限流, "
            "已停止派发; 换出口 IP 或稍后 `rangers reopen` 再试")
        self._stop.set()
        self.repo.add_event("collab.paused_target_refusing",
                            {"streak": streak, "error": str(exc)[:300]})

    def status(self) -> dict:
        alive = sum(1 for t in self._threads if t.is_alive())
        return {
            "running": alive > 0 and not self._stop.is_set(),
            "workers": self.workers,
            "alive": alive,
            "decision_planner": self.decision_planner,
            "planner_agent": (self._planner_agent() or {}).get("id", ""),
            "queue": intents.stats(self.db_path),
            "runs": intents.list_runs(self.db_path, limit=20),
            "last_plan_count": self.last_plan_count,
            "paused_reason": self.paused_reason,
        }
