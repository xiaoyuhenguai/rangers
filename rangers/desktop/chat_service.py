"""桌面 chat 会话服务: agent.stream → 内存队列 → SSE 推前端。

每个任务 (workspace) 一个 ChatSession。桌面只有一个统一模式 (驾驶 agent):
"继续/开始/走完整流程"等流程词 → 自动连续推进; 具体指令/提问 → 只做这一轮
(判据见 is_flow_command, 不交给模型猜)。
消息历史持久化到 workspace/chat-history.json — 重启应用后自动恢复对话上下文;
只保留用户/助手文本轮 (中间工具调用轮不落盘, 重载后 ToolMessage 缺配对
tool_calls 会破坏 API 请求校验, 且对话延续只需文本上下文)。
模型选择持久化到 workspace/chat-model.json ("provider:model" spec)。
终止: stop() 置位 _stop + task.cancel(), 真正取消异步流 — LLM 长推理期间
也能立即中断, 已完成部分保留。
"""
from __future__ import annotations

import asyncio
import json
import queue
import threading
import time
from pathlib import Path

from langchain_core.messages import AIMessage, HumanMessage, ToolMessage

from rangers.config import RangersConfig
from rangers.core.state import StateRepo

# ReAct 每轮工具迭代不设主动步数上限 (驾驶长流程一口气走完);
# LangGraph recursion_limit 仅作死循环硬顶, 调高避免误伤长任务
RECURSION_LIMIT = 1500
KEEPALIVE_SECONDS = 15
HISTORY_FILE = "chat-history.json"
HISTORY_CAP = 200  # 最多保留的轮数 (用户+助手), 防无限膨胀
MODEL_FILE = "chat-model.json"
AGENT_FILE = "chat-agent.json"          # 当前对话 Agent (注册表 id; 默认 auto)
ACTIVITY_FILE = "chat-activity.jsonl"  # 结构化活动日志 (可重放, 还原中间步骤)

# 桌面「▶ 开始执行」= AI 驾驶完整流程 (与流程驾驶完全同一套规则):
# 模型逐步决策每个任务/测试动作, 工具调用实时可见、可打断可续跑。
RUN_WORKFLOW_PROMPT = (
    "走完整流程 (AI 驾驶, 与流程驾驶模式同一套规则): 你是评估驾驶员, "
    "按固定阶段顺序把整轮评估走完(AI 主导, 不是甩给内置执行器):\n"
    "阶段顺序: surface → cve → recon → plan → domain → completeness → verification → "
    "correlation → freeattack → report。\n"
    "驾驶规则:\n"
    "1) 每阶段先 task_next 认领任务; 认领后用一句话(≤40字)说明这步要做什么再动手;\n"
    "2) surface/recon 阶段: 浏览器交互走查主通道 — browse_navigate 打开目标后走完整闭环: "
    "browse_snapshot → browse_click/fill/key(Enter) 逐个触发功能点, 每次动作返回的 triggered=本次触发的请求清单 "
    "(接口自动登记攻击面), 据此继续直到连续两轮 snapshot 无新目标才结束走查, 静态隐藏路径提示 dirsearch; "
    "(缺外部条件如实 blocked);\n"
    "3) 测试动作由你逐步选择并执行: http_request/crawl/fingerprint/js/cve 采集证据 → "
    "record_ledger 逐项记账 → 有信号用 record_finding 落候选;\n"
    "4) plan 阶段: 按 plan_list 逐项规划; 走查/测试发现的新节点用 plan_add 补计划再测;\n"
    "5) run_builtin 是可选快捷: 只有你判断某任务属于纯机械批量的确定性场景、且你已审阅过它 "
    "将处理的内容时才用; 默认不要整阶段甩给它跑;\n"
    "6) 遇到缺浏览器/凭据等外部条件, 置 blocked 并写明缺什么, 不要虚构完成;\n"
    "7) 完成标准: 计划项覆盖完整、发现经独立重放验证过门禁后, 用 task_complete 逐任务收口; "
    "门禁不放行就继续修, 不得宣称完成。"
)

_PERSISTED = {"user", "assistant", "tool_call", "tool_result", "reasoning", "error", "stopped",
              "notice", "card"}

MAX_DRIVE_ROUNDS = 40     # 单次「开始/继续」最多自动续推多少轮 (最后一道保险)

# 统一驾驶: 桌面只有一个模式 —— 平时"指哪测哪", 说流程词才按阶段推进。
# 这里是确定性判据 (不交给模型猜), 模型只负责在这一轮里执行。
FLOW_COMMANDS = {
    "开始", "开始测试", "开始执行", "继续", "下一步", "推进", "继续执行", "接着",
    "走完整流程", "跑完整流程", "全流程", "跑起来", "自动", "按流程", "按流程走",
    "全部跑完", "接着来", "继续吧", "开始吧",
}
FLOW_PREFIXES = ("继续", "接着", "下一步", "推进", "走完整流程", "跑完整流程", "按流程")
_FLOW_TAIL = {"", "推进", "执行", "走", "继续", "流程", "下一步", "自动", "吧", "一下", "来"}


def is_flow_command(text: str) -> bool:
    """这条消息是不是"推进流程"的指令 (而不是指名道姓的单点任务)。

    只在"纯流程词"时判 True: "继续" / "继续推进" 走全流程;
    "继续测一下登录" / "开始测试 /api/user 越权" 带明确对象 → 单点任务, 不自动续推。
    """
    value = str(text or "").strip().lower().strip(" 。！!.?？,，")
    if value in FLOW_COMMANDS:
        return True
    for prefix in FLOW_PREFIXES:
        if value.startswith(prefix):
            return value[len(prefix):].strip(" :：,，。的") in _FLOW_TAIL
    return False


def _clip(text: str, cap: int) -> str:
    text = str(text or "")
    return text if len(text) <= cap else text[:cap] + "…"


def _text(content) -> str:
    """消息内容 → 纯文本 (Responses API 会给内容块列表)。"""
    from rangers.llm.responses import flatten_content
    return flatten_content(content)[0]


class ChatSession:
    def __init__(self, repo: StateRepo, ws, cfg: RangersConfig, *, workflow: bool = False):
        self.repo = repo
        self.ws = Path(ws)
        self.cfg = cfg
        self.workflow = workflow
        from rangers.core.sessions import SessionLog
        self.log = SessionLog(repo.db_path)
        self.messages: list = self._load_history()
        self.model_spec: str | None = self._load_model()
        _model_data = self._load_model_data()
        self.reasoning_effort: str = str(_model_data.get("reasoning_effort") or "medium")
        _default_tokens = int(getattr(getattr(cfg, "runtime", None), "max_output_tokens", 8192) or 8192)
        self.output_tokens: int = int(_model_data.get("max_output_tokens") or _default_tokens)
        self.context_window: int = int(_model_data.get("context_window") or 262144)
        self.last_input_tokens: int = 0
        self.agent_id: str = self._load_agent_id()
        from rangers.tools import script_run as _sr
        self.permission: str = _sr.get_permission(ws)
        if not self.log.read(kind="chat", limit=1):
            for ev in self._load_activity():
                self.log.append("chat", {k: v for k, v in ev.items() if k != "seq"})
        self._seq, self.activity = self.log.chat_snapshot()
        self.activity = [e for e in self.activity if e.get("type") in _PERSISTED]
        self.queue: queue.Queue = queue.Queue(maxsize=2000)  # Legacy in-process consumers only.
        self.busy = False
        self.error: str | None = None
        self._stop = False
        self._lock = threading.RLock()
        self._agent = None
        self._built_agent_id: str | None = None
        from rangers.core import custom_tools as _ct
        self._tools_stamp: tuple = _ct.store_stamp()   # 注册表变了就重建 agent
        self._loop: asyncio.AbstractEventLoop | None = None
        self._task: asyncio.Task | None = None
        self._reasoning_streamed = False
        self._reasoning_buf = ""   # 推理去重缓冲: 多通道/累积全文时只推新增片段
        self._reasoning_pending = ""
        self._reasoning_last_flush = 0.0
        self.auto_drive: bool = False       # 自动续推 (流程驾驶/开始执行共用)
        self.collab_enabled: bool = False   # 协作池运行中时, 对话 Agent 可委派子 Agent
        self._sig_before: tuple | None = None
        self._drive_rounds: int = 0         # 仅计数(诊断), 不设上限

    # ---- 历史持久化 ----

    @property
    def _history_path(self) -> Path:
        return self.ws / HISTORY_FILE

    @property
    def _activity_path(self) -> Path:
        return self.ws / ACTIVITY_FILE

    def _load_activity(self) -> list:
        """读回结构化活动日志 (含工具卡片/思考/终止), 用于切界面/刷新/重启后重放还原。"""
        out: list = []
        try:
            for line in self._activity_path.read_text(encoding="utf-8").splitlines():
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(ev, dict) and ev.get("type") in _PERSISTED and ev.get("seq"):
                    out.append(ev)
        except (OSError, AttributeError):
            pass
        return out[-2000:]

    def _clip_ev(self, ev: dict) -> dict:
        caps = {"assistant": 20000, "reasoning": 4000, "tool_result": 1500,
                "error": 3000, "stopped": 500, "user": 4000, "notice": 600}
        out = dict(ev)
        out["content"] = _clip(ev.get("content", ""), caps.get(ev["type"], 4000))
        return out

    def _emit(self, ev: dict) -> dict:
        """统一出口: 事件编号 → (需要的)落盘活动日志 → 入 SSE 队列。"""
        if ev["type"] != "reasoning_delta":
            self._flush_reasoning()
        with self._lock:
            ev = self.log.append("chat" if ev["type"] in _PERSISTED else "chat.stream", ev)
            self._seq = ev["seq"]
            if ev["type"] == "done":
                self.busy = False
            if ev["type"] in _PERSISTED:
                clipped = self._clip_ev(ev)
                self.activity.append(clipped)
                self.activity = self.activity[-2000:]
                try:
                    with open(self._activity_path, "a", encoding="utf-8") as fh:
                        fh.write(json.dumps(clipped, ensure_ascii=False) + "\n")
                except OSError:
                    pass
        try:
            self.queue.put_nowait(ev)
        except queue.Full:
            try:
                self.queue.get_nowait()
            except queue.Empty:
                pass
            try:
                self.queue.put_nowait(ev)
            except queue.Full:
                pass
        return ev

    def snapshot(self):
        seq, events = self.log.chat_snapshot()
        return {"seq": seq, "events": [e for e in events if e.get("type") in _PERSISTED]}

    def _load_history(self) -> list:
        from rangers.core.runtime import load_checkpoint
        persisted = load_checkpoint(self.repo)
        if persisted or self.log.read(kind="model.checkpoint", limit=1):
            return persisted
        try:
            data = json.loads(self._history_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        msgs = []
        for item in data if isinstance(data, list) else []:
            if not isinstance(item, dict):
                continue
            role, content = item.get("role"), str(item.get("content") or "")
            if not content:
                continue
            msgs.append(HumanMessage(content=content) if role == "user"
                        else AIMessage(content=content))
        return msgs[-HISTORY_CAP:]

    def _save_history(self) -> None:
        try:
            rows = []
            for m in self.messages[-HISTORY_CAP:]:
                if isinstance(m, HumanMessage):
                    rows.append({"role": "user", "content": _text(m.content)})
                elif isinstance(m, AIMessage) and m.content:
                    rows.append({"role": "assistant", "content": _text(m.content)})
            self._history_path.write_text(
                json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
        except OSError:
            pass  # 历史落盘失败不阻断对话

    # ---- 模型选择持久化 ----

    def _load_model_data(self) -> dict:
        try:
            data = json.loads((self.ws / MODEL_FILE).read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, json.JSONDecodeError, AttributeError):
            return {}

    def _load_model(self) -> str | None:
        spec = self._load_model_data().get("spec")
        return str(spec) if spec else None

    def _save_model(self, spec: str) -> None:
        data = self._load_model_data()
        data["spec"] = spec
        self._write_model_data(data)

    def _write_model_data(self, data: dict) -> None:
        try:
            (self.ws / MODEL_FILE).write_text(
                json.dumps(data, ensure_ascii=False), encoding="utf-8")
        except OSError:
            pass

    def set_params(self, *, reasoning_effort: str | None = None,
                   max_output_tokens: int | None = None,
                   context_window: int | None = None) -> dict:
        """会话级模型参数 (UI 可调): 思考强度与单轮输出上限。"""
        with self._lock:
            if self.busy:
                return {"ok": False, "error": "Agent 处理中, 等它完成再改参数"}
        data = self._load_model_data()
        if reasoning_effort is not None:
            effort = str(reasoning_effort).strip().lower()
            if effort not in {"", "low", "medium", "high", "xhigh"}:
                return {"ok": False, "error": f"未知思考强度: {effort}"}
            data["reasoning_effort"] = effort
            self.reasoning_effort = effort
        if max_output_tokens is not None:
            try:
                tokens = int(max_output_tokens)
            except (TypeError, ValueError):
                return {"ok": False, "error": "max_output_tokens 必须是整数"}
            if not 512 <= tokens <= 65536:
                return {"ok": False, "error": "输出上限需在 512–65536 之间"}
            data["max_output_tokens"] = tokens
            self.output_tokens = tokens
        if context_window is not None:
            try:
                window = int(context_window)
            except (TypeError, ValueError):
                return {"ok": False, "error": "context_window 必须是整数"}
            if not 32000 <= window <= 2000000:
                return {"ok": False, "error": "上下文窗口需在 32K–2M 之间"}
            data["context_window"] = window
            self.context_window = window
        self._write_model_data(data)
        self._agent = None
        return {"ok": True, "params": self.params()}

    def _effective_window(self) -> int:
        """会话窗口与厂商真实窗口取小值: 会话选 1M 但厂商只有 256K 时按 256K 算。"""
        spec = self.model_spec or ""
        name = spec.split(":", 1)[0]
        provider = (self.cfg.llm.providers or {}).get(name) if self.cfg else None
        declared = int(getattr(provider, "context_window", 0) or 0)
        if declared and self.context_window > declared:
            if not getattr(self, "_window_clamped", False):
                self._window_clamped = True
                try:
                    self._emit({"type": "notice",
                                "content": f"⚠️ 会话上下文窗口 {self.context_window:,} 超过厂商上限 "
                                           f"{declared:,}，已按 {declared:,} 计算（到 95% 会压缩）"})
                except Exception:
                    pass
            return declared
        return self.context_window

    def params(self) -> dict:
        default_tokens = int(getattr(getattr(self.cfg, "runtime", None), "max_output_tokens", 8192) or 8192)
        return {"reasoning_effort": self.reasoning_effort or "medium",
                "max_output_tokens": int(self.output_tokens or default_tokens),
                "context_window": int(self.context_window or 262144),
                "input_tokens": int(self.last_input_tokens or 0)}

    def set_model(self, spec: str) -> dict:
        """运行时切换模型 ("provider:model"); 校验通过后持久化并丢弃旧 agent。"""
        with self._lock:
            if self.busy:
                return {"ok": False, "error": "Agent 处理中, 等它完成再切换模型"}
        from rangers.llm.factory import get_model_by_spec

        try:
            get_model_by_spec(self.cfg, spec)  # 立即校验, 错误当场暴露
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        self.model_spec = spec
        self._save_model(spec)
        self._agent = None
        return {"ok": True, "spec": spec}

    # ---- Agent 选择持久化 ----

    def _load_agent_id(self) -> str:
        from rangers.core.agents import get_agent
        try:
            data = json.loads((self.ws / AGENT_FILE).read_text(encoding="utf-8"))
            agent_id = str(data.get("id") or "auto")
        except (OSError, json.JSONDecodeError, AttributeError):
            agent_id = "auto"
        agent = get_agent(agent_id)
        if agent is None or not agent.get("selectable") or not agent.get("enabled", True):
            return "auto"
        return agent_id

    def _save_agent_id(self, agent_id: str) -> None:
        try:
            (self.ws / AGENT_FILE).write_text(
                json.dumps({"id": agent_id}, ensure_ascii=False), encoding="utf-8")
        except OSError:
            pass

    def set_agent(self, agent_id: str) -> dict:
        """切换对话 Agent (只允许注册表里可选的对话型 Agent)。"""
        from rangers.core.agents import get_agent
        with self._lock:
            if self.busy:
                return {"ok": False, "error": "Agent 处理中, 等它完成再切换 Agent"}
        agent = get_agent(agent_id)
        if agent is None:
            return {"ok": False, "error": f"Agent 不存在: {agent_id}"}
        if not agent.get("selectable") or not agent.get("enabled", True):
            return {"ok": False, "error": "该 Agent 是只读流程角色, 不能直接选用 (可克隆成对话 Agent)"}
        self.agent_id = agent_id
        self._save_agent_id(agent_id)
        self._agent = None
        return {"ok": True, "agent": agent_id}

    # ---- 终止 ----

    def stop(self) -> dict:
        with self._lock:
            if not self.busy:
                return {"ok": False, "error": "没有进行中的任务"}
            self._stop = True
            self.auto_drive = False
        task, loop = self._task, self._loop
        if task is not None and loop is not None and not task.done():
            # 真正取消异步任务: LLM 长推理期间也能立刻中断, 不用等当前调用返回
            loop.call_soon_threadsafe(task.cancel)
        return {"ok": True}

    def _stage_agent_id(self) -> str | None:
        """当前阶段里"绑定的自定义 Agent"—— 由它负责这阶段的活。

        走到哪个阶段就用哪个 Agent, 不需要用户手动切换: 阶段任务生成时 role 就是
        agent id (pipeline_assignment), 这里反查出来即可。
        """
        from rangers.core import dag
        from rangers.core.agents import get_agent
        try:
            stage = dag.current_stage(self.repo)
            if not stage:
                return None
            for task in self.repo.list_tasks():
                if task["stage"] != stage or task["status"] in dag.TERMINAL_TASK_STATUS:
                    continue
                spec = get_agent(str(task.get("role") or ""))
                if spec and spec.get("kind") == "custom" and spec.get("enabled", True):
                    return str(spec["id"])
        except Exception:
            return None
        return None

    def _effective_agent_id(self) -> str:
        """用户手选了非 Auto 的 Agent → 尊重; 否则跟随当前阶段绑定的 Agent。"""
        if self.agent_id and self.agent_id not in ("auto", ""):
            return self.agent_id
        return self._stage_agent_id() or "auto"

    def _ensure_agent(self):
        from rangers.core import custom_tools as _ct
        from rangers.core.agents import get_agent
        stamp = _ct.store_stamp()
        target_agent = self._effective_agent_id()
        if (self._agent is None or stamp != self._tools_stamp
                or target_agent != self._built_agent_id):
            from rangers.agent_chat.graph import build_chat_agent
            from rangers.core.agents import get_agent
            from rangers.llm.factory import get_model_by_spec

            if self._built_agent_id and target_agent != self._built_agent_id:
                spec = get_agent(target_agent)
                name = spec["name"] if spec else "默认助手"
                self._emit({"type": "notice",
                            "content": f"🔀 本阶段由「{name}」负责，已自动切换"})
            model = None
            classifier = None
            if self.model_spec:
                try:
                    model = get_model_by_spec(self.cfg, self.model_spec,
                                              reasoning_effort=self.reasoning_effort or None)
                except ValueError:
                    self.model_spec = None  # 配置变了 (provider 被删/无 key), 回默认
                    model = None
                if model is not None:
                    try:
                        from rangers.llm.factory import get_fast_model_by_spec
                        # 分类器跟随当前模型厂商: 否则切到自定义厂商后, 分类仍打默认厂商的余额
                        classifier = get_fast_model_by_spec(
                            self.cfg, self.model_spec,
                            reasoning_effort=self.reasoning_effort or None)
                    except ValueError:
                        classifier = None   # 分类器退回默认, 主模型照常使用
            extra = {"classifier_model": classifier} if classifier is not None else {}
            _default_out = int(getattr(getattr(self.cfg, "runtime", None), "max_output_tokens", 8192) or 8192)
            if self.output_tokens and self.output_tokens != _default_out:
                extra["output_tokens"] = self.output_tokens
            _default_out = int(getattr(getattr(self.cfg, "runtime", None), "max_output_tokens", 8192) or 8192)
            if self.output_tokens and self.output_tokens != _default_out:
                extra["output_tokens"] = self.output_tokens
            from rangers.core import mission as mission_mod
            self.mission = mission_mod.load(self.ws)
            if self.mission:
                # 有委托书 = 任务模式: 自动续推要按流程走 (▶ 开始执行 才真正开跑)
                self.workflow = True
            self._agent = build_chat_agent(self.cfg, self.repo, self.ws,
                                           model=model, workflow=self.workflow,
                                           mode="mission" if self.mission else "chat",
                                           agent=get_agent(target_agent),
                                           collab_tools=self.collab_enabled,
                                           context_window=self._effective_window(), **extra)
            self._tools_stamp = stamp
            self._built_agent_id = target_agent
        return self._agent

    def set_collab(self, enabled: bool) -> None:
        """协作池启动/停止时切换 spawn_agent 等工具 (重建 agent)。"""
        if enabled != self.collab_enabled:
            self.collab_enabled = enabled
            self._agent = None

    def invalidate_agent(self) -> None:
        """Agent/Skill/MCP/工具注册表变更后, 下一次对话重新构建 (热生效)。"""
        self._agent = None

    def set_mode(self, workflow: bool) -> None:
        if workflow != self.workflow:
            self.workflow = workflow
            self._agent = None  # 换模式重建 agent (换提示词+工具组)

    def set_permission(self, mode: str) -> dict:
        """对话级权限: normal(脚本需人工放行) / full(脚本直接执行)。随任务落盘。"""
        from rangers.tools import script_run as _sr
        try:
            _sr.set_permission(self.ws, mode)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        self.permission = mode
        return {"ok": True, "mode": mode}

    def _flow_signature(self):
        """流程推进指纹: 阶段 + 未终态任务(id,status)。用于判断一轮是否真的有进展。"""
        from rangers.core import dag
        try:
            stage = dag.current_stage(self.repo)
            tasks = self.repo.list_tasks()
            unfinished = tuple(sorted(
                (t["id"], t["status"])
                for t in tasks if t["status"] not in dag.TERMINAL_TASK_STATUS))
            return (stage, unfinished)
        except Exception:
            return None

    def send(self, text: str, *, auto: bool | None = None, silent: bool = False) -> dict:
        from rangers.core.jobs import JOBS
        if JOBS.running(self.ws):
            return {"ok": False, "error": "工作区正在后台分析，请先停止或等待完成"}
        text = (text or "").strip()
        if not text:
            return {"ok": False, "error": "空消息"}
        # 自动判定本轮范围: 流程词 → 连续驾驶; 具体指令/问题 → 只做这一轮。
        # 调用方显式给 auto (开始执行/自动续推) 时以调用方为准。
        if auto is None:
            auto = is_flow_command(text)
        with self._lock:
            if self.busy:
                return {"ok": False, "error": "agent 正在处理上一条消息, 请等它完成"}
            self.auto_drive = bool(auto)
            if auto:
                self._drive_rounds = 0
            self._sig_before = self._flow_signature()
            self.busy = True
            self.error = None
            self._stop = False  # 持锁时复位: 发送返回后到达的 stop 不会被线程启动竞态抹掉
        threading.Thread(target=self._run, args=(text, silent), daemon=True).start()
        return {"ok": True, "auto": bool(auto)}

    def _drive_next(self) -> None:
        """自动续推: 上轮有真实流程进展 → 继续认领下一个任务; 干聊无进展/门禁卡住 → 自动停。"""
        import time
        time.sleep(0.35)
        with self._lock:
            if self._stop or not self.auto_drive or not self.workflow or self.busy:
                return
            now = self._flow_signature()
            if now is None:
                self.auto_drive = False
                return
            if now == self._sig_before:      # 这轮没推进(纯回答/卡门禁) → 不再自转
                self.auto_drive = False
                return
            stage, unfinished = now
            if stage is None or not unfinished:   # 全流程已收口
                self.auto_drive = False
                return
            self._drive_rounds += 1
            if self._drive_rounds > MAX_DRIVE_ROUNDS:
                # 兜底上限: 正常情况下「无进展/收口/封禁熔断」会先停, 这是最后的保险丝
                self.auto_drive = False
                self._emit({"type": "notice",
                            "content": f"已自动推进 {MAX_DRIVE_ROUNDS} 轮, 先停在这里; 要继续发一句「继续」"})
                return
            self._sig_before = now
        self.send("继续: 认领下一个任务, 按驾驶规则(浏览器优先)推进流程。",
                  auto=True, silent=True)

    def _run(self, text: str, silent: bool = False) -> None:
        """专用线程: 事件循环 + agent.astream。异步化后 task.cancel() 能真正中断 LLM 调用。"""
        from rangers.core.sessions import ACTIVE_TURN
        from rangers.core.state import new_id
        turn_token = ACTIVE_TURN.set(new_id("turn"))
        self._reasoning_streamed = False
        self._reasoning_buf = ""  # 每轮重置推理去重缓冲, 防跨轮前缀误吞
        agent = None
        try:
            self.log.append("turn.start", {"workflow": self.workflow})
            if not silent:
                self._emit({"type": "user", "content": text})
            agent = self._ensure_agent()
            prev_len = len(self.messages)
            base = list(self.messages) + [HumanMessage(content=text)]
            loop = asyncio.new_event_loop()
            self._loop = loop
            try:
                loop.run_until_complete(self._astream(agent, base, prev_len))
            finally:
                loop.close()
                self._loop = None
                self._task = None
        except Exception as exc:
            self.auto_drive = False
            self.error = f"{type(exc).__name__}: {exc}"
            hint = ""
            if "401" in self.error or "Authentication" in self.error:
                hint = "\n\napi_key 无效 — 检查 rangers.toml 里的 api_key (修改后自动热生效, 无需重启应用)"
            elif "402" in self.error or "Insufficient Balance" in self.error:
                hint = ("\n\n当前模型厂商余额不足 — 官方 DeepSeek 与「设置→模型」里加的自定义厂商"
                        "是两套独立余额, 互不共享。到 设置→模型 切到有余额的厂商, "
                        "或把 rangers.toml 里 [llm.providers.deepseek] 的 url/api_key/model "
                        "改成该厂商 (其余角色仍按 [llm.roles] 解析), 保存后自动热生效。")
            elif any(tag in self.error for tag in
                     ("502", "503", "504", "Bad gateway", "origin_bad_gateway",
                      "cloudflare_error")):
                hint = ("\n\n厂商网关返回 5xx（典型: Cloudflare 502 源站过载/配置错误）— 这是对方服务的问题, "
                        "本地已按 SDK 策略自动重试过, 所以会等上一两分钟才报错。"
                        "等 60 秒再试, 或到 设置→模型 换一个厂商/模型; 同一分组里的模型通常一起不可用。")
            elif ("404" in self.error or "not_found" in self.error.lower()
                  or "resource is unavailable" in self.error.lower()):
                hint = ("\n\n厂商没有这个接口或模型 — 404 常见两种原因: "
                        "① 该厂商只开 /responses, 到 设置→模型 把「接口类型」改成 responses（或 auto）; "
                        "② 模型名不在这个 key 的分组里, 在 设置→模型 点「拉取模型」核对清单后重选。")
            elif "api_key" in self.error.lower() or "missing" in self.error.lower():
                hint = "\n\n未配置 api_key — 在启动目录的 rangers.toml 填入 [llm.providers.*] api_key"
            self._emit({"type": "error", "content": self.error + hint})
        finally:
            from rangers.core.runtime import LeasedGraph, load_checkpoint
            if isinstance(agent, LeasedGraph):
                self.messages = load_checkpoint(self.repo) or self.messages
            self._save_history()  # 先落盘, 再 done 入队 (消费方拿到 done 历史已可读)
            try:
                self.log.append("turn.end", {"stopped": self._stop, "error": self.error})
                self._emit({"type": "done"})
            except Exception:
                self.busy = False
                raise
            finally:
                ACTIVE_TURN.reset(turn_token)
            try:
                total = sum(int((getattr(m, "usage_metadata", None) or {})
                                .get("total_tokens") or 0)
                            for m in self.messages[-8:])
                if total and not isinstance(agent, LeasedGraph):
                    self.repo.add_event("llm.usage", {"role": "chat", "tokens": total,
                                                      "via": "desktop"})
            except Exception:
                pass
            # 流程驾驶/开始执行: 若本轮真实推进了流程, 自动续推下一轮 (同一驾驶规则)
            if self.workflow and self.auto_drive and not self._stop:
                threading.Thread(target=self._drive_next, daemon=True).start()

    def _push_reasoning(self, rc: str) -> None:
        """推理流去重: 同一思考可能经 custom + messages 双通道到达, 且部分 provider
        发的是累积全文而非增量 — 这里只把「相对已推内容的新增片段」发出去,
        避免前端 += 后思考文字重叠/翻倍。"""
        if not rc:
            return
        self._reasoning_streamed = True
        prev = self._reasoning_buf
        if prev and rc.startswith(prev):
            delta = rc[len(prev):]          # 累积全文通道: 取新增
        elif prev and rc in prev:
            delta = ""                       # 重复/倒序保护
        else:
            delta = rc                       # 增量通道: 原样 (双通道同增量会被上面 prev 匹配滤掉)
        if not delta:
            return
        self._reasoning_buf = prev + delta
        with self._lock:
            self._reasoning_pending += delta
            if len(self._reasoning_pending) >= 1024 or time.monotonic() - self._reasoning_last_flush >= .1:
                self._flush_reasoning()

    def _flush_reasoning(self):
        with self._lock:
            content, self._reasoning_pending = self._reasoning_pending, ""
            if content:
                self._reasoning_last_flush = time.monotonic()
                self._emit({"type": "reasoning_delta", "content": content})

    async def _astream(self, agent, base: list, prev_len: int) -> None:
        """多模式流: values 推完整消息轮; custom/messages 实时推思维链增量。

        思维链由图节点 get_stream_writer() 推 custom ("reasoning", delta) —
        手动 model.astream 的 chunk 不走 langgraph messages 流; 同时兼容
        messages 模式 (内建 react agent / 测试 fake 的 chunk 协议)。
        """
        self._task = asyncio.current_task()
        stream = agent.astream(
            {"messages": base, "goal_scope": "workflow" if (
                (self.auto_drive and self.workflow) or getattr(self, "mission", None)) else "turn"},
            config={"recursion_limit": RECURSION_LIMIT},
            stream_mode=["values", "messages", "custom"],
        )
        try:
            async for mode, payload in stream:
                if mode == "custom":
                    if isinstance(payload, (tuple, list)) and payload:
                        if payload[0] == "usage" and len(payload) > 1 and isinstance(payload[1], dict):
                            used = int(payload[1].get("input_tokens") or 0)
                            window = int(payload[1].get("window") or self.context_window or 0)
                            self.last_input_tokens = used
                            self._emit({"type": "usage", "used": used, "window": window,
                                        "ratio": (used / window) if window else 0})
                            continue
                        if payload[0] == "card" and len(payload) > 1 and isinstance(payload[1], dict):
                            self._emit({"type": "card", "card": payload[1]})
                            continue
                        if payload[0] == "cache" and len(payload) > 1 and isinstance(payload[1], dict):
                            self._emit({"type": "cache", **payload[1]})
                            continue
                        if payload[0] == "reasoning":
                            self._push_reasoning(payload[1] if len(payload) > 1 else "")
                        elif payload[0] == "notice":
                            # 流程播报 (工具返回值里的 notice): 渲染成系统播报气泡,
                            # 让用户在"一直在调工具"的驾驶过程里看得到它在干什么。
                            text = str(payload[1] if len(payload) > 1 else "").strip()
                            if text:
                                self._emit({"type": "notice", "content": text[:500]})
                    continue
                if mode == "messages":
                    chunk, _meta = payload
                    rc = (getattr(chunk, "additional_kwargs", None) or {}).get(
                        "reasoning_content")
                    self._push_reasoning(rc or "")
                    continue
                msgs = payload.get("messages", [])
                if payload.get("completion") in {"paused", "completed"}:
                    self.auto_drive = False
                for m in msgs[prev_len:]:
                    event = self._render_message(m)
                    if event:
                        self._emit(event)
                prev_len = len(msgs)
                self.messages = list(msgs)
                if self._stop:
                    # 已完成的状态保留 (对话不丢), 之后不再消费后续流
                    self._emit({"type": "stopped", "content": "已手动终止"})
                    break
        except asyncio.CancelledError:
            self.auto_drive = False
            # task.cancel() 触达当前 await 点 — 终止立即生效, 不阻塞在 LLM 调用上
            self._emit({"type": "stopped", "content": "已终止"})
        finally:
            await stream.aclose()

    @staticmethod
    def _reasoning_of(m) -> str:
        """提取推理模型的思维链 (deepseek-reasoner 等放在 additional_kwargs)。"""
        for src in (getattr(m, "additional_kwargs", None) or {},
                    getattr(m, "response_metadata", None) or {}):
            text = src.get("reasoning_content") or src.get("reasoning")
            if isinstance(text, str) and text.strip():
                return text.strip()
        return ""

    def _render_message(self, m) -> dict | None:
        if isinstance(m, HumanMessage):
            return None  # 用户消息已在 send 时推过
        if isinstance(m, AIMessage):
            reasoning = self._reasoning_of(m)
            if reasoning and not self._reasoning_streamed:
                # 流式增量已实时推过 (reasoning_delta), 完整轮不再重复推卡片
                self._emit({"type": "reasoning",
                            "content": reasoning[:4000]})
            if m.tool_calls:
                for call in m.tool_calls:
                    args = call.get("args") or {}
                    self._emit({
                        "type": "tool_call", "name": call.get("name", "?"),
                        "tool_call_id": call.get("id"),
                        # 脚本/shell 类工具要能在聊天里直接看到"跑了什么命令",
                        # 参数预览给足长度; 其余工具仍按 600 字截断。
                        "args": _short_args(args, 2400 if any(
                            k in args for k in ("code", "command", "cmd", "script")) else 600),
                    })
                if m.content:
                    return {"type": "assistant", "content": _text(m.content)}
                return None
            if m.content:
                return {"type": "assistant", "content": _text(m.content)}
            return None
        if isinstance(m, ToolMessage):
            return {
                "type": "tool_result", "name": getattr(m, "name", "") or "",
                "tool_call_id": m.tool_call_id,
                "content": str(m.content)[:1200],
            }
        return None

    def history(self) -> list[dict]:
        out = []
        for m in self.messages:
            if isinstance(m, HumanMessage):
                out.append({"type": "user", "content": _text(m.content)})
            elif isinstance(m, AIMessage) and m.content:
                out.append({"type": "assistant", "content": _text(m.content)})
        return out


def _short_args(args: dict, cap: int = 600) -> str:
    try:
        text = json.dumps(args, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        text = str(args)
    return text if len(text) <= cap else text[:cap] + "…"
