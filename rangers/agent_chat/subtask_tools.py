"""子会话: 把一段独立探索丢给"自己的另一个实例", 只收回结论。

为什么能省: 子会话用**同一段 system prompt + 同一份工具表**(前缀相同, 缓存直接命中),
但历史是全新的 —— 中间几十次工具调用不会进主上下文。主上下文只增加一条 tool 结果。

和协作模式 spawn_agent 的区别: 那个走意图队列 + 自定义 Agent; 这个就地起、就地收,
用当前 Agent 自己的配置(所以前缀才能复用), 也不需要协作池在跑。
"""
from __future__ import annotations

from contextvars import ContextVar

from langchain_core.tools import tool

# 只允许一层: 子会话里再拆子会话, token 会指数增长且很难收敛。
SUBTASK_DEPTH = ContextVar("rangers_subtask_depth", default=0)

# 测试注入点: (cfg, repo, ws, agent, steps) -> 可 ainvoke 的图
SUBTASK_FACTORY = None


def _build(cfg, repo, ws, agent: dict, steps: int, workflow: bool):
    if SUBTASK_FACTORY is not None:
        return SUBTASK_FACTORY(cfg, repo, ws, agent, steps, workflow)
    from rangers.agent_chat.graph import build_chat_agent

    # workflow 必须和父会话一致: 系统提示由它决定, 不一致就吃不到同一段前缀缓存。
    # 子会话仍以 goal_scope=turn 运行, 所以不会去领任务/推进阶段。
    return build_chat_agent(cfg, repo, ws, agent=agent, workflow=workflow, lease=False,
                            checkpoint_enabled=False, collab_tools=False, force_test=True)


def make_subtask_tools(repo, ws, cfg, agent: dict | None = None, *,
                       workflow: bool = False):
    if SUBTASK_DEPTH.get() >= 1:
        return []                      # 子会话里不再提供, 只能自己做

    @tool
    async def run_subtask(objective: str, focus: str = "", steps: int = 6) -> dict:
        """把一段**独立、自包含**的探索交给子会话跑, 只收回结论(≤2K 字符)。

        适合: 枚举一片接口/资产、验证一个假设、把一堆流量筛一遍。
        不适合: 需要和主会话来回确认的事(子会话看不到主会话的历史)。

        objective 要写清"做完给我什么"(判据/证据 ID), focus 写"重点看什么"。
        """
        text = str(objective or "").strip()
        if not text:
            return {"ok": False, "error": "objective 不能为空"}
        steps = max(1, min(int(steps or 6), 20))
        spec = dict(agent or {})
        spec["max_steps"] = steps
        token = SUBTASK_DEPTH.set(SUBTASK_DEPTH.get() + 1)
        try:
            graph = _build(cfg, repo, ws, spec, steps, workflow)
            from langchain_core.messages import HumanMessage
            prompt = (f"子任务（只做这一件，做完给结论）: {text}\n"
                      + (f"重点: {focus}\n" if str(focus or "").strip() else "")
                      + "输出要求: 先给结论(1-5 句)，再列证据 ID/流量 ID，最后列未解决条件。"
                        "不要复述过程, 不要重复主会话已知的信息。")
            result = await graph.ainvoke({"messages": [HumanMessage(content=prompt)],
                                          "goal_scope": "turn"})
        finally:
            SUBTASK_DEPTH.reset(token)

        messages = result.get("messages") or []
        summary, tokens, calls = "", 0, 0
        for message in messages:
            usage = getattr(message, "usage_metadata", None) or {}
            tokens += int(usage.get("total_tokens") or 0)
            if getattr(message, "tool_calls", None):
                calls += len(message.tool_calls)
            if getattr(message, "type", "") == "ai" and str(getattr(message, "content", "")).strip():
                summary = str(message.content)
        if not summary:
            return {"ok": False, "error": "子会话没有给出结论（可能步数用尽或提前暂停）",
                    "tool_calls": calls, "tokens": tokens}
        return {"ok": True, "summary": summary[:2000], "tool_calls": calls,
                "tokens": tokens,
                "hint": "子会话的中间过程没有进主上下文; 需要细节可让它再跑一次或直接自己查"}

    return [run_subtask]
