"""OpenAI Responses API 适配 (wire_api = "responses")。

为什么需要: 部分中转站 / 新版模型只开 `/responses`, 用 `/chat/completions` 打过去
就是 404 (Codex 配置里的 `wire_api = "responses"` 说的就是这件事)。

langchain-openai 的 responses 输出是**内容块列表** (`[{"type": "text", "text": ...}]`),
而 Rangers 全链路 (UI 渲染、历史落盘、门禁判定) 都按纯文本处理 —— 这里提供统一的
压平函数, 由 Agent 合并消息时调用; reasoning 块顺手抽进 `additional_kwargs`,
聊天里的"深度思考"卡片依赖它。只做协议适配, 不放宽任何执行纪律。
"""
from __future__ import annotations

import types

from langchain_openai import ChatOpenAI

_TEXT_BLOCK_TYPES = {"text", "output_text", "input_text"}


def _install_reasoning_text_patch() -> None:
    """让流式 `reasoning_text.delta` 也能进思维链。

    langchain-openai 只处理 `reasoning_summary_text.delta`; DeepSeek / 部分网关
    流式返回的是 `reasoning_text.delta`（完整思维链，不是摘要），会被直接丢掉 ——
    于是界面只能显示"思考中"。这里把事件类型改写成 summary, 复用它的解析分支。
    非流式响应不受影响（那里本来就有 reasoning 块）。
    """
    try:
        from langchain_openai.chat_models import base as _base
    except Exception:
        return
    original = getattr(_base, "_convert_responses_chunk_to_generation_chunk", None)
    if original is None or getattr(original, "_rangers_reasoning_patch", False):
        return

    def patched(chunk, *args, **kwargs):
        if getattr(chunk, "type", "") == "response.reasoning_text.delta":
            chunk = types.SimpleNamespace(
                type="response.reasoning_summary_text.delta",
                delta=getattr(chunk, "delta", "") or "",
                output_index=getattr(chunk, "output_index", 0) or 0,
                summary_index=0,
            )
        return original(chunk, *args, **kwargs)

    patched._rangers_reasoning_patch = True       # type: ignore[attr-defined]
    _base._convert_responses_chunk_to_generation_chunk = patched


_install_reasoning_text_patch()


def reasoning_text(message) -> str:
    """从一条消息/流式块里取思维链文本 (兼容 additional_kwargs 与内容块两种形态)。"""
    extra = getattr(message, "additional_kwargs", None) or {}
    if extra.get("reasoning_content"):
        return str(extra["reasoning_content"])
    content = getattr(message, "content", None)
    if not isinstance(content, list):
        return ""
    parts: list[str] = []
    for block in content:
        if not isinstance(block, dict) or block.get("type") not in ("reasoning", "reasoning_summary"):
            continue
        for item in block.get("summary") or []:
            if isinstance(item, dict) and item.get("text"):
                parts.append(str(item["text"]))
        for item in block.get("content") or []:
            if isinstance(item, dict) and item.get("text"):
                parts.append(str(item["text"]))
    return "".join(parts)


def flatten_content(content) -> tuple[str, str]:
    """内容块列表 → (纯文本, 推理文本); 已是字符串时原样返回。"""
    if isinstance(content, str) or content is None:
        return (content or ""), ""
    if not isinstance(content, list):
        return str(content), ""
    parts: list[str] = []
    reasoning: list[str] = []
    for block in content:
        if isinstance(block, str):
            parts.append(block)
            continue
        if not isinstance(block, dict):
            continue
        kind = block.get("type")
        if kind in _TEXT_BLOCK_TYPES and isinstance(block.get("text"), str):
            parts.append(block["text"])
        elif kind in ("reasoning", "reasoning_summary"):
            for item in block.get("summary") or block.get("content") or []:
                if isinstance(item, dict) and isinstance(item.get("text"), str):
                    reasoning.append(item["text"])
                elif isinstance(item, str):
                    reasoning.append(item)
    return "".join(parts), "".join(reasoning)


class ChatResponses(ChatOpenAI):
    """Responses API 模型 (内容压平在 Agent 合并消息时统一做)。"""
