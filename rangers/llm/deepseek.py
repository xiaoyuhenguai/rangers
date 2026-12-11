"""ChatDeepSeek: 补提取 DeepSeek 的 reasoning_content (思维链)。

langchain-openai 官方只处理 OpenAI 标准字段, 明确丢弃第三方厂商的非标准
响应字段 (reasoning_content)。DeepSeek 的思维链就在这个字段里, 不补提取
则切换 deepseek-reasoner 后永远看不到思考过程。

响应解析保留 reasoning_content; 后续工具回合序列化时回传该字段。
DeepSeek 使用 max_tokens, 其他模型保留 ChatOpenAI 的额度字段。
"""
from __future__ import annotations

from typing import Any

from langchain_core.messages import AIMessage, AIMessageChunk
from langchain_openai import ChatOpenAI


class ChatDeepSeek(ChatOpenAI):
    def _get_request_payload(self, input_, *, stop=None, **kwargs):
        messages = self._convert_input(input_).to_messages()
        payload = super()._get_request_payload(messages, stop=stop, **kwargs)
        # ChatOpenAI deliberately drops provider-specific assistant fields.
        for source, wire in zip(messages, payload.get("messages", [])):
            if isinstance(source, AIMessage):
                if wire.get("content") is None:
                    wire["content"] = ""
                reasoning = source.additional_kwargs.get("reasoning_content")
                if wire.get("tool_calls") and reasoning:
                    wire["reasoning_content"] = reasoning
        # DeepSeek's wire API uses max_tokens; retain OpenAI semantics elsewhere.
        if "deepseek" in (self.model_name or "").lower():
            if "max_completion_tokens" in payload:
                payload["max_tokens"] = payload.pop("max_completion_tokens")
        return payload

    def _create_chat_result(
        self,
        response: dict | Any,
        generation_info: dict | None = None,
    ):
        result = super()._create_chat_result(response, generation_info)
        response_dict = (
            response if isinstance(response, dict) else response.model_dump()
        )
        for res, gen in zip(response_dict.get("choices") or [], result.generations):
            rc = (res.get("message") or {}).get("reasoning_content")
            if rc and isinstance(gen.message, AIMessage):
                gen.message.additional_kwargs["reasoning_content"] = rc
        return result

    def _convert_chunk_to_generation_chunk(
        self,
        chunk: dict,
        default_chunk_class: type,
        base_generation_info: dict | None,
    ):
        gen = super()._convert_chunk_to_generation_chunk(
            chunk, default_chunk_class, base_generation_info
        )
        if gen is not None and isinstance(gen.message, AIMessageChunk):
            choices = chunk.get("choices") or []
            if choices:
                rc = (choices[0].get("delta") or {}).get("reasoning_content")
                if rc:
                    prev = gen.message.additional_kwargs.get("reasoning_content") or ""
                    gen.message.additional_kwargs["reasoning_content"] = prev + rc
        return gen
