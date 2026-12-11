"""ChatDeepSeek: 验证 reasoning_content 从 OpenAI 兼容响应/流式 chunk 中提取。"""
from langchain_core.messages import AIMessageChunk

from rangers.llm.deepseek import ChatDeepSeek


def _model() -> ChatDeepSeek:
    return ChatDeepSeek(model="deepseek-reasoner", api_key="x",
                        base_url="https://api.deepseek.com")


def test_non_streaming_extracts_reasoning():
    m = _model()
    resp = {"choices": [{
        "message": {"role": "assistant", "content": "答案",
                    "reasoning_content": "完整思考过程"},
        "finish_reason": "stop",
    }]}
    result = m._create_chat_result(resp)
    msg = result.generations[0].message
    assert msg.content == "答案"
    assert msg.additional_kwargs["reasoning_content"] == "完整思考过程"


def test_streaming_chunk_accumulates_reasoning():
    m = _model()
    gen = m._convert_chunk_to_generation_chunk(
        {"choices": [{"delta": {"role": "assistant", "content": "",
                                "reasoning_content": "第一段推理"},
                      "finish_reason": None}]},
        AIMessageChunk, None)
    assert gen.message.additional_kwargs["reasoning_content"] == "第一段推理"

    gen2 = m._convert_chunk_to_generation_chunk(
        {"choices": [{"delta": {"role": "assistant", "content": "答案",
                                "reasoning_content": "第二段推理"},
                      "finish_reason": "stop"}]},
        AIMessageChunk, None)
    assert gen2.message.additional_kwargs["reasoning_content"] == "第二段推理"
    assert gen2.message.content == "答案"


def test_plain_chunks_without_reasoning_untouched():
    m = _model()
    gen = m._convert_chunk_to_generation_chunk(
        {"choices": [{"delta": {"role": "assistant", "content": "hi"},
                      "finish_reason": "stop"}]},
        AIMessageChunk, None)
    assert "reasoning_content" not in gen.message.additional_kwargs
    assert gen.message.content == "hi"
