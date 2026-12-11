"""模型把工具调用写成正文标记时, 要能还原成真正的 tool_calls。"""
from __future__ import annotations

from langchain_core.messages import AIMessage

from rangers.agent_chat.graph import _recover_markup
from rangers.agent_chat.tool_markup import recover_tool_calls, strip_markup

SAMPLE = '''三条一起提交：
<｜｜DSML｜｜ calls>
<｜｜DSML｜｜ invoke name="finding_validate">
<｜｜DSML｜｜ parameter name="evidence" string="false">{"control_value": "202311291", "location": "path", "pairs": [["t-966b6cefb8a1", "t-da04007da0fb"]], "probe_value": "201612399"}</｜｜DSML｜｜ parameter>
<｜｜DSML｜｜ parameter name="finding_id" string="false">f-0314ec71d1a3</｜｜DSML｜｜ parameter>
<｜｜DSML｜｜ parameter name="technique" string="true">object-access</｜｜DSML｜｜ parameter>
</｜｜DSML｜｜ invoke>
</｜｜DSML｜｜ calls>'''


def test_recovers_tool_calls_from_markup():
    calls = recover_tool_calls(SAMPLE)
    assert len(calls) == 1
    call = calls[0]
    assert call["name"] == "finding_validate"
    assert call["args"]["finding_id"] == "f-0314ec71d1a3"
    assert call["args"]["technique"] == "object-access"          # string=true 保留字符串
    assert call["args"]["evidence"]["pairs"] == [["t-966b6cefb8a1", "t-da04007da0fb"]]


def test_strip_markup_keeps_text():
    assert strip_markup(SAMPLE) == "三条一起提交："


def test_recover_markup_builds_ai_message():
    reply = AIMessage(content=SAMPLE)
    fixed = _recover_markup(reply)
    assert fixed is not reply
    assert fixed.content.strip() == "三条一起提交："
    assert fixed.tool_calls[0]["name"] == "finding_validate"


def test_plain_text_is_untouched():
    reply = AIMessage(content="没有工具调用")
    assert _recover_markup(reply) is reply
