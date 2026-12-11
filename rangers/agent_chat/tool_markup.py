"""模型把工具调用写成文本标记时, 把它救回来。

有的网关/模型不支持原生 tool_calls, 会把 DeepSeek 的内部标记当正文吐出来:

    <｜｜DSML｜｜ calls>
    <｜｜DSML｜｜ invoke name="finding_validate">
    <｜｜DSML｜｜ parameter name="evidence" string="false">{"pairs": [...]}</｜｜DSML｜｜ parameter>
    </｜｜DSML｜｜ invoke>
    </｜｜DSML｜｜ calls>

此时 LangChain 看到的是纯文本 (tool_calls 为空), 工具不会执行 —— 模型还会以为自己
"已经提交过了", 反复重发同一段。这里解析回真正的 tool_calls。
"""
from __future__ import annotations

import json
import re

_BAR = r"\|+"                      # 全角 ｜ 归一后变成连续 |

_INVOKE = re.compile(
    r"<" + _BAR + r"\s*DSML\s*" + _BAR + r"\s*invoke\s+name=\"([^\"]+)\"\s*>(.*?)"
    r"</" + _BAR + r"\s*DSML\s*" + _BAR + r"\s*invoke>",
    re.S)
_PARAM = re.compile(
    r"<" + _BAR + r"\s*DSML\s*" + _BAR + r"\s*parameter\s+name=\"([^\"]+)\""
    r"(?:\s+string=\"(true|false)\")?\s*>(.*?)"
    r"</" + _BAR + r"\s*DSML\s*" + _BAR + r"\s*parameter>",
    re.S)
_ANY_BLOCK = re.compile(r"<" + _BAR + r"\s*DSML\s*" + _BAR + r"[^>]*>.*?(?:</" + _BAR +
                        r"\s*DSML\s*" + _BAR + r"\s*(?:invoke|parameter|calls)>|$)", re.S)


def looks_like_markup(text: str) -> bool:
    return "DSML" in (text or "") and "<" in (text or "")


def _value(raw: str, is_string: str | None):
    text = raw.strip()
    if is_string == "true":
        return text
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return text


def recover_tool_calls(content: str) -> list[dict]:
    """从正文里解析出 tool_calls; 没有标记返回 []。"""
    if not looks_like_markup(content):
        return []
    normalized = content.replace("｜", "|")
    calls: list[dict] = []
    for index, match in enumerate(_INVOKE.finditer(normalized)):
        name, body = match.group(1), match.group(2)
        args = {}
        for param in _PARAM.finditer(body):
            args[param.group(1)] = _value(param.group(3), param.group(2))
        calls.append({"name": name, "args": args, "id": f"call_dsml_{index}"})
    return calls


def strip_markup(content: str) -> str:
    """去掉标记块, 只留模型真正的说明文字 (标记通常在尾部)。"""
    if not looks_like_markup(content):
        return content
    text = content.replace("｜", "|")
    index = text.find("<||DSML||")
    return (text[:index] if index >= 0 else text).strip()
