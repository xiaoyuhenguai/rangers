"""工具签名可见性: 目录里带参数、tool_search 返回参数表、报错给期望字段。"""
from __future__ import annotations

from langchain_core.tools import StructuredTool

from rangers.agent_chat.control import discovery_tools


def demo_tool(target: str, depth: int = 2, tags: list[str] | None = None) -> str:
    """示例工具: 扫目标。"""
    return target


def test_signature_marks_optional_args():
    from rangers.agent_chat.graph import _tool_signature

    tool = StructuredTool.from_function(demo_tool)
    sig = _tool_signature(tool)
    assert sig.startswith("demo_tool(")
    assert "target" in sig and "depth?" in sig and "tags?" in sig


def test_tool_search_returns_arg_schema():
    tool = StructuredTool.from_function(demo_tool)
    search, _pause = discovery_tools([tool])
    out = search.invoke({"query": "demo_tool"})
    match = next(m for m in out["matches"] if m["name"] == "demo_tool")
    assert match["args"]["target"]["required"] is True
    assert match["args"]["depth"]["required"] is False
