"""Skill 读取工具: 目录 → 小节，避免把整篇 Skill 塞进上下文。"""
from __future__ import annotations

from langchain_core.tools import tool

from rangers.core import skills as skills_mod


def make_skill_tools(agent: dict | None = None):
    allowed = {item["id"] for item in skills_mod.catalog(agent)}

    @tool
    def skill_list() -> dict:
        """列出当前 Agent 可用的 Skill (id / 名称 / 描述 / 依赖工具)。"""
        items = [item for item in skills_mod.catalog(agent) if item["id"] in allowed]
        return {"count": len(items), "skills": items}

    @tool
    def skill_read(skill_id: str, section: str = "", max_chars: int = 8000) -> dict:
        """读取一个 Skill。先不传 section 看目录与正文开头, 再按小节标题读取。"""
        if skill_id not in allowed:
            raise ValueError(f"Skill 未授权给当前 Agent: {skill_id}")
        return skills_mod.read_skill(skill_id, section, max_chars=max_chars)

    return [skill_list, skill_read]
