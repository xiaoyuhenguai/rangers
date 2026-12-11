"""Agent 自建工具 (沉淀): 把这一轮验证有效的脚本/命令/HTTP 模板登记成可复用工具。

设计取舍:
- 注册表就是 `core/custom_tools` (与界面「设置→工具」同一份 `tools.json`),
  所以沉淀出来的工具跨会话、跨项目可用, 并且沿用既有执行纪律:
  HTTP 走 scope/证据链, shell/script 走脚本审批。
- 写权限收紧: shell/script 默认只存草稿 (enabled=false), 由用户显式启用;
  只有工作区处于 full 脚本权限 (管理员显式选择) 时才允许直接启用。
  这样"AI 自己写工具"不会绕过审批链变成持久化后门。
- 不覆盖同名工具, 除非模型显式 overwrite —— 避免把用户手工维护的工具冲掉。
"""
from __future__ import annotations

from pathlib import Path

from langchain_core.tools import tool

from rangers.core import custom_tools as store
from rangers.tools import script_run as sr


def make_forge_tools(ws) -> list:
    ws = Path(ws)

    @tool
    def tool_register(id: str, name: str, description: str, tool_type: str = "script",
                      code: str = "", command: str = "", url: str = "", method: str = "GET",
                      parameters: list[dict] | None = None, headers: dict | None = None,
                      enabled: bool = False, overwrite: bool = False) -> dict:
        """把这次任务里验证有效的东西沉淀成可复用工具（写入工具注册表，跨会话保留）。

        用途: 同一个探测/提取/批量请求反复手写脚本时，登记一次，下一轮直接按名字调用。
        - tool_type: script=Python 代码 / shell=命令 / http=请求模板 (method+url[+headers])。
        - 代码/命令里用 {参数名} 占位，在 parameters 里声明: [{name, description, required, default}]。
        - 安全门禁: shell/script 默认存草稿(enabled=false)，由用户在「设置→工具」启用；
          仅当工作区为 full 脚本权限时才允许直接启用。HTTP 工具可直接启用（仍走 scope/证据链）。
        - 同名 id 已存在时不覆盖，除非 overwrite=true。
        - 启用后下一轮对话即可调用；本轮不必重复登记。
        """
        if store.get_tool(id) is not None and not overwrite:
            return {"ok": False, "error": f"工具 id 已存在: {id}",
                    "hint": "换一个 id，或传 overwrite=true 覆盖（保留调用统计）"}
        full = sr.get_permission(ws) == "full"
        want_enabled = bool(enabled)
        note = ""
        if want_enabled and tool_type != "http" and not full:
            want_enabled = False
            note = "普通权限: shell/script 只能存为草稿，请用户在「设置→工具」启用"
        elif not want_enabled:
            note = "已存为草稿；用户在「设置→工具」启用后下一轮可用"
        payload = {"id": id, "name": name, "description": description, "type": tool_type,
                   "code": code, "command": command, "url": url, "method": method,
                   "headers": headers or {}, "args": parameters or [], "enabled": want_enabled}
        try:
            row = store.save_tool(payload)
        except (ValueError, TypeError) as exc:
            return {"ok": False, "error": str(exc)}
        enabled_now = bool(row["enabled"])
        return {
            "ok": True, "id": row["id"], "name": row["name"], "type": row["type"],
            "enabled": enabled_now,
            "args": [a["name"] for a in row.get("args") or []],
            "store": str(store.store_path()),
            "next": note or "下一轮对话即可调用 (工具名: custom_<id>)",
            # 流程播报: 让用户在对话里直接看到"沉淀了什么、要不要去启用"
            "notice": (f"🧰 已沉淀工具「{row['name']}」(custom_{row['id'].replace('-', '_')})"
                       + ("，已启用, 下一轮可直接调用" if enabled_now
                          else "，当前为草稿 — 到 设置→工具 启用后可用")),
        }

    return [tool_register]
