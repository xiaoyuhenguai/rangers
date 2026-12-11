"""Deterministic completion checks and capability-scoped tool discovery."""
from __future__ import annotations

from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.tools import tool

from rangers.core.capabilities import GROUPS

# 只有这些工具会产出/关闭"候选发现" —— 本轮调过它们却没把候选带到终态,
# 才说明是 agent 自己开了头没收尾。
VERIFICATION_TOOLS = {"record_finding", "finding_validate"}


def turn_gap(repo, messages) -> str | None:
    """本轮是否留下了未闭合的验证工作 (只看本轮 agent 自己的动作)。

    与 workflow_gap 的分工: workflow_gap 检查整个工作区 (任务/覆盖/报告), 只适用于
    用户明确要求走完整流程的场景; 单次操作 ("看一下状态") 不该因为工作区还有别的任务
    就被判成没做完。这里只认一件事 —— 本轮落了候选发现却没验证完 —— 因为它完全由
    本轮动作产生, 判定不会误伤无关操作。
    """
    start = 0
    for i in range(len(messages) - 1, -1, -1):
        if isinstance(messages[i], HumanMessage):
            start = i
            break
    called: set[str] = set()
    for message in messages[start:]:
        if isinstance(message, AIMessage):
            called.update(c["name"] for c in (getattr(message, "tool_calls", None) or []))
    if not called & VERIFICATION_TOOLS:
        return None
    candidates = [r["id"] for r in repo.db.execute(
        "SELECT id FROM finding WHERE status='candidate' ORDER BY id LIMIT 10").fetchall()]
    if not candidates:
        return None
    return ("本轮已落候选发现但未达终态: " + ", ".join(candidates)
            + " — 用 finding_validate 独立重放确认, 或记录证伪理由后关闭")


def workflow_gap(repo, ws):
    from rangers.graph.guards import final_report_gate
    tasks = repo.list_tasks()
    if not tasks:
        return "No workflow tasks have been initialized"
    pending = [t["id"] for t in tasks if t["status"] != "done"]
    if pending:
        return "Unresolved tasks: " + ", ".join(pending[:20])
    reason = final_report_gate(repo, ws)
    if reason:
        return reason
    if not (ws / "reports" / "butian-submission.json").is_file():
        return "Final report has not been exported"
    return None


def discovery_tools(available):
    catalog = {t.name: t for t in available}

    @tool
    def tool_search(query: str) -> dict:
        """Load tools by exact name, capability group, or description keywords before using them."""
        words = query.lower().split()
        names = set()
        for word in words:
            names.update(GROUPS.get(word, set()) & catalog.keys())
        names.update(name for name, item in catalog.items()
                     if any(word in name.lower() or word in item.description.lower() for word in words))
        selected = sorted(names, key=lambda name: (name not in words, name))[:12]
        def _schema(item):
            try:
                schema = item.args_schema.model_json_schema() if getattr(item, "args_schema", None) else {}
                props = schema.get("properties") or {}
                required = set(schema.get("required") or [])
                return {k: {"type": (v.get("type") or "any"),
                            "required": k in required,
                            "desc": (v.get("description") or "")[:80]}
                        for k, v in list(props.items())[:12]}
            except Exception:
                return {}

        return {"loaded": selected, "matches": [
            {"name": name, "description": catalog[name].description[:240],
             "args": _schema(catalog[name])} for name in selected],
            "remaining": max(0, len(names) - len(selected))}

    @tool
    def agent_pause(reason: str) -> dict:
        """Pause execution when credentials, approval, or user input are required. State what is missing."""
        if not reason.strip():
            raise ValueError("A concrete blocker is required")
        return {"paused": True, "reason": reason}

    return tool_search, agent_pause


def initial_tools(available):
    core = {"workspace_status", "list_surface", "tool_result_read", "tool_history_search",
            "history_search", "evidence_read",
            "http_request", "http_batch", "request_read", "request_replay", "response_compare",
            "record_ledger", "record_finding", "finding_validate", "task_next",
            "task_complete", "flow_status", "task_list", "tool_search", "agent_pause",
            "tool_register",
            # Skill 目录/读取常驻: 和知识三件套一样, 不能让模型先 tool_search 才摸得到
            "skill_list", "skill_read",
            "run_subtask",
            # 知识常驻: 搜索/菜单/加载/三级读取 —— 知识注入不能靠模型自己 tool_search 才摸得到
            "knowledge_search", "knowledge_menu", "knowledge_prepare", "knowledge_read"}
    return core & {t.name for t in available}
