from __future__ import annotations

import json
from dataclasses import dataclass


@dataclass(frozen=True)
class AgentProfile:
    tool_groups: tuple[str, ...]
    prompt_sections: tuple[str, ...] = ()
    executor: str = "agent"


GROUPS = {
    "state": {"workspace_status", "list_surface", "list_approvals", "read_report", "tool_result_read",
              "history_search", "tool_history_search",
              "knowledge_menu", "knowledge_prepare", "knowledge_read", "playbook_list",
              "playbook_read", "evidence_read", "base64_decode"},
    "intel": {"web_search", "search_poc", "subdomains", "fingerprint_scan", "js_analyze",
              "js_audit", "js_audit_skip", "js_hypotheses",
              "cve_lookup", "cve_text_search"},
    "http": {"http_request", "http_batch", "crawl_site", "generate_payloads", "record_finding", "record_ledger",
                  "record_ledger_batch",
             "request_read", "request_mutate", "request_replay", "response_compare", "session_create",
             "session_check", "request_flow", "finding_validate", "hypothesis_refute", "poc_register", "poc_execute",
             "passive_scan", "session_logout_check"},
    "browser": {"browse_navigate", "browse_snapshot", "browse_click", "browse_fill", "browse_type",
                "browse_key", "browse_go", "browse_walk", "browser_verify_xss", "solve_captcha"},
    "scan": {"nmap_scan", "dirsearch_scan"},
    "script": {"run_script", "shell_run"},
    "oast": {"oast_create", "oast_associate", "oast_poll", "oast_close"},
    "workflow": {"task_next", "task_complete", "task_list", "flow_status", "plan_list", "plan_add",
                 "plan_update", "plan_close_batch", "run_builtin", "knowledge_note_add",
                 # finding_validate 是纯 DB 校验 (不发请求): report 阶段收尾必须能调,
                 # 否则 report 门禁要求补验证、车道又不放行, 直接死锁 (实测卡了一整天)。
                 "finding_validate",
                 "freeattack_round_record",
                 "asset_update", "chain_list", "chain_update", "applicability_declare",
                 "report_export", "route_add", "route_list", "route_close",
                 "mission_accept", "focus_start", "focus_end", "secret_leads", "secret_lead_close"},
    "facts": {"fact_upsert", "fact_invalidate", "fact_link", "fact_unlink", "fact_query", "fact_summary"},
}
ALL_GROUPS = ("state", "intel", "http", "browser", "scan", "script", "oast", "workflow", "facts")

PROFILES = {
    # 显式列出全部能力组 (不再是魔法 "*"): 声明与实现一致, 也便于车道取交集。
    "pentest": AgentProfile(ALL_GROUPS),
    "apitest": AgentProfile(("state", "intel", "http", "script", "oast", "workflow", "facts"),
                            ("API task: use captured requests and replay; no browser tools are mounted.",)),
    "recon": AgentProfile(("state", "intel", "facts"),
                          ("Asset mapping task: analyze collected assets and source evidence. "
                           "Run mapping using the survey job controls; do not run the pentest pipeline.",), "job"),
    "mobile": AgentProfile(("state", "intel", "facts"), ("Analyze APK report and artifacts. Create a separate authorized API task for active testing.",), "job"),
    # 小程序: 先审本地源码, 再把发现的 API 域名纳入范围后直接在本工作区测。
    # 因此必须是**全能力**的对话型任务 (之前只给 state/intel/facts, 导致连 http_request
    # 都没有, 用户贴了流量也打不出去)。
    "miniapp": AgentProfile(ALL_GROUPS,
                            ("Miniapp task: read the unpacked source under miniapp/unpacked first; "
                             "only test API hosts that are already in the authorized scope.",)),
    "sweep": AgentProfile(("state", "facts"), ("Review batch planning results. Planning does not authorize execution of candidate targets.",), "job"),
}

# 车道纪律 (§7.1 #5 / §6.4, 借鉴 上游平台 `tool/vuln-scope.ts` 的拒跨类写入):
# 认领某个角色任务期间, agent 只能用该车道的能力组 —— 不能借"编排者"身份越权去跑
# 别的车道的工具 (子代理越权是实测过的真实问题)。key = 角色基名 (去掉 -agent 后缀);
# 未登记的角色/无认领任务 → 不额外限制 (回退工作区 profile)。车道都至少含 state+workflow,
# 保证 task_next/task_complete/plan_*/knowledge_* 这些流程骨架始终可用。
LANES: dict[str, tuple[str, ...]] = {
    "surface": ("state", "intel", "http", "browser", "scan", "script", "workflow"),
    "recon": ("state", "intel", "browser", "script", "workflow"),
    "planner": ("state", "workflow"),
    "injection": ("state", "http", "script", "oast", "workflow", "facts"),
    "auth": ("state", "http", "browser", "script", "workflow", "facts"),
    "file": ("state", "http", "script", "workflow", "facts"),
    "business": ("state", "http", "browser", "script", "workflow", "facts"),
    "poc": ("state", "intel", "http", "script", "oast", "workflow"),
    "completeness": ("state", "workflow", "facts"),
    "verification": ("state", "http", "oast", "workflow", "facts"),
    "correlation": ("state", "workflow", "facts"),
    "free-attack": ALL_GROUPS,
    "report": ("state", "workflow"),
}

_GROUPED_TOOLS = set().union(*GROUPS.values())


def profile_for(type_id):
    return PROFILES.get(type_id, PROFILES["pentest"])


def workspace_profile(ws, repo):
    try:
        meta = json.loads((ws / ".rangers-task.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        meta = {}
    run = repo.get_run()
    scheme = str(run["target_url"] if run else "").partition(":")[0]
    return profile_for(meta.get("type_id") or scheme)


def select_tools(tools, profile):
    """按能力组筛选。不属于任何组的工具 (发现/控制类, 或外部注入的工具) 始终保留 ——
    它们不是"能力", 按组筛掉会让 tool_search/agent_pause 之类直接消失。
    """
    if "*" in profile.tool_groups:
        return tools
    allowed = set().union(*(GROUPS[g] for g in profile.tool_groups))
    return [tool for tool in tools
            if tool.name in allowed or tool.name not in _GROUPED_TOOLS]


def restrict_tools_to_groups(tools, groups):
    """按自定义 Agent 声明的能力组二次收紧 (发现/控制工具始终保留)。"""
    allowed = set().union(*(GROUPS[g] for g in groups if g in GROUPS)) if groups else set()
    return [tool for tool in tools
            if tool.name in allowed or tool.name not in _GROUPED_TOOLS]


def restrict_tools_by_names(tools, allowed=None, denied=None):
    """按 Agent 的 allow/deny 名单再收紧; 未分组的发现/控制工具始终保留。"""
    allow = set(allowed or [])
    deny = set(denied or [])
    out = []
    for tool in tools:
        if tool.name in deny:
            continue
        if allow and tool.name in _GROUPED_TOOLS and tool.name not in allow:
            continue
        out.append(tool)
    return out


def lane_for(repo) -> AgentProfile | None:
    """当前认领任务所属车道的 profile; 无认领任务 (自由测试/单点请求) → None。

    **只认当前阶段的认领**。阶段被 reopen 回到前面后, 后续阶段可能残留 claimed
    (真实案例: domain 的 retest 已 reopen, 而 completeness-001 仍 claimed):
    拿残留认领收窄车道, agent 手上这件活就只剩 state/workflow/facts —— 连
    http_request / record_ledger 都调不动, 只能去申请跳过。
    当前阶段有多个认领仍是异常状态, 此时不收紧 (宁可宽一点, 也不误伤)。
    """
    try:
        from rangers.core import dag
        stage = dag.current_stage(repo)
        if stage is None:
            return None
        claimed = [t for t in repo.list_tasks()
                   if t["status"] == "claimed" and t["stage"] == stage]
    except Exception:
        return None
    if len(claimed) != 1:
        return None
    base = (claimed[0]["role"] or "").removesuffix("-agent")
    groups = LANES.get(base)
    if not groups:
        return None
    return AgentProfile(groups, (
        f"Lane discipline: task {claimed[0]['id']} belongs to the {base} lane — "
        "tools are restricted to this lane; do not reach into other lanes' capabilities.",))


def restrict_tools(tools, profile, lane: AgentProfile | None):
    """工作区 profile ∩ 车道 → 实际可绑定工具。

    不属于任何能力组的工具 (tool_search / agent_pause 这类发现/控制工具) 始终保留 ——
    它们不是"能力", 剥夺只会让 agent 连求援/暂停都做不到。
    """
    if lane is None:
        return tools
    if "*" in profile.tool_groups:
        groups = set(lane.tool_groups)
    else:
        groups = set(profile.tool_groups) & set(lane.tool_groups)
    allowed = set().union(*(GROUPS[g] for g in groups)) if groups else set()
    return [t for t in tools if t.name in allowed or t.name not in _GROUPED_TOOLS]
