"""可配置 Agent 注册表。

内置分两类, 都只读:
- chat:  可直接在任务对话里选择的 Agent (Auto / 渗透测试);
- role:  确定性流程里的 13 个角色执行器 (surface/injection/verification...),
         只展示分工与能力组, 不能直接选中, 但可克隆成自定义 Agent。

自定义 Agent 持久化在 `<rangers_home>/agents.json`。`agent_type` 决定用途:
- chat:     任务对话里可选择;
- worker:   协作模式里领取意图;
- planner:  产出意图;
- reporter / retester: 报告/复测专用。

流程型 Agent 仍受 scope/审批/证据契约约束, 不能绕过判定纪律。
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

from rangers.core.capabilities import ALL_GROUPS, GROUPS, LANES
from rangers.core.dag import TASK_SPECS
from rangers.core.paths import rangers_home

AGENT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,39}$")
AGENT_TYPES = ("chat", "worker", "planner", "reporter", "retester")
KNOWN_TOOLS = set().union(*GROUPS.values())
GROUP_LABELS = {
    "state": "状态/知识",
    "intel": "情报",
    "http": "HTTP/测试",
    "browser": "浏览器",
    "scan": "主动扫描",
    "script": "脚本",
    "oast": "带外/OAST",
    "workflow": "流程/任务",
    "facts": "事实库",
}


def store_path() -> Path:
    return rangers_home() / "agents.json"


def known_tool_names() -> set[str]:
    """内置工具 + 自定义工具名 (allow/deny 名单都允许引用)。"""
    names = set(KNOWN_TOOLS)
    try:
        from rangers.core.custom_tools import custom_tool_names
        names |= custom_tool_names()
    except Exception:
        pass
    return names


def _defaults() -> dict:
    return {
        "agent_type": "chat", "role": "",
        "allowed_tools": [], "denied_tools": [],
        "skills": [], "mcp_servers": [],
        # 挂给这个 Agent 的知识包(目录名)。内置角色也能挂 —— 存在 overrides 里。
        "knowledge_packs": [], "knowledge_required": False,
        "timeout_seconds": 0, "budget_tokens": 0, "max_concurrency": 1,
    }


PLANNER_PROMPT = """你在协作模式中担任决策规划 Agent，只做规划与委派，不直接对目标发起测试请求。

# 职责
1. 先调用 plan_context：它返回的 `candidates` 就是"还没纳入计划的攻击面候选"。
   **如果 candidates 为空, 说明计划阶段已经铺满, 直接输出"无新增, 无需介入"并结束** ——
   不要为了显得在干活而重复委派已有任务, 那是纯浪费。
2. 只对 candidates 里**有攻击面证据**的条目 plan_add(node_id, vuln_class)。
   如果 candidates 为空但 plan_audit 报出可疑项, 你的活是**审计**: 复核那些
   "静态资源上测注入 / GET 上测上传 / 分页参数当 IDOR / 同 URL 重复"的计划,
   确认后 plan_drop(item_ids, reason) 标记 inapplicable (一条理由对应一批), 每轮 ≤20 条。
   - 已有计划项不要重复添加；
   - 优先补充高价值参数（id/file 类）与状态变更接口；
   - 每轮最多补充 8 个，宁可少而准。
3. 需要独立验证/探索的子任务用 spawn_agent 委派给合适 Agent（role:* 模板不能直接委派）。
   spawn_agent 默认非阻塞入队；需要结果时再用 agent_wait，但不要长时间阻塞等待。
4. 整体不适用必须走 applicability_declare（需可核查证据）；不要为了凑覆盖率乱加。

# 输出
完成后给出本轮决策摘要：新增了哪些测试点、委派了哪些子任务、为什么、还剩什么缺口。
"""


def _builtin_chat() -> list[dict]:
    return [
        {**_defaults(), "id": "auto", "name": "Auto", "kind": "builtin", "mode": "chat",
         "description": "平台操作助手：管理任务/资产、查状态、用工具执行测试。",
         "prompt": "", "model": "", "tool_groups": list(ALL_GROUPS),
         "max_steps": 0, "enabled": True, "builtin": True, "selectable": True},
        # 与 auto 完全同构的历史条目: 保留 id (旧会话仍能解析), 但不再出现在下拉里 ——
        # 两个一模一样的选项只会让人怀疑"选它有啥区别"。
        {**_defaults(), "id": "pentest", "name": "渗透测试", "kind": "builtin", "mode": "chat",
         "description": "等同 Auto (历史条目, 已并入默认助手)。",
         "prompt": "", "model": "", "tool_groups": list(ALL_GROUPS),
         "max_steps": 0, "enabled": True, "builtin": True, "selectable": False},
        {**_defaults(), "id": "planner", "name": "决策规划", "kind": "builtin", "mode": "collab",
         "description": "协作模式的决策 Agent：读取攻击面/计划/发现，补充测试点并委派子任务。",
         "prompt": PLANNER_PROMPT, "model": "",
         "tool_groups": ["state", "intel", "http", "workflow", "facts"],
         # 只读 + 规划 + 委派; 不给 http_request/nmap/run_script 这类主动测试工具。
         "allowed_tools": ["workspace_status", "list_surface", "read_report", "tool_result_read",
                           "history_search", "tool_history_search", "knowledge_menu",
                           "knowledge_prepare", "knowledge_read", "playbook_list", "playbook_read",
                           "evidence_read", "request_read", "request_flow",
                           # 提示词里点名的三个工具必须真的可用, 否则它只能空转:
                           "plan_context", "plan_add", "plan_update", "plan_list",
                           "plan_audit", "plan_drop",
                           "spawn_agent", "agent_wait", "applicability_declare",
                           "task_list", "flow_status", "chain_list", "fact_query", "fact_summary"],
         "max_steps": 10, "timeout_seconds": 180, "max_concurrency": 1,
         "enabled": True, "builtin": True, "selectable": False, "agent_type": "planner"},
    ]


def _builtin_roles() -> list[dict]:
    """13 个确定性角色: 只读展示, 可克隆成自定义 Agent。"""
    titles: dict[str, list[str]] = {}
    stages: dict[str, str] = {}
    for _task_id, stage, role, title in TASK_SPECS:
        titles.setdefault(role, []).append(title)
        stages.setdefault(role, stage)
    out = []
    for role, items in titles.items():
        base = role.removesuffix("-agent")
        out.append({
            **_defaults(), "id": f"role:{role}",
            "name": " / ".join(dict.fromkeys(items)),
            "kind": "role", "mode": "pipeline", "agent_type": "worker", "role": base,
            "description": f"{stages[role]} 阶段 · {role}（只读模板，可克隆）",
            "prompt": "", "model": "",
            "tool_groups": list(LANES.get(base, ALL_GROUPS)),
            "max_steps": 0, "enabled": True, "builtin": True, "selectable": False,
        })
    return out


def _load_custom() -> list[dict]:
    path = store_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    rows = data.get("agents") if isinstance(data, dict) else data
    if not isinstance(rows, list):
        return []
    known = known_tool_names()
    out = []
    for row in rows:
        if not (isinstance(row, dict) and row.get("id") and row.get("name")):
            continue
        agent_type = str(row.get("agent_type") or "chat")
        if agent_type not in AGENT_TYPES:
            agent_type = "chat"
        out.append({
            **_defaults(),
            "id": str(row["id"]), "name": str(row["name"]),
            "kind": "custom", "mode": "chat", "agent_type": agent_type,
            "role": str(row.get("role") or ""),
            "description": str(row.get("description") or ""),
            "prompt": str(row.get("prompt") or ""),
            "model": str(row.get("model") or ""),
            "tool_groups": [g for g in (row.get("tool_groups") or []) if g in GROUPS],
            "allowed_tools": [t for t in (row.get("allowed_tools") or []) if t in known],
            "denied_tools": [t for t in (row.get("denied_tools") or []) if t in known],
            "skills": [str(s) for s in (row.get("skills") or []) if str(s).strip()],
            "knowledge_packs": [str(s) for s in (row.get("knowledge_packs") or []) if str(s).strip()],
            "knowledge_required": bool(row.get("knowledge_required", False)),
            "mcp_servers": [str(s) for s in (row.get("mcp_servers") or []) if str(s).strip()],
            "timeout_seconds": max(0, min(86400, int(row.get("timeout_seconds") or 0))),
            "budget_tokens": max(0, min(10_000_000, int(row.get("budget_tokens") or 0))),
            "max_concurrency": max(1, min(16, int(row.get("max_concurrency") or 1))),
            "max_steps": max(0, min(500, int(row.get("max_steps") or 0))),
            "enabled": bool(row.get("enabled", True)),
            "builtin": False, "selectable": agent_type == "chat",
            "created_at": row.get("created_at"), "updated_at": row.get("updated_at"),
        })
    return out


def _read_store() -> dict:
    try:
        data = json.loads(store_path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {"agents": data}
    except (OSError, json.JSONDecodeError):
        return {"agents": []}


def _write_store(data: dict) -> None:
    path = store_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def agent_for_role(role: str) -> dict:
    """按**流程角色名**找 Agent(内置角色 id 是 `role:<name>`, 自定义可能用 role 字段接管)。"""
    role = str(role or "").strip()
    if not role:
        return {}
    for agent in list_agents():
        if agent.get("id") in (role, f"role:{role}") or agent.get("role") == role:
            return agent
    return {}


def overrides() -> dict:
    """内置 Agent 的可改项(目前只有知识包): {agent_id: {...}}。"""
    data = _read_store()
    raw = data.get("overrides")
    return raw if isinstance(raw, dict) else {}


def set_agent_knowledge(agent_id: str, packs: list[str], *, required: bool = False) -> dict:
    """给任意 Agent(含内置角色)挂知识包。内置的写 overrides, 自定义的写自己那行。"""
    agent_id = str(agent_id or "").strip()
    spec = get_agent(agent_id) or get_agent(f"role:{agent_id}")
    if spec is None:
        raise ValueError(f"Agent 不存在: {agent_id}")
    agent_id = spec["id"]
    clean = []
    for name in packs or []:
        name = str(name or "").strip()
        if name and "/" not in name and name not in clean:
            clean.append(name)
    data = _read_store()
    if spec.get("builtin"):
        rows = data.get("overrides") if isinstance(data.get("overrides"), dict) else {}
        rows[agent_id] = {**rows.get(agent_id, {}),
                          "knowledge_packs": clean, "knowledge_required": bool(required)}
        data["overrides"] = rows
    else:
        for row in data.get("agents") or []:
            if str(row.get("id")) == agent_id:
                row["knowledge_packs"] = clean
                row["knowledge_required"] = bool(required)
                break
        else:
            raise ValueError(f"自定义 Agent 不存在: {agent_id}")
    _write_store(data)
    return {"ok": True, "agent_id": agent_id,
            "knowledge_packs": clean, "knowledge_required": bool(required)}


def _save_custom(rows: list[dict]) -> None:
    data = _read_store()
    data["agents"] = [{k: v for k, v in row.items()
                       if k not in {"kind", "mode", "builtin", "selectable"}}
                      for row in rows]
    _write_store(data)


def list_agents() -> list[dict]:
    rows = _builtin_chat() + _load_custom() + _builtin_roles()
    ov = overrides()
    if ov:
        for row in rows:
            patch = ov.get(row["id"])
            if isinstance(patch, dict):
                if "knowledge_packs" in patch:
                    row["knowledge_packs"] = [str(s) for s in (patch.get("knowledge_packs") or [])]
                if "knowledge_required" in patch:
                    row["knowledge_required"] = bool(patch.get("knowledge_required"))
    return rows


def get_agent(agent_id: str) -> dict | None:
    return next((a for a in list_agents() if a["id"] == agent_id), None)


def selectable_agents() -> list[dict]:
    """任务对话可选: 只暴露 chat 型。"""
    return [a for a in list_agents()
            if a.get("selectable") and a.get("enabled", True)
            and a.get("agent_type", "chat") == "chat"]


def worker_agents() -> list[dict]:
    """协作模式可用的执行型 Agent (worker/planner/reporter/retester)。"""
    return [a for a in list_agents()
            if a.get("enabled", True)
            and a.get("agent_type") in ("worker", "planner", "reporter", "retester")]


def tool_groups_meta() -> list[dict]:
    return [{"key": key, "label": GROUP_LABELS.get(key, key),
             "tools": sorted(GROUPS[key])} for key in GROUPS]


def _clean(body: dict, *, current_id: str | None = None) -> dict:
    agent_id = str(body.get("id") or "").strip().lower()
    if not agent_id:
        agent_id = f"agent-{int(time.time())}"
    if not AGENT_ID_RE.match(agent_id):
        raise ValueError("Agent id 只能是小写字母/数字/-/_, 2-40 位")
    if current_id is None and get_agent(agent_id) is not None:
        raise ValueError(f"Agent id 已存在: {agent_id}")
    name = str(body.get("name") or "").strip()
    if not name:
        raise ValueError("Agent 名称不能为空")
    if len(name) > 60:
        raise ValueError("Agent 名称最多 60 字")
    agent_type = str(body.get("agent_type") or "chat")
    if agent_type not in AGENT_TYPES:
        raise ValueError(f"未知 agent_type: {agent_type}")
    groups = [g for g in dict.fromkeys(body.get("tool_groups") or []) if g in GROUPS]
    if not groups:
        raise ValueError("至少选择一个能力组")
    known = known_tool_names()
    allowed = [t for t in dict.fromkeys(body.get("allowed_tools") or []) if t in known]
    denied = [t for t in dict.fromkeys(body.get("denied_tools") or []) if t in known]
    try:
        max_steps = max(0, min(500, int(body.get("max_steps") or 0)))
        timeout = max(0, min(86400, int(body.get("timeout_seconds") or 0)))
        budget = max(0, min(10_000_000, int(body.get("budget_tokens") or 0)))
        concurrency = max(1, min(16, int(body.get("max_concurrency") or 1)))
    except (TypeError, ValueError):
        raise ValueError("步数/超时/预算/并发必须是整数") from None
    role = str(body.get("role") or "").strip()
    if role and role not in LANES and role not in {r.removesuffix("-agent") for r in
                                                   {s[2] for s in TASK_SPECS}}:
        raise ValueError(f"未知流程角色: {role}")
    now = time.time()
    return {
        "id": agent_id, "name": name, "agent_type": agent_type, "role": role,
        "description": str(body.get("description") or "").strip()[:500],
        "prompt": str(body.get("prompt") or "")[:20000],
        "model": str(body.get("model") or "").strip()[:200],
        "tool_groups": groups, "allowed_tools": allowed, "denied_tools": denied,
        "skills": [str(s) for s in (body.get("skills") or []) if str(s).strip()][:50],
        "mcp_servers": [str(s) for s in (body.get("mcp_servers") or []) if str(s).strip()][:50],
        "timeout_seconds": timeout, "budget_tokens": budget,
        "max_concurrency": concurrency, "max_steps": max_steps,
        "enabled": bool(body.get("enabled", True)),
        "created_at": body.get("created_at") or now, "updated_at": now,
    }


def save_agent(body: dict) -> dict:
    """新建或更新自定义 Agent; 内置/角色 id 一律拒绝覆盖。"""
    rows = _load_custom()
    agent_id = str(body.get("id") or "").strip().lower()
    existing = next((r for r in rows if r["id"] == agent_id), None) if agent_id else None
    if existing is None and agent_id and get_agent(agent_id) is not None:
        raise ValueError(f"内置 Agent 不可覆盖: {agent_id}")
    row = _clean(body, current_id=existing["id"] if existing else None)
    if existing is not None:
        row["created_at"] = existing.get("created_at") or row["created_at"]
        rows = [row if r["id"] == row["id"] else r for r in rows]
    else:
        rows.append(row)
    _save_custom(rows)
    return {**row, "kind": "custom", "mode": "chat", "builtin": False,
            "selectable": row["agent_type"] == "chat"}


def delete_agent(agent_id: str) -> bool:
    rows = _load_custom()
    kept = [r for r in rows if r["id"] != agent_id]
    if len(kept) == len(rows):
        return False
    _save_custom(kept)
    return True


def clone_agent(source_id: str, *, new_id: str | None = None, name: str | None = None,
                agent_type: str | None = None) -> dict:
    source = get_agent(source_id)
    if source is None:
        raise ValueError(f"Agent 不存在: {source_id}")
    base_name = name or f"{source['name']} 副本"
    candidate = (new_id or "").strip().lower()
    if not candidate:
        slug = re.sub(r"[^a-z0-9]+", "-", base_name.lower()).strip("-") or "agent"
        candidate = slug[:32]
        index = 2
        while get_agent(candidate) is not None:
            candidate = f"{slug[:28]}-{index}"
            index += 1
    return save_agent({
        "id": candidate, "name": base_name,
        "agent_type": agent_type or source.get("agent_type") or "chat",
        "role": source.get("role") or "",
        "description": source.get("description") or "",
        "prompt": source.get("prompt") or "",
        "model": source.get("model") or "",
        "tool_groups": list(source.get("tool_groups") or []),
        "allowed_tools": list(source.get("allowed_tools") or []),
        "denied_tools": list(source.get("denied_tools") or []),
        "skills": list(source.get("skills") or []),
        "mcp_servers": list(source.get("mcp_servers") or []),
        "timeout_seconds": source.get("timeout_seconds") or 0,
        "budget_tokens": source.get("budget_tokens") or 0,
        "max_concurrency": source.get("max_concurrency") or 1,
        "max_steps": source.get("max_steps") or 0,
        "enabled": True,
    })
