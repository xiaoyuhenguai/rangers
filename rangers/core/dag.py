from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from rangers.core.state import StateRepo

STAGES = [
    "surface", "cve", "recon", "plan", "domain",
    "completeness", "verification", "correlation", "freeattack", "report",
]

TASK_SPECS: list[tuple[str, str, str, str]] = [
    ("surface-001", "surface", "surface-agent", "攻击面发现与基线流量采集"),
    ("cve-001", "cve", "surface-agent", "技术指纹 × CVE 分析"),
    ("recon-002", "recon", "recon-agent", "信息收集闭合 (recon-summary)"),
    ("plan-001", "plan", "planner-agent", "结构化攻击计划生成"),
    ("injection-001", "domain", "injection-agent", "注入类测试 (SQLi/XSS)"),
    ("auth-001", "domain", "auth-agent", "认证 / 越权 / IDOR 测试"),
    ("file-001", "domain", "file-agent", "文件类测试 (上传/LFI)"),
    ("business-001", "domain", "business-agent", "业务逻辑测试"),
    ("poc-001", "domain", "poc-agent", "POC 检索与验证"),
    ("completeness-001", "completeness", "completeness-agent", "完整性审计 (plan × ledger)"),
    ("verification-001", "verification", "verification-agent", "独立重放验证"),
    ("correlation-001", "correlation", "correlation-agent", "攻击链关联与落库"),
    ("freeattack-001", "freeattack", "free-attack-agent", "自由攻击迭代"),
    ("report-001", "report", "report-agent", "报告生成"),
]

TERMINAL_TASK_STATUS = {"done", "skipped"}

TASK_CAPABILITIES = {
    task_id: (task_id.split("-", 1)[0] if stage == "domain" else stage)
    for task_id, stage, _, _ in TASK_SPECS
}
# 低危先跑, 高危后置: 权限/未授权 (读多写少) → 业务逻辑 → 文件 → POC → 注入。
# 注入放最后是有实测依据的: SQL 元字符最容易触发 WAF 按 payload 签名封 IP, 一旦
# 提前封了就什么都测不了 (这单的 423 条复测任务就是这么废掉的)。
DOMAIN_ORDER = ("auth", "business", "file", "poc", "injection")


def stage_order(repo) -> list[str]:
    """当前工作区的阶段顺序 (pipeline_stage); 缺表/空表回退内置顺序。"""
    try:
        rows = repo.db.execute(
            "SELECT key FROM pipeline_stage ORDER BY position, key").fetchall()
    except Exception:
        rows = []
    return [r["key"] for r in rows] or list(STAGES)


def ordered_tasks(tasks, order: list[str] | None = None):
    order = order or STAGES
    return sorted(tasks, key=lambda t: (
        order.index(t["stage"]) if t["stage"] in order else len(order),
        DOMAIN_ORDER.index(t["capability"]) if t["capability"] in DOMAIN_ORDER else -1,
    ))

CLASS_TO_ROLE: dict[str, str] = {
    "sqli": "injection-agent",
    "xss": "injection-agent",
    "auth": "auth-agent",
    "idor": "auth-agent",
    "upload": "file-agent",
    "lfi": "file-agent",
    "business-logic": "business-agent",
    "poc-verify": "poc-agent",
    "hardcoded-credential": "poc-agent",
    "cve-exploit": "poc-agent",
}

# 只声明、未接线 (不要放进 CLASS_TO_ROLE —— plan_add 会据此拒绝, 这是诚实的):
#   ssrf / redirect   : payloadgen 有阶梯, 但没有执行器; 规划期不会生成, 也不会被自动测
#   file-download     : file.py 实际只跑 lfi 阶梯, 没有独立的下载类判定
#   information-disclosure: 既无执行器也无阶梯 (仅作为报告/记录用语保留在 VULN_CLASSES)
# 这些类仍然可以被 record_finding 记录 (人工/LLM 手工验证的发现), 只是不进自动计划。


def current_stage(repo: StateRepo) -> str | None:
    for stage in stage_order(repo):
        rows = repo.db.execute("SELECT status FROM task WHERE stage=?", (stage,)).fetchall()
        if not rows:
            continue
        if any(r["status"] not in TERMINAL_TASK_STATUS for r in rows):
            return stage
    return None


def next_task(repo: StateRepo):
    """当前该干的那件活 —— task_next / 角色知识 / 车道必须用**同一个**判定。

    只认当前阶段。阶段被 reopen 回到前面时, 后续阶段可能还留着 claimed
    (真实案例: domain 的 retest reopened, 而 completeness-001 仍是 claimed),
    拿它当"当前任务"会让角色知识(completeness-agent)和车道(state/workflow/facts)
    双双错位 —— agent 于是被"知识没准备"和"车道不给 http_request"卡死, 只能申请跳过。
    """
    stage = current_stage(repo)
    if stage is None:
        return None
    # blocked 不进待办: 它表示"已经试过、目标在拒绝我们 / 连续失败", 再领一次就是
    # 再撞一次墙 (实测: SQLi 被 WAF 按 payload 签名封 IP, 复测任务逐个重试 →
    # 封禁一直续着)。要重试必须显式 reopen, 不能靠 task_next 自动捡回来。
    tasks = [t for t in repo.list_tasks()
             if t["stage"] == stage and t["status"] not in TERMINAL_TASK_STATUS
             and t["status"] != "blocked"]
    if not tasks:
        return None
    claimed = [t for t in tasks if t["status"] == "claimed"]
    if len(claimed) == 1:                 # 已经在干这件活 → 就是它 (别换成另一件)
        return claimed[0]
    return ordered_tasks(tasks, stage_order(repo))[0]
