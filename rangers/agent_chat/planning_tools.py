"""决策规划 Agent 的规划工具: 上下文 → 查重 → 补充测试点。

与 workflow 的 plan_* 共用 `core/planning` 的同一套纪律:
只能补有执行器且适用面匹配的漏洞类; 新计划项自动建 domain 任务并 reopen 下游。
"""
from __future__ import annotations

from langchain_core.tools import tool

from rangers.core import planning


def make_planning_tools(repo):
    @tool
    def plan_context() -> dict:
        """查看当前阶段、计划/发现/覆盖摘要，以及尚未纳入计划的攻击面候选。"""
        return planning.plan_context(repo)

    @tool
    def plan_list(status: str | None = None) -> dict:
        """列出计划项，可按 pending/tested/inapplicable/waived 过滤。"""
        return planning.list_plans(repo, status)

    @tool
    def plan_add(node_id: str, vuln_class: str, item_id: str | None = None,
                 techniques: list[str] | None = None) -> dict:
        """把未覆盖的攻击面节点补进测试计划；自动建任务并 reopen 下游闭环任务。"""
        return planning.add_plan(repo, node_id, vuln_class,
                                 item_id=item_id, techniques=techniques)

    @tool
    def plan_update(item_id: str, status: str, note: str | None = None) -> dict:
        """更新计划项状态（pending/tested）；整体不适用必须走 applicability_declare。"""
        return planning.update_plan(repo, item_id, status, note)

    @tool
    def plan_audit(limit: int = 300) -> dict:
        """审计现有计划: 用确定性规则找出"没必要/重复/放错地方"的项 (只读, 不删)。"""
        return planning.audit_plans(repo, limit=limit)

    @tool
    def plan_drop(item_ids: list[str], reason: str) -> dict:
        """把审计确认无意义的计划项标记 inapplicable (必填理由, 只动 pending, 可追溯)。"""
        return planning.drop_plans(repo, item_ids, reason)

    return [plan_context, plan_list, plan_add, plan_update, plan_audit, plan_drop]
