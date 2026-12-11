from __future__ import annotations

from rangers.agents.base import Outcome, RunContext
from rangers.agents.domain import (
    attrs_of,
    blocked_item,
    exchange,
    finish_item,
    iter_role_items,
    make_client,
    make_guard,
    param_target,
    probe_param,
    require_response,
    submit_finding,
)

ERROR_KEYWORDS = ["error", "fail", "invalid", "illegal", "reject", "denied",
                  "forbidden", "must be", "cannot", "不允许", "失败", "非法", "拒绝", "错误"]
NUMERIC_PARAM_HINTS = ("amount", "price", "qty", "quantity", "count", "num", "fee",
                       "total", "balance", "money", "score", "point", "discount")


def _accepted(text: str, status: int) -> bool:
    if status not in (200, 201, 202):
        return False
    low = text.lower()
    return not any(k in low for k in ERROR_KEYWORDS)


def run_business(ctx: RunContext) -> Outcome:
    guard = make_guard(ctx)
    client = make_client(ctx.cfg)
    findings = 0
    items_done = 0
    try:
        for item in iter_role_items(ctx.repo, "business-agent", ctx.task_id):
            node = ctx.repo.get_surface_node(item["node_id"])
            if node is None or node["kind"] != "route":
                finish_item(ctx.repo, item, "inapplicable", "业务逻辑攻击点需路由节点")
                items_done += 1
                continue

            params = _route_params(ctx.repo, node["id"])
            if not params:
                # 无参数 POST: 只测重复提交
                first = _route_post(ctx, client, guard, node, "")
                require_response(ctx, item, first, "duplicate-submit")
                second = _route_post(ctx, client, guard, node, "")
                require_response(ctx, item, second, "duplicate-submit")
                if first.get("blocked") or second.get("blocked"):
                    blocked_item(ctx.repo, item, ctx,
                                 (first.get("reason") or second.get("reason", "")),
                                 attrs_of(node).get("path") or node["id"])
                else:
                    ctx.repo.record_ledger(
                        item["node_id"], "business-logic", "duplicate-submit", "negative",
                        note="重复提交响应一致,无幂等令牌 — 需人工确认是否危害")
                    finish_item(ctx.repo, item, "tested", "无参数,仅重复提交检查")
                items_done += 1
                continue

            numeric = [p for p in params
                       if any(h in p["name"].lower() for h in NUMERIC_PARAM_HINTS)]
            if not numeric:
                ctx.repo.record_ledger(item["node_id"], "business-logic", "param-audit",
                                       "inapplicable", note="无数值类参数")
                # 声明"不适用"必须带证据引用 (路由与其参数节点), 否则 finish_item 会降级为
                # blocked, 该项只能靠用户显式 waive —— 这不该由 agent 替用户决定。
                finish_item(ctx.repo, item, "inapplicable", "无数值类参数 (无金额/数量类入参)",
                            applicability_evidence=[node["id"]]
                            + [p["node_id"] for p in params[:5]])
                items_done += 1
                continue

            positive = None
            probes: list[tuple[str, str, dict]] = []
            for target in numeric:
                for technique, value in (("negative-value", "-1"),
                                         ("zero-value", "0"),
                                         ("overflow-value", "99999999999")):
                    res = probe_param(ctx, client, guard, target, value)
                    require_response(ctx, item, res, technique, target["name"])
                    if res.get("blocked"):
                        ctx.repo.record_ledger(item["node_id"], "business-logic", technique,
                                               "blocked",
                                               note=f"被拦截: {res.get('reason', '')[:80]}")
                        continue
                    text = res.get("text") or ""
                    accepted = _accepted(text, res.get("status") or 0)
                    echoed = value in text
                    result = ("positive" if (accepted and echoed and technique == "negative-value")
                              else "negative")
                    ctx.repo.record_ledger(item["node_id"], "business-logic", technique,
                                           result, param=target["name"],
                                           note=None if result == "positive" else
                                           (f"status={res.get('status')} 接受但未回显" if accepted
                                            else "响应含拒绝语义"),
                                           traffic_id=res.get("traffic_id"))
                    probes.append((technique, value, res))
                    if result == "positive" and positive is None:
                        positive = (target, technique, value, res)

            if positive is not None:
                target, technique, value, res = positive
                base = probe_param(ctx, client, guard, target, target["baseline_value"])
                require_response(ctx, item, base, "baseline", target["name"])
                exchanges = [exchange(f"{target['name']}={target['baseline_value']}", base),
                             exchange(f"{target['name']}={value}", res)]
                comparison = {
                    "kind": "comparison",
                    "baseline": {"value": target["baseline_value"],
                                 "status": base.get("status")},
                    "probe": {"value": value, "status": res.get("status")},
                    "verdict": f"负数值 {value} 被 2xx 接受并回显",
                }
                fid = submit_finding(
                    ctx.repo,
                    title=f"参数 {target['name']} 接受负数数值 (业务逻辑缺陷)",
                    vuln_class="business-logic", node_id=item["node_id"],
                    role="business-agent", exchanges=exchanges, comparison=comparison,
                    detail=f"{target['url']} 参数 {target['name']}:提交 {value} 返回 "
                           f"{res.get('status')} 且响应回显负值 — 资金/数量类参数未校验下界",
                )
                finish_item(ctx.repo, item, "positive", f"{technique} on {target['name']}")
                if fid:
                    findings += 1
            else:
                finish_item(ctx.repo, item, "tested")
            items_done += 1
    finally:
        client.close()

    return Outcome("done", f"业务逻辑测试完成: {items_done} 个攻击点,阳性 {findings}",
                   {"items": items_done, "findings": findings})


def _route_params(repo, route_node_id: str) -> list[dict]:
    """param nodes whose parent is this route (form/query both)."""
    parts = route_node_id.split(":")
    route_prefix = f"param:{parts[1]}:{(parts[2] or 'GET').upper()}:{':'.join(parts[3:])}:"
    out = []
    for node in repo.list_surface_nodes(kind="parameter"):
        if node["id"].startswith(route_prefix):
            target = param_target(repo, node)
            if target:
                out.append(target)
    return out


def _route_post(ctx: RunContext, client, guard, node, body: str) -> dict:
    from rangers.agents.domain import route_probe
    return route_probe(ctx.repo, ctx, client, guard, node, body=body or None)
