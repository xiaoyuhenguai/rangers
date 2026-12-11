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
    route_url,
    submit_finding,
)
from rangers.tools.payloadgen import generate

PRIVILEGED_HINTS = ("admin", "manage", "console", "dashboard", "backend", "system")


def _privileged(path: str) -> bool:
    low = path.lower()
    return any(h in low for h in PRIVILEGED_HINTS)


def run_auth(ctx: RunContext) -> Outcome:
    guard = make_guard(ctx)
    client = make_client(ctx.cfg)
    findings = 0
    items_done = 0
    unauth = 0
    idor = 0
    try:
        for item in iter_role_items(ctx.repo, "auth-agent", ctx.task_id):
            vc = item["vuln_class"]
            node = ctx.repo.get_surface_node(item["node_id"])
            if node is None:
                finish_item(ctx.repo, item, "inapplicable", "节点不存在")
                items_done += 1
                continue

            if vc == "auth" and node["kind"] == "route":
                method = (node["method"] or "GET").upper()
                from rangers.agents.domain import route_probe
                res = route_probe(ctx.repo, ctx, client, guard, node,
                                  body="" if method != "GET" else None)
                require_response(ctx, item, res, "anonymous-access")
                if res.get("blocked"):
                    blocked_item(ctx.repo, item, ctx, res.get("reason", ""),
                                 attrs_of(node).get("path") or node["id"])
                    items_done += 1
                    continue

                status = res.get("status") or 0
                path = attrs_of(node).get("path") or "/"
                body = res.get("text") or ""
                ctype = (res.get("headers") or {}).get("content-type") or ""

                # "未授权"的三条硬纪律（都是实战里的伪阳性来源）:
                #   1) JS/静态资源本来就该匿名可读 —— 不算未授权;
                #   2) 匿名 200 但返回登录页 —— 认证仍在, 不算;
                #   3) 匿名 200 但响应不是业务数据(页面壳/空 JSON) —— 不算。
                from rangers.core.exposure import is_data_bearing, is_login_page, is_static_or_js
                why_not = None
                if is_static_or_js(path):
                    why_not = "静态/JS 资源匿名可读, 不构成未授权"
                elif is_login_page(body):
                    why_not = "匿名返回登录页 — 认证仍在, 不构成未授权"
                elif status == 200 and _privileged(path) and not is_data_bearing(body, ctype):
                    why_not = "匿名 200 但响应不是业务数据(页面壳/空 JSON), 不构成未授权"

                if why_not is None and status == 200 and _privileged(path):
                    replay = route_probe(ctx.repo, ctx, client, guard, node,
                                         body="" if method != "GET" else None)
                    require_response(ctx, item, replay, "anonymous-access")
                    ctx.repo.record_ledger(item["node_id"], "auth", "anonymous-access",
                                           "positive",
                                           note=f"特权路径 {path} 匿名 200 且返回业务数据",
                                           traffic_id=replay.get("traffic_id"))
                    exchanges = [exchange("anonymous", res), exchange("anonymous-replay", replay)]
                    comparison = {
                        "kind": "comparison",
                        "baseline": {"expect": "401/403/302"},
                        "probe": {"status": status, "privileged": path},
                        "verdict": f"特权路径 {path} 无认证即可访问业务数据",
                    }
                    fid = submit_finding(
                        ctx.repo,
                        title=f"特权路径 {path} 未授权访问",
                        vuln_class="auth", node_id=item["node_id"], role="auth-agent",
                        exchanges=exchanges, comparison=comparison,
                        detail=f"{method} {route_url(ctx.repo, node)} 匿名访问返回 200 业务数据;"
                               f"路径含特权关键词,应校验是否应要求认证",
                    )
                    finish_item(ctx.repo, item, "positive", f"unauth {path}")
                    if fid:
                        findings += 1
                    unauth += 1
                else:
                    note = why_not or {401: "要求认证", 403: "拒绝匿名", 404: "路由不存在"}.get(
                        status, f"匿名访问 status={status}")
                    ctx.repo.record_ledger(item["node_id"], "auth", "anonymous-access",
                                           "negative", note=note)
                    finish_item(ctx.repo, item, "tested", note)
                items_done += 1

            elif vc == "idor" and node["kind"] == "parameter":
                target = param_target(ctx.repo, node)
                if target is None:
                    finish_item(ctx.repo, item, "inapplicable", "参数节点无法解析目标")
                    items_done += 1
                    continue
                base = probe_param(ctx, client, guard, target, target["baseline_value"])
                require_response(ctx, item, base, "baseline", target["name"])
                if base.get("blocked"):
                    blocked_item(ctx.repo, item, ctx, base.get("reason", ""), target["name"])
                    items_done += 1
                    continue
                swap_resps = []
                for lp in generate("idor", target["baseline_value"]):
                    res = probe_param(ctx, client, guard, target, lp.payload)
                    require_response(ctx, item, res, "id-swap", target["name"])
                    if not res.get("blocked") and not res.get("error"):
                        swap_resps.append((lp.payload, res))
                ok_swaps = [(p, r) for p, r in swap_resps if (r.get("status") or 0) == 200]
                distinct = {(r.get("status"), len(r.get("text") or "")) for _, r in ok_swaps}

                if ok_swaps and base.get("status") == 200 and (len(distinct) > 1 or
                        (base.get("text") or "") != (ok_swaps[0][1].get("text") or "")):
                    ctx.repo.record_ledger(item["node_id"], "idor", "id-swap", "positive",
                                           param=target["name"],
                                           note=f"{len(ok_swaps)} 个换 ID 均可访问",
                                           traffic_id=ok_swaps[0][1].get("traffic_id"))
                    probe = ok_swaps[0][1]
                    exchanges = [exchange(f"id={target['baseline_value']}", base),
                                 exchange(f"id-swap {ok_swaps[0][0][:30]}", probe)]
                    comparison = {
                        "kind": "comparison",
                        "baseline": {"id": target["baseline_value"],
                                     "status": base.get("status"),
                                     "len": len(base.get("text") or "")},
                        "probe": {"id": ok_swaps[0][0][:30], "status": probe.get("status"),
                                  "len": len(probe.get("text") or "")},
                        "verdict": "不同 ID 匿名均可访问且响应不同 — 水平越权候选",
                    }
                    fid = submit_finding(
                        ctx.repo,
                        title=f"参数 {target['name']} 水平越权 (IDOR)",
                        vuln_class="idor", node_id=item["node_id"], role="auth-agent",
                        exchanges=exchanges, comparison=comparison,
                        detail=f"{target['url']} 参数 {target['name']}: "
                               f"基线值 {target['baseline_value']} 与换用其他 ID 均返回 200 且内容不同;"
                               f"需在 verification 阶段以双账号复核",
                    )
                    finish_item(ctx.repo, item, "positive", "id-swap 可达")
                    if fid:
                        findings += 1
                    idor += 1
                else:
                    reason = "换 ID 不可达或无差分" if swap_resps else "探测失败"
                    ctx.repo.record_ledger(item["node_id"], "idor", "id-swap", "negative",
                                           param=target["name"], note=reason)
                    finish_item(ctx.repo, item, "tested", reason)
                items_done += 1
            else:
                ctx.repo.record_ledger(item["node_id"], vc, "scope", "inapplicable",
                                       note="节点类型与漏洞类不匹配")
                finish_item(ctx.repo, item, "inapplicable", "类型不匹配")
                items_done += 1
    finally:
        client.close()

    return Outcome("done", f"认证/越权测试完成: {items_done} 个攻击点,阳性 {findings} "
                           f"(未授权访问 {unauth}, IDOR {idor})",
                   {"items": items_done, "findings": findings, "unauth": unauth, "idor": idor})
