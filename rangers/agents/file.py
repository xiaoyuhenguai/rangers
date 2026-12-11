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
from rangers.tools.payloadgen import generate

LFI_SIGS = ["root:x:0:0", "root:*:0:0", "[fonts]", "[extensions]", "daemon:", "bin/bash",
            "bitbucket", "for 16-bit app support"]
FILE_INPUT_HINTS = ("file", "upload", "avatar", "attachment", "image", "photo")


def _lfi_hit(text: str) -> str | None:
    low = text.lower()
    for sig in LFI_SIGS:
        if sig.lower() in low:
            return sig
    return None


def run_file(ctx: RunContext) -> Outcome:
    guard = make_guard(ctx)
    client = make_client(ctx.cfg)
    findings = 0
    items_done = 0
    try:
        for item in iter_role_items(ctx.repo, "file-agent", ctx.task_id):
            vc = item["vuln_class"]
            node = ctx.repo.get_surface_node(item["node_id"])
            if node is None:
                finish_item(ctx.repo, item, "inapplicable", "节点不存在")
                items_done += 1
                continue

            if node["kind"] == "route" and vc == "upload":
                upload_params = [
                    n for n in ctx.repo.list_surface_nodes(kind="parameter")
                    if any(h in (attrs_of(n).get("name") or "").lower()
                           for h in FILE_INPUT_HINTS)
                ]
                if not upload_params:
                    ctx.repo.record_ledger(item["node_id"], "upload", "upload-point",
                                           "inapplicable", note="无文件上传参数")
                    finish_item(ctx.repo, item, "inapplicable", "无上传点")
                else:
                    ctx.repo.record_ledger(item["node_id"], "upload", "upload-point",
                                           "blocked", note="存在上传参数,需人工/浏览器构造文件上传验证")
                    finish_item(ctx.repo, item, "blocked", "上传参数存在,留待浏览器/人工验证")
                items_done += 1
                continue

            if node["kind"] != "parameter":
                ctx.repo.record_ledger(item["node_id"], vc, "scope", "inapplicable",
                                       note="文件类攻击点需参数节点")
                finish_item(ctx.repo, item, "inapplicable", "非参数节点")
                items_done += 1
                continue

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

            results: dict[str, str] = {}
            notes: dict[str, str] = {}
            positives: list[tuple[str, str, dict]] = []
            for lp in generate("lfi"):
                if lp.technique in results and results[lp.technique] == "positive":
                    continue
                res = probe_param(ctx, client, guard, target, lp.payload)
                require_response(ctx, item, res, lp.technique, target["name"])
                if res.get("blocked"):
                    results[lp.technique] = "blocked"
                    notes[lp.technique] = f"被拦截: {res.get('reason', '')[:80]}"
                    continue
                sig = _lfi_hit(res.get("text") or "")
                if sig and (res.get("status") or 0) == 200 and not _lfi_hit(base.get("text") or ""):
                    results[lp.technique] = "positive"
                    notes[lp.technique] = f"命中文件内容特征: {sig}"
                    positives.append((lp.technique, lp.payload, res))
                else:
                    results[lp.technique] = results.get(lp.technique) or "negative"

            # tech → positive 探测的 traffic (证据回溯)
            tech_traffic = {t: r.get("traffic_id") for t, _, r in positives}
            for tech, result in results.items():
                ctx.repo.record_ledger(item["node_id"], vc, tech, result,
                                       param=target["name"],
                                       note=notes.get(tech) if result != "positive" else None,
                                       traffic_id=tech_traffic.get(tech))

            if positives:
                pos_techs = sorted({t for t, _, _ in positives})
                probe = positives[0][2]
                exchanges = [exchange("baseline", base)] + [
                    exchange(f"{t}:{p[:40]}", r) for t, p, r in positives[:3]
                ]
                comparison = {
                    "kind": "comparison",
                    "baseline": {"status": base.get("status"),
                                 "len": len(base.get("text") or "")},
                    "probe": {"status": probe.get("status"),
                              "len": len(probe.get("text") or "")},
                    "verdict": f"{vc} 阳性,techniques={pos_techs}",
                }
                fid = submit_finding(
                    ctx.repo,
                    title=f"参数 {target['name']} 存在路径穿越/任意文件读取 (LFI)",
                    vuln_class=vc, node_id=item["node_id"], role="file-agent",
                    exchanges=exchanges, comparison=comparison,
                    detail=f"{target['url']} 参数 {target['name']}:payload "
                           f"{positives[0][1][:80]} 返回敏感文件内容特征",
                )
                finish_item(ctx.repo, item, "positive", f"techniques={pos_techs}")
                if fid:
                    findings += 1
            else:
                finish_item(ctx.repo, item, "tested")
            items_done += 1
    finally:
        client.close()

    return Outcome("done", f"文件类测试完成: {items_done} 个攻击点,阳性 {findings}",
                   {"items": items_done, "findings": findings})
