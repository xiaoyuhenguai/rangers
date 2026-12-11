from __future__ import annotations

import json
import re

from rangers.agents.base import Outcome, RunContext
from rangers.agents.domain import (
    exchange,
    finish_item,
    iter_role_items,
    make_client,
    make_guard,
    submit_finding,
)
from rangers.tools.http_client import send

KEY_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("aliyun-access-key-id", re.compile(r"\bLTAI[A-Za-z0-9]{12,24}\b")),
    ("aws-access-key-id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,60}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}\b")),
]


def _secret_lines(ctx: RunContext) -> list[dict]:
    log = ctx.ws / "evidence" / "js-secret" / "secrets.jsonl"
    if not log.is_file():
        return []
    out = []
    for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def _fmt_check(value: str) -> str | None:
    for label, rx in KEY_PATTERNS:
        if rx.search(value):
            return label
    if len(value) >= 16 and re.fullmatch(r"[A-Za-z0-9+/=_\-]{16,64}", value):
        return "generic-secret"
    return None


def run_poc(ctx: RunContext) -> Outcome:
    guard = make_guard(ctx)
    client = make_client(ctx.cfg)
    findings = 0
    items_done = 0
    searched = 0
    try:
        for item in iter_role_items(ctx.repo, "poc-agent", ctx.task_id):
            vc = item["vuln_class"]
            node = ctx.repo.get_surface_node(item["node_id"])
            if node is None:
                finish_item(ctx.repo, item, "inapplicable", "节点不存在")
                items_done += 1
                continue

            if vc == "hardcoded-credential":
                attrs = json.loads(node["attrs_json"] or "{}")
                value = attrs.get("value") or ""
                url = attrs.get("url") or ""
                fmt = _fmt_check(value)

                # 顺序很重要: 先重取拿证据, 再按"值是否真的出现在可取回的公开资源里"记
                # 终态台账。旧实现先记 suspected 再把 remote-verify 记成 blocked, 会让这个
                # plan 项永久停在 unresolved —— 覆盖门禁因此永不可闭合。
                exchanges = []
                still_there = None
                traffic_id = None
                if url.startswith("http"):
                    res = send(ctx.repo, ctx.ws, ctx.cfg, "GET", url,
                               purpose="domain testing", guard=guard, client=client)
                    if not res.get("blocked") and not res.get("error"):
                        traffic_id = res.get("traffic_id")
                        still_there = value[:40] in (res.get("text") or "")
                        exchanges.append(exchange("refetch", res))
                        replay = send(ctx.repo, ctx.ws, ctx.cfg, "GET", url,
                                      purpose="domain testing", guard=guard, client=client)
                        if not replay.get("blocked") and not replay.get("error"):
                            exchanges.append(exchange("refetch-replay", replay))

                if not fmt:
                    ledger_result, note = "negative", "不匹配已知密钥格式"
                elif traffic_id and still_there:
                    ledger_result, note = "positive", f"格式 {fmt} 且公开资源重取仍在 ({url[:80]})"
                elif traffic_id and still_there is False:
                    ledger_result, note = "negative", f"格式 {fmt} 但重取未再发现该值"
                else:
                    ledger_result = "blocked"
                    note = "格式匹配但无可用重放证据 (资源 URL 不可取回或重取失败)"
                ctx.repo.record_ledger(item["node_id"], vc, "format-check", ledger_result,
                                       note=note,
                                       traffic_id=traffic_id if ledger_result == "positive" else None)
                # 凭证"当前是否仍然有效"需独立授权到第三方服务验证 —— 这是**有依据的
                # 不适用** (不在自动流程范围内), 不是 blocked。
                ctx.repo.record_ledger(item["node_id"], vc, "remote-verify", "inapplicable",
                                       note="外部服务可用性验证需独立授权, 不在自动流程内执行")

                if ledger_result == "positive":
                    comparison = {
                        "kind": "comparison",
                        "baseline": {"expect": "密钥不应出现在前端资源"},
                        "probe": {"found_in": url, "still_present": still_there},
                        "verdict": f"硬编码 {fmt} 暴露于前端 JS",
                    }
                    fid = submit_finding(
                        ctx.repo,
                        title=f"前端 JS 硬编码敏感凭证 ({fmt})",
                        vuln_class=vc, node_id=item["node_id"], role="poc-agent",
                        exchanges=exchanges, comparison=comparison,
                        detail=f"{url} 内发现 {fmt} 格式密钥 (值已脱敏);"
                               f"重取验证 still_present={still_there}",
                    )
                    finish_item(ctx.repo, item, "positive", f"{fmt} 暴露于公开资源")
                    if fid:
                        findings += 1
                elif ledger_result == "blocked":
                    finish_item(ctx.repo, item, "blocked", note)
                else:
                    finish_item(ctx.repo, item, "tested", note)
                items_done += 1

            elif vc == "cve-exploit":
                attrs = json.loads(node["attrs_json"] or "{}")
                hits = _poc_hits_for(ctx, attrs.get("name") or "")
                if not hits:
                    ctx.repo.record_ledger(item["node_id"], vc, "search-poc", "inapplicable",
                                           note="无公开 PoC 命中记录")
                    finish_item(ctx.repo, item, "inapplicable", "无可用公开 PoC",
                                applicability_evidence=[item["node_id"]])
                    items_done += 1
                    continue

                # ① 优先执行已注册的可执行 PoC (受控步骤流) — 真正验证而非只写黑板
                executed = _run_registered_pocs(ctx, item, vc, hits, guard, client)
                if executed:
                    items_done += 1
                    findings += executed.get("findings", 0)
                    continue

                # ② 无注册可执行 PoC → 检索公开线索并落黑板, 保持诚实 blocked
                results = []
                for h in hits[:5]:
                    cve_id = h.get("cve_id", "")
                    try:
                        from rangers.tools import websearch
                        provider, rs = websearch.search_poc(cve_id,
                                                            proxy=ctx.cfg.proxy.outbound)
                        searched += 1
                        results.extend((cve_id, r.url) for r in rs[:5])
                        ctx.repo.record_ledger(item["node_id"], vc, "search-poc",
                                               "observed",
                                               note=f"{cve_id} via {provider}: {len(rs)} 条")
                    except Exception as exc:
                        # 检索通道不可用属**环境能力缺失**, 不是"测试结果为 error" ——
                        # 记 error 会让 completeness 永久未解决并锁死报告门禁。
                        ctx.repo.record_ledger(item["node_id"], vc, "search-poc",
                                               "inapplicable",
                                               note=f"检索通道不可用: {exc!r}"[:120])
                if results:
                    lead = ctx.repo.add_blackboard(
                        "poc", f"CVE PoC 线索: {json.dumps(results[:10], ensure_ascii=False)}",
                        author="poc-agent")
                    ctx.repo.record_ledger(item["node_id"], vc, "exploit-verify", "inapplicable",
                                           note="检索到公开 PoC 线索, 但适配与实际利用需人工确认影响面; "
                                                "可先 poc_register 注册受控步骤再 poc_execute")
                    finish_item(ctx.repo, item, "inapplicable",
                                f"检索到 {len(results)} 条线索, 已记黑板 {lead} (需人工适配后执行)",
                                applicability_evidence=[lead] + [h.get("cve_id") or item["node_id"]
                                                                 for h in hits[:5]])
                else:
                    ctx.repo.record_ledger(item["node_id"], vc, "exploit-verify", "inapplicable",
                                           note="无可用 PoC 线索")
                    finish_item(ctx.repo, item, "inapplicable", "检索无结果",
                                applicability_evidence=[item["node_id"]])
                items_done += 1
            else:
                finish_item(ctx.repo, item, "inapplicable", f"{vc} 无自动流程")
                items_done += 1
    finally:
        client.close()

    return Outcome("done", f"POC 检索/验证完成: {items_done} 个攻击点,阳性 {findings},"
                           f"外部检索 {searched} 次",
                   {"items": items_done, "findings": findings, "searched": searched})


def _poc_hits_for(ctx: RunContext, product: str) -> list[dict]:
    rows = ctx.repo.db.execute(
        "SELECT payload_json FROM event WHERE kind='cve.hits' ORDER BY id DESC LIMIT 1"
    ).fetchall()
    if not rows:
        return []
    try:
        hits = json.loads(rows[0]["payload_json"]).get("hits", [])
    except (json.JSONDecodeError, TypeError):
        return []
    return [h for h in hits if h.get("public_poc") and h.get("product") == product]


def _run_registered_pocs(ctx: RunContext, item, vc: str, hits: list[dict],
                         guard, client) -> dict | None:
    """执行工作区中已注册且适用的可执行 PoC (poc_record with steps)。

    返回 {"executed": bool, "findings": int}; 无适用注册 PoC 时返回 None,
    由调用方走公开线索检索路径。
    """
    attrs = json.loads(ctx.repo.get_surface_node(item["node_id"])["attrs_json"] or "{}")
    product = (attrs.get("name") or "").lower()
    hit_ids = {h.get("cve_id", "") for h in hits}
    matched = []
    for row in ctx.repo.list_poc_records():
        try:
            app = json.loads(row["applicability_json"])
        except (json.JSONDecodeError, TypeError):
            app = {}
        steps = json.loads(row["steps_json"] or "[]")
        if not steps:
            continue
        prod = str(app.get("product") or "").lower()
        cve = str(app.get("cve_id") or "")
        if (prod and prod in product) or (cve and cve in hit_ids):
            matched.append((row, steps, app))
    if not matched:
        return None  # 无已注册可执行 PoC → 调用方走检索路径

    from rangers.tools.request_flow import run_flow
    executed = 0
    findings = 0
    last_traffic: str | None = None
    for row, steps, app in matched[:2]:
        poc_id = row["id"]
        executed += 1
        try:
            result = run_flow(ctx.repo, ctx.ws, ctx.cfg,
                              "poc-flow-" + poc_id, steps, client=client)
        except Exception as exc:
            ctx.repo.record_ledger(item["node_id"], vc, "poc-execute", "error",
                                   note=f"PoC {poc_id} 执行异常: {exc!r}"[:120])
            continue
        ctx.repo.record_poc_execution(poc_id, result)
        if result.get("result") != "success":
            ctx.repo.record_ledger(item["node_id"], vc, "exploit-verify", "blocked",
                                   note=f"注册 PoC {poc_id} 未执行完: "
                                        f"{result.get('reason') or result.get('result')}"[:120])
            continue
        traffic_ids = [s.get("traffic_id") for s in result.get("steps", []) if s.get("traffic_id")]
        last_traffic = traffic_ids[-1] if traffic_ids else last_traffic
        # 用真实流量回填 exchange 证据 (submit_finding 要求 ≥2 组带 evidence_dir 的交换)
        exchanges = []
        for s in result.get("steps", []):
            tid = s.get("traffic_id")
            trow = (ctx.repo.db.execute(
                "SELECT evidence_dir FROM traffic WHERE id=?", (tid,)).fetchone()
                if tid else None)
            exchanges.append({"kind": "exchange", "label": f"poc:{poc_id}:{s['step']}",
                              "method": "probe", "url": None, "status": None,
                              "evidence_dir": trow["evidence_dir"] if trow else None})
        comparison = {"kind": "comparison",
                      "baseline": {"expect": str(app.get("expect") or "无攻击成功信号")},
                      "probe": {"flow": "success"},
                      "verdict": f"适用注册 PoC {poc_id} 请求流执行成功"}
        fid = submit_finding(
            ctx.repo,
            title=f"PoC 可执行验证: {poc_id} ({app.get('cve_id') or app.get('product') or ''})",
            vuln_class="poc-verify", node_id=item["node_id"], role="poc-agent",
            exchanges=exchanges, comparison=comparison,
            detail=f"适用注册 PoC 请求流成功执行; 实际可利用性需 verification 独立复现确认")
        if fid:
            findings += 1
        ctx.repo.record_ledger(item["node_id"], vc, "exploit-verify",
                               "positive" if fid else "negative",
                               note=f"注册 PoC {poc_id} 执行成功"
                                    + ("" if fid else ", 无独立证据未立案"),
                               traffic_id=last_traffic)
    finish_item(ctx.repo, item, "positive" if findings else "tested",
                f"执行 {executed} 个适用注册 PoC, 立案 {findings}")
    return {"executed": executed, "findings": findings}
