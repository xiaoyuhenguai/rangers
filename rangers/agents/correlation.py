from __future__ import annotations

from rangers.agents.base import Outcome, RunContext
from rangers.agents.domain import attrs_of
from rangers.graph.guards import chainable_combinations


def run_correlation(ctx: RunContext) -> Outcome:
    """correlation-001: 链规则扫描 confirmed/reproduced 组合, 落库为 attack-path。

    每条链的 steps 结构化 (上游平台 attackPath 形态): 每个环节 finding 一条 step,
    带 node_id/target_url/role + 该环节要证明的前置条件 (verify), 供后续阶段真实验证;
    黑板沉淀链验证清单。路径状态支持 candidate → validated/blocked/closed 推进。
    """
    combos = chainable_combinations(ctx.repo)
    persisted = {ap["title"] for ap in ctx.repo.list_attack_paths()}
    created: list[str] = []
    for combo in combos:
        if combo["rule"] in persisted:
            continue
        steps = []
        verify_notes = []
        for seq, (vuln_class, fids) in enumerate(combo["findings"].items(), 1):
            fid = fids[0]  # 同 class 多 finding 时取首个代表 (其余进黑板)
            finding = ctx.repo.get_finding(fid)
            node = ctx.repo.get_surface_node(finding["node_id"]) if (finding and finding["node_id"]) else None
            attrs = attrs_of(node) if node else {}
            steps.append({
                "sequence": seq,
                "finding": fid,
                "vuln_class": vuln_class,
                "node_id": finding["node_id"] if finding else None,
                "target_url": (node["url"] if node else None)
                              or (attrs.get("url"))
                              or (finding["title"] if finding else ""),
                "verify": _verify_for_chain(ctx.repo, combo["rule"], vuln_class, fid),
            })
            verify_notes.append(f"{seq}.{fid}:{steps[-1]['verify']}")
        pid = ctx.repo.add_attack_path(combo["rule"], steps, status="candidate")
        created.append(pid)
        ctx.repo.add_blackboard(
            "attack-path",
            f"[{combo['rule']}] 候选链: 需按序真实验证前置条件后标记 validated. "
            f"验证清单: {'; '.join(verify_notes)}",
            author="correlation-agent",
        )

    if ctx.llm is not None and combos:
        _llm_narrative(ctx, combos)

    ctx.event("correlation.scan", {"combos": len(combos), "created": len(created)})
    if not combos:
        return Outcome("done", "链规则扫描: 无可链组合 (无 attack-path 需要落库)")
    return Outcome("done", f"链规则扫描: {len(combos)} 组合命中,新建 {len(created)} 条 attack-path",
                   {"combos": len(combos), "created": created,
                    "hint": "候选链需真实验证前置(身份/资产/时序相容)后, "
                            "用 update_attack_path 推进 validated/blocked"})


def _verify_for_chain(repo, rule: str, vuln_class: str, fid: str) -> str:
    """每个链环节需要证明的具体前置条件 (上游平台: chain steps 需 validation)。"""
    finding = repo.get_finding(fid)
    cond = {
        "ssrf": "确认该 SSRF 能访问链下一环所需的内网地址/端口 (读 OAST 回调或响应差异)",
        "rce": "确认利用入口对链上资产可达且命令/代码执行可观测",
        "lfi": "确认读取到可供下一环利用的文件 (配置/日志/凭证)",
        "idor": "确认越权可读对象属同账号体系, 换号后可复用身份令牌",
        "auth": "确认该匿名入口与后续 IDOR 指向同一数据源",
        "upload": "确认上传产物可被后续环节以 URL 访问并执行",
        "information-disclosure": "确认泄露内容 (源码/配置) 含可登录凭据或内部路径",
        "hardcoded-credential": "确认泄露凭证当前仍有效且目标服务可达",
    }
    base = cond.get(vuln_class, "独立重放该 finding, 记录可验证证据 (traffic/差异)")
    return f"{base} [链: {rule}]"


def list_chain_steps(repo) -> list[dict]:
    """展平全部 attack-path 的步骤 (供验证阶段领取具体验证目标)。"""
    out = []
    for ap in repo.list_attack_paths():
        try:
            import json
            steps = json.loads(ap["steps_json"] or "[]")
        except (ValueError, TypeError):
            continue
        for s in steps:
            out.append({"path": ap["title"], "path_id": ap["id"],
                        "status": ap["status"], **s})
    return out


def _llm_narrative(ctx: RunContext, combos: list[dict]) -> None:
    """Optional LLM refinement: 每条 attack-path 补一段可读的影响叙事到黑板。"""
    import json

    from rangers.graph.prompts import system_prompt

    try:
        text = ctx.llm.invoke(
            system_prompt("correlation-agent"),
            "以下是链规则命中的攻击组合,请为每条写 1-2 句影响叙事 (中文,面向报告读者),"
            "返回 JSON 数组 [{\"rule\": \"...\", \"narrative\": \"...\"}]:\n"
            + "\n".join(f"- {c['rule']}: {c['impact']}" for c in combos),
        )
        data = json.loads(text[text.index("["):text.rindex("]") + 1])
    except Exception as exc:
        ctx.event("correlation.llm-failed", {"error": repr(exc)})
        return
    if not isinstance(data, list):
        return
    for entry in data:
        if isinstance(entry, dict) and entry.get("rule") and entry.get("narrative"):
            ctx.repo.add_blackboard(
                "attack-path-narrative",
                f"[{entry['rule']}] {str(entry['narrative'])[:300]}",
                author="correlation-agent",
            )
