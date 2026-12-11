from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from rangers.core.state import StateRepo
from rangers.tools.payloadgen import depth_core

TERMINAL_LEDGER_RESULTS = {"positive", "negative"}
RETEST_TASK_PREFIX = "coverage-"


def latest_ledger(rows) -> list:
    latest = {(row["param"], row["technique"]): row for row in rows}
    return list(latest.values())


def baseline_gate(repo: StateRepo) -> str | None:
    if repo.count_traffic() == 0:
        return "无任何基线流量 — 先爬取或导入流量再进入测试"
    return None


def recon_gate(repo: StateRepo, ws: Path) -> str | None:
    if not (ws / "reports" / "recon-summary.md").is_file():
        return "recon-summary.md 未生成,信息收集未闭合"
    return None


def plan_gate(repo: StateRepo) -> str | None:
    task = repo.get_task("plan-001")
    if task is None or task["status"] not in ("done", "skipped"):
        return "plan-001 未闭合"
    if not repo.list_plan_items():
        return "attack plan 为空 — surface 无可测攻击点或 plan 生成失败"
    return None


def depth_gate(repo: StateRepo, role: str) -> str | None:
    """injection-agent 出口: 声称测过的 node×class 必须覆盖强制技术清单。

    `depth_core` 里只放**任何目标上都能给出判定**的技术 (引号/布尔/报错/时间、反射/过滤
    绕过)。条件性技术 (有 WAF 才有绕过、有浏览器才能判 DOM) 不列入强制清单 —— 它们仍然
    会被测并记台账, 但不参与"测完没测完"的判定, 否则无 WAF 或没有浏览器的目标会让这个
    门禁永远不可过 (见 OPTIMIZATION_ROADMAP.md §3.2)。
    判定口径与 core/completion 共用 verified_techniques (只认 positive/negative), 再叠加
    知识停测条件豁免 (带证据的 inapplicable) —— 与 item_result 完全同源, 不各判各的。
    """
    from rangers.core.completion import stop_rule_excuses, verified_techniques
    if role != "injection-agent":
        return None
    gaps = []
    for item in repo.list_plan_items():
        if item["status"] not in ("tested", "positive"):
            continue
        node_id = item["node_id"]
        vuln_class = item["vuln_class"]
        core = depth_core(vuln_class)
        if not core:
            continue
        rows = repo.list_ledger(node_id=node_id, vuln_class=vuln_class)
        # 判定口径与 completion.item_result 共用: 已验证 (positive/negative) ∪ 知识停测条件
        # 豁免 (带证据的 inapplicable) —— 两处必须一致, 否则门禁与完成判定会互相打架。
        covered = verified_techniques(rows) | set(stop_rule_excuses(repo, node_id, vuln_class, core))
        missing = core - covered
        if missing:
            gaps.append({"node": node_id, "class": vuln_class, "missing": sorted(missing)})
    if gaps:
        return "注入深度缺口: " + json.dumps(gaps[:10], ensure_ascii=False)
    return None


def evidence_gate(repo: StateRepo) -> str | None:
    for finding in repo.list_findings():
        if finding["status"] != "candidate":
            continue
        items = json.loads(finding["evidence_json"]).get("items", [])
        exchanges = [i for i in items if i.get("kind") == "exchange"]
        comparisons = [i for i in items if i.get("kind") == "comparison"]
        if len(exchanges) < 2 or len(comparisons) < 1:
            return (f"finding {finding['id']} 证据不足: "
                    f"需 ≥2 组请求响应 + ≥1 组对比,当前 {len(exchanges)}+{len(comparisons)}")
    return None


def completeness_gaps(repo: StateRepo) -> list:
    from rangers.core.completion import item_result, complete
    return [i for i in repo.list_plan_items() if not complete(item_result(repo, i))]


def completeness_gate(repo: StateRepo) -> str | None:
    gaps = completeness_gaps(repo)
    if not gaps:
        return None
    detail = []
    for gap in gaps[:5]:
        rows = repo.list_ledger(gap["node_id"], gap["vuln_class"])
        latest = {(r["param"], r["technique"]): r for r in rows}
        bad = [f"{r['technique']}{'@' + r['param'] if r['param'] else ''}={r['result']}"
               for r in latest.values() if r["result"] in ("error", "blocked", "suspected")]
        detail.append(gap["id"] + (f"(未判定: {', '.join(bad[:3])})" if bad else ""))
    return ("plan 项无终态测试结果: " + "; ".join(detail)
            + "。某技术在本会话确实无法判定时(需登录态/环境依赖), 用 "
              "applicability_declare(item_id, reason, evidence) 写明依据, 或让用户提供凭证/豁免 —— "
              "不要原样重测同一项")


def pending_retests(repo: StateRepo) -> list:
    return [t for t in repo.list_tasks()
            if t["id"].startswith(RETEST_TASK_PREFIX)
            and t["status"] not in ("done", "skipped")]


def completeness_exit_gate(repo: StateRepo) -> str | None:
    """completeness-001 出口: 缺口可以存在, 但缺口必须有在途复测任务接着, 否则不得完成。

    注意: 在途复测**不能**当作"缺口已闭合"放行 —— 复测只是把问题带回 domain,
    结论没回来之前 completeness 就不算做完 (否则报告会带着未判定的项收尾)。
    """
    return completeness_gate(repo)


@dataclass(frozen=True)
class ChainRule:
    """硬编码攻击链模式 (照 上游平台 `methodology/chain.ts` 的 8 模式 + confidence)。

    与知识级链 (``chains_with``/``severity_boost``, 描述"SSRF 能配上 XXE 拿文件") 区分:
    本表是**发现级**链 —— 只有两个环节都已被 confirmed/reproduced, 才判定为可链组合。
    ``verify_steps`` 是收尾关联时必须真实验证的前置条件, 不是叙事。
    """
    title: str
    requires: tuple[str, ...]
    impact: str
    confidence: float
    verify_steps: tuple[str, ...]


# 类别别名/标题正则: finding.vuln_class 归类不精确时, 用标题正则补判
# (照 上游平台 chain.ts 的纯正则链检测; 无 LLM)。
CLASS_PATTERNS: dict[str, str] = {
    "ssrf": r"ssrf|server[- ]?side\s*request|服务端请求|内网探测",
    "rce": r"\brce\b|remote\s*code\s*exec|命令执行|代码执行|命令注入",
    "lfi": r"\blfi\b|local\s*file|路径遍历|目录遍历|文件包含|任意文件读",
    "information-disclosure": r"信息泄露|信息泄漏|源码泄露|源码泄漏|source\s*leak|disclosure",
    "hardcoded-credential": r"硬编码|默认口令|默认密码|hardcoded|credential|凭证泄露",
    "idor": r"\bidor\b|越权|水平越权|对象引用",
    "weak-credential": r"弱口令|默认口令|默认密码|weak\s*cred",
    "session-fixation": r"会话固定|session\s*fixation",
    "broken-auth": r"认证绕过|鉴权绕过|broken\s*auth|auth\s*bypass",
    "unauth-access": r"未授权访问|未授权|anonymous\s*access|unauth",
    "upload": r"文件上传|上传|upload",
    "auth": r"认证|鉴权|auth",
}

CHAIN_RULES: list[ChainRule] = [
    ChainRule("SSRF→RCE", ("ssrf", "rce"), "SSRF 打内网服务升级为 RCE", 0.75,
              ("确认 SSRF 可访问下一环内网地址/端口", "确认内网服务存在可利用入口",
               "确认命令执行结果可观测 (回显/OAST)")),
    ChainRule("LFI→RCE", ("lfi", "rce"), "LFI 读敏感文件/日志投毒升级为 RCE", 0.7,
              ("确认 LFI 能读到日志/配置等可写路径", "确认日志投毒内容被执行",
               "确认代码执行可观测")),
    ChainRule("source-leak→credential-abuse", ("information-disclosure", "hardcoded-credential"),
              "源码泄露含凭证可登录后台", 0.6,
              ("确认泄露内容含可用凭证", "确认凭证当前仍有效", "确认可登录到具体后台/服务")),
    ChainRule("export→idor-scale", ("idor",), "导出接口 IDOR 可批量拉取数据", 0.55,
              ("确认越权对象属他人数据", "确认可脚本化批量枚举", "记录可复现的越权样本")),
    ChainRule("default-cred→admin", ("weak-credential",), "默认凭证进入管理后台", 0.5,
              ("确认默认/弱口令可登录", "确认登录身份具备管理权限")),
    ChainRule("session-forgery→admin", ("session-fixation", "broken-auth"),
              "会话伪造提权到管理员", 0.65,
              ("确认会话令牌可被预测/伪造", "确认伪造令牌被服务端接受",
               "确认身份具备管理权限")),
    ChainRule("unauth-storage→malicious-upload", ("unauth-access", "upload"),
              "未授权存储桶可上传恶意文件", 0.6,
              ("确认存储端点为未授权可写", "确认上传产物可被 URL 访问", "确认产物可被执行/解析")),
    ChainRule("unauth+idor→mass-enumeration", ("auth", "idor"),
              "未授权访问叠加 IDOR,可匿名批量枚举全量数据", 0.7,
              ("确认匿名身份可访问接口", "确认可越权读取他人对象", "确认可批量枚举")),
]


def _norm(t: str) -> str:
    return t.replace("_", "-").replace(" ", "-").lower()


def _fids_for(token: str, types: dict[str, list[str]],
              titled: list[tuple[str, str]]) -> list[str]:
    """某环节的 finding id 列表: 先按规范类名精确匹配, 再按标题正则兜底。"""
    fids = list(types.get(token, []))
    pattern = CLASS_PATTERNS.get(token)
    if pattern:
        regex = re.compile(pattern, re.IGNORECASE)
        for fid, title in titled:
            if regex.search(title) and fid not in fids:
                fids.append(fid)
    return fids


def chainable_combinations(repo: StateRepo) -> list[dict]:
    """已证实 (confirmed/reproduced) 的可链组合 —— 用于 correlation 落库。"""
    confirmed = [f for f in repo.list_findings() if f["status"] in ("confirmed", "reproduced")]
    types: dict[str, list[str]] = {}
    titled: list[tuple[str, str]] = []
    for f in confirmed:
        types.setdefault(_norm(f["vuln_class"]), []).append(f["id"])
        titled.append((f["id"], f["title"] or ""))
    combos = []
    for rule in CHAIN_RULES:
        findings: dict[str, list[str]] = {}
        ok = True
        for token in rule.requires:
            fids = _fids_for(token, types, titled)
            if not fids:
                ok = False
                break
            findings[token] = fids
        if ok:
            combos.append({
                "rule": rule.title, "impact": rule.impact, "findings": findings,
                "confidence": rule.confidence, "verify_steps": list(rule.verify_steps),
            })
    return combos


def chain_hints(repo: StateRepo, limit: int = 5) -> list[dict]:
    """近似命中的链方向 (至少具备一个环节) —— 计划阶段提示"该往哪个方向打"。

    只报告规则所需环节里已具备的与仍缺的, 不做任何"可链"结论; 已完全命中的规则不在
    这里重复 (它们由 chainable_combinations 负责)。
    """
    confirmed = [f for f in repo.list_findings() if f["status"] in ("confirmed", "reproduced")]
    types: dict[str, list[str]] = {}
    titled: list[tuple[str, str]] = []
    for f in confirmed:
        types.setdefault(_norm(f["vuln_class"]), []).append(f["id"])
        titled.append((f["id"], f["title"] or ""))
    hints = []
    for rule in CHAIN_RULES:
        have = [t for t in rule.requires if _fids_for(t, types, titled)]
        missing = [t for t in rule.requires if t not in have]
        if have and missing:
            ratio = len(have) / len(rule.requires)
            hints.append({
                "rule": rule.title, "impact": rule.impact,
                "have": have, "missing": missing,
                "confidence": round(rule.confidence * ratio, 2),
                "verify_steps": list(rule.verify_steps),
            })
    hints.sort(key=lambda h: (h["confidence"], len(h["have"])), reverse=True)
    return hints[:limit]


def correlation_gate(repo: StateRepo) -> str | None:
    combos = chainable_combinations(repo)
    if not combos:
        return None
    persisted = {ap["title"] for ap in repo.list_attack_paths()}
    unpersisted = [c["rule"] for c in combos if c["rule"] not in persisted]
    if unpersisted:
        return f"存在可链组合未落库为 attack-path: {unpersisted}"
    return None


def freeattack_gate(repo: StateRepo) -> str | None:
    # 资产有两个终态: tested (有验证结论) 与 blocked (有阻塞原因, 例如第三方凭据
    # 可用性验证需独立授权)。只认 tested 会让任何 blocked 资产把流程永远卡死, 也与
    # update_asset/asset_update 声明的终态集合自相矛盾。
    untested = [a["id"] for a in repo.list_assets()
                if a["status"] not in ("tested", "blocked")]
    if untested:
        return f"资产未达终态 (tested/blocked): {untested[:10]}"
    rounds = repo.db.execute(
        "SELECT COUNT(*) AS n FROM event WHERE kind='freeattack.round'"
    ).fetchone()["n"]
    if rounds < 1:
        return "freeattack 至少需要一轮迭代"
    if completeness_gaps(repo):
        return "Unresolved plan items remain after exploration"
    return None


def coverage_gate(repo: StateRepo, ws: Path) -> str | None:
    reason = completeness_gate(repo)
    if reason:
        return reason
    summary = repo.coverage_summary()
    untested = summary.get("untested", 0)
    if untested:
        untested_nodes = [n["node_id"] for n in repo.list_coverage("untested")][:10]
        return f"coverage untested={untested}: {untested_nodes}"
    dg = depth_gate(repo, "injection-agent")
    if dg:
        return dg
    return None


def final_report_gate(repo: StateRepo, ws: Path) -> str | None:
    """报告门禁: 每个发现都必须是**独立重放得出的终态**, 而不是"候选"或"自证"。

    分级放行 (报告据此分级呈现, 不会把启发式结论写成 confirmed):
      - confirmed : 必须有 evaluator='independent-replay' 的结构化确认记录;
      - reproduced: 必须有独立重放复现记录 (启发式通道封顶, 原因写在 reason 里);
      - rejected  : 必须有记录在案的证伪理由;
      - candidate : 一律拒绝 —— 未验证的东西不进报告。
    """
    if not repo.list_plan_items():
        return "No attack plan; assessment coverage is unknown"
    reason = coverage_gate(repo, ws)
    if reason:
        return reason
    for finding in repo.list_findings():
        status = finding["status"]
        rows = repo.list_verification_results(finding["id"])
        if status == "confirmed":
            if not any(r["status"] == "confirmed" and r["evaluator"] == "independent-replay"
                       for r in rows):
                return (f"Confirmed finding lacks structured independent verification: "
                        f"{finding['id']} — 跑 run_builtin('verification') 让独立重放补一次; "
                        "重放只到 reproduced 时会自动降级, 不会一直卡在这里")
        elif status == "reproduced":
            if not any(r["status"] == "reproduced" and r["evaluator"] == "independent-replay"
                       for r in rows):
                return (f"Reproduced finding lacks independent replay record: {finding['id']} "
                        "— 跑 run_builtin('verification') 补重放记录")
        elif status == "rejected":
            if not any(r["status"] == "rejected" for r in rows):
                return f"Rejected finding lacks recorded reason: {finding['id']}"
        else:
            return (f"Unverified findings: {finding['id']} (status={status}) — "
                    f"独立重放未完成或未达终态, 不允许进入报告; "
                    f"先 finding_validate 给终态, 或跑 run_builtin('verification')")
    legacy = repo.db.execute("SELECT finding_id FROM finding_review WHERE review_required=1").fetchall()
    if legacy:
        return f"Legacy findings require review: {[r['finding_id'] for r in legacy]}"
    pending = [t["id"] for t in repo.list_tasks() if t["stage"] != "report" and t["status"] != "done"]
    if pending:
        return f"Unresolved tasks: {pending}"
    return None


def knowledge_gate(repo: StateRepo) -> str | None:
    rows = repo.db.execute(
        "SELECT DISTINCT role FROM finding WHERE role IS NOT NULL AND role != ''"
    ).fetchall()
    roles_with_findings = {r["role"] for r in rows}
    if not roles_with_findings:
        return None
    noted_roles = {n["role"] for n in repo.list_knowledge_notes()}
    missing = roles_with_findings - noted_roles
    if missing:
        return f"产出发现的角色缺 knowledge note: {sorted(missing)[:5]}"
    return None


# ---- gate wiring -------------------------------------------------------------

# 进入某 stage 前检查: (repo, ws) -> 阻断原因 | None
ENTRY_GATES: dict[str, list] = {
    "surface": [],
    "cve": [],
    "recon": [],
    "plan": [lambda repo, ws: baseline_gate(repo), lambda repo, ws: recon_gate(repo, ws)],
    "domain": [lambda repo, ws: baseline_gate(repo), lambda repo, ws: recon_gate(repo, ws),
               lambda repo, ws: plan_gate(repo)],
    "completeness": [],
    "verification": [lambda repo, ws: completeness_gate(repo),
                     lambda repo, ws: evidence_gate(repo)],
    "correlation": [],
    "freeattack": [],
    "report": [],
}

# 完成某 task 前检查 (出口门禁): (repo, ws) -> 返工原因 | None
TASK_EXIT_GATES: dict[str, list] = {
    "completeness-001": [lambda repo, ws: completeness_exit_gate(repo)],
    "correlation-001": [lambda repo, ws: correlation_gate(repo)],
    "freeattack-001": [lambda repo, ws: freeattack_gate(repo)],
    "report-001": [lambda repo, ws: final_report_gate(repo, ws),
                   lambda repo, ws: None if (ws / "reports" / "butian-submission.json").is_file() else "Final report has not been exported"],
}

# 按角色附加的出口门禁 (复测任务等动态 task 也受同一纪律约束)
ROLE_EXIT_GATES: dict[str, list] = {
    "injection-agent": [lambda repo, ws: depth_gate(repo, "injection-agent")],
}


def check_entry_gates(stage: str, repo: StateRepo, ws: Path) -> str | None:
    for gate in ENTRY_GATES.get(stage, []):
        reason = gate(repo, ws)
        if reason:
            return reason
    return None


def check_exit_gates(task_id: str, repo: StateRepo, ws: Path,
                     role: str | None = None) -> str | None:
    for gate in TASK_EXIT_GATES.get(task_id, []) + ROLE_EXIT_GATES.get(role or "", []):
        reason = gate(repo, ws)
        if reason:
            return reason
    return None
