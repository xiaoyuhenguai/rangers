from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlparse

SEVERITY_MAP = {
    "critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "低危",
}

# vuln_class -> (中文漏洞名, 修复建议) — 对齐补天提交模板第四节映射表
TYPE_MAP: dict[str, tuple[str, list[str]]] = {
    "sqli": ("SQL注入", [
        "使用参数化查询/预编译语句,严禁拼接 SQL;",
        "数据库账号最小权限,统一错误处理不返回数据库异常。",
    ]),
    "xss": ("跨站脚本攻击（XSS）", [
        "输入白名单校验 + 输出上下文编码;",
        "启用 CSP 禁止内联脚本,Cookie 加 HttpOnly/SameSite。",
    ]),
    "lfi": ("任意文件读取/包含（LFI）", [
        "禁止拼接用户路径,realpath 规范化校验,过滤 `../`;",
        "敏感目录访问控制,下载接口走白名单映射。",
    ]),
    "file-download": ("任意文件读取/包含（LFI）", [
        "文件名服务端白名单映射,禁止用户可控路径;",
        "敏感文件不出现在可下载目录。",
    ]),
    "upload": ("文件上传漏洞", [
        "扩展名/MIME/内容白名单一致性校验;",
        "上传目录禁执行脚本,重命名存储 + 病毒扫描。",
    ]),
    "idor": ("越权访问（BOLA/IDOR）", [
        "服务端对象级鉴权,禁止仅依赖客户端参数;",
        "校验身份与资源归属,越权用例进 CI 回归。",
    ]),
    "auth": ("未授权访问", [
        "特权路径/管理功能服务端强制鉴权;",
        "默认拒绝 (deny by default),匿名访问统一 401/403。",
    ]),
    "unauth-access": ("未授权访问", [
        "特权路径/管理功能服务端强制鉴权;",
        "默认拒绝 (deny by default),匿名访问统一 401/403。",
    ]),
    "business-logic": ("业务逻辑缺陷", [
        "金额/数量等参数服务端校验取值范围与业务规则;",
        "关键操作幂等 + 风控二次校验。",
    ]),
    "hardcoded-credential": ("敏感信息泄露", [
        "密钥/凭据不进前端资源,立即轮换已泄露密钥;",
        "接口返回字段最小化,敏感信息按需脱敏。",
    ]),
    "information-disclosure": ("敏感信息泄露", [
        "接口返回字段最小化 + 按需脱敏;",
        "密钥/凭据/内部路径不进前端与公开响应。",
    ]),
    "ssrf": ("服务端请求伪造（SSRF）", [
        "目标协议/域名白名单,禁止访问内网、回环与元数据地址;",
        "禁重定向跟随。",
    ]),
}

REDACT_KEYS = ("authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token",
               "access-key", "secret")
URL_RE = re.compile(r"https?://\S+")


def redact(text: str, secrets: list[str] | None = None) -> str:
    out = []
    for line in text.splitlines():
        low = line.lower()
        if any(k in low for k in REDACT_KEYS) and ":" in line:
            line = f"{line.split(':', 1)[0]}: ****（已脱敏）"
        for s in secrets or []:
            if s and len(s) >= 8:
                line = line.replace(s, "****（已脱敏）")
        out.append(line)
    return "\n".join(out)


def _truncate(text: str, cap: int = 1400) -> str:
    if len(text) <= cap:
        return text
    return text[:cap] + "\n... (已截断)"


def _type_of(vuln_class: str) -> tuple[str, list[str]]:
    if vuln_class in TYPE_MAP:
        return TYPE_MAP[vuln_class]
    low = vuln_class.lower()
    for key, val in TYPE_MAP.items():
        if key in low:
            return val
    return ("Web 安全漏洞", [
        "输入校验/过滤/输出编码,服务端鉴权与参数校验;",
        "最小权限、限流与异常监控,定期安全测试与代码审计。",
    ])


def _level_of(severity: str | None) -> str:
    return SEVERITY_MAP.get((severity or "medium").lower(), "中危")


def _no_url(text: str) -> str:
    return URL_RE.sub("该接口", text or "")


def _main_domain(target_url: str) -> str:
    host = (urlparse(target_url).hostname or "") if target_url else ""
    return host[4:] if host.startswith("www.") else host


def _ev_text(ws: Path, ev: dict, fname: str) -> str:
    edir = ev.get("evidence_dir")
    if not edir:
        return ""
    p = ws / edir / fname
    if not p.is_file():
        return ""
    return p.read_text(encoding="utf-8", errors="replace")


def _finding_section(repo, ws: Path, finding, index: int) -> tuple[str, dict]:
    items = json.loads(finding["evidence_json"]).get("items", [])
    exchanges = [i for i in items if i.get("kind") == "exchange"]
    comparison = next((i for i in items if i.get("kind") == "comparison"), {})
    notes = [i.get("text", "") for i in items if i.get("kind") == "note"]
    detail = json.loads(finding["evidence_json"]).get("detail") or ""

    secrets: list[str] = []
    if finding["vuln_class"] == "hardcoded-credential" and finding["node_id"]:
        node = repo.get_surface_node(finding["node_id"])
        if node is not None:
            try:
                v = json.loads(node["attrs_json"] or "{}").get("value")
                if v:
                    secrets.append(v)
            except json.JSONDecodeError:
                pass

    cname, fixes = _type_of(finding["vuln_class"])
    level = _level_of(finding["severity"])
    title = f"漏洞{index}：某单位存在{cname}漏洞"
    probe_ev = exchanges[1] if len(exchanges) > 1 else (exchanges[0] if exchanges else {})
    base_ev = exchanges[0] if exchanges else {}
    url = probe_ev.get("url") or (finding["node_id"] or "")

    baseline_req = redact(_ev_text(ws, base_ev, "request.txt"), secrets)
    baseline_resp = redact(_ev_text(ws, base_ev, "response.txt"), secrets)
    probe_req = redact(_ev_text(ws, probe_ev, "request.txt"), secrets)
    probe_resp = redact(_ev_text(ws, probe_ev, "response.txt"), secrets)

    replay_evs = [e for e in exchanges if str(e.get("label", "")).startswith("independent-replay")]
    replay_note = ("已由 verification 阶段独立重放确认复现。"
                   if replay_evs else "复现证据来自测试过程原始报文。")

    lines = [f"## {title}",
             f"漏洞URL：{url}",
             f"漏洞等级：{level}",
             "简要描述：",
             _no_url(detail).strip() or f"某单位存在{cname}漏洞。",
             "",
             "详细细节：",
             "### 一、漏洞概述",
             _no_url(detail).strip() or f"某单位该接口存在{cname}漏洞。",
             "",
             "### 二、受影响资产",
             f"- 漏洞URL：{url}",
             f"- 漏洞类型：{cname}",
             f"- 危害等级：{level}",
             "- 发现方式：基线→单变量变异→重放→对比（证据驱动）",
             "",
             "### 三、漏洞复现",
             f"1. 发送基线请求（{base_ev.get('label', 'baseline')}），"
             f"返回状态 {base_ev.get('status', '?')}；",
             f"2. 按证据变异参数后重放（{probe_ev.get('label', 'probe')}），"
             f"返回状态 {probe_ev.get('status', '?')}；",
             f"3. 对比结论：{comparison.get('verdict', '响应存在差异')}。{replay_note}",
             "",
             "**请求包（Baseline）：**",
             "```http", _truncate(baseline_req) or "（证据文件缺失）", "```",
             "",
             "**响应包（Baseline 关键部分）：**",
             "```http", _truncate(baseline_resp) or "（证据文件缺失）", "```",
             "",
             "**请求包（Variant）：**",
             "```http", _truncate(probe_req) or "（证据文件缺失）", "```",
             "",
             "**响应包（Variant 关键部分）：**",
             "```http", _truncate(probe_resp) or "（证据文件缺失）", "```",
             ""]
    if comparison:
        lines += ["**基线/变异对比：**", "```text",
                  json.dumps(comparison, ensure_ascii=False, indent=2)[:1200], "```", ""]
    if notes:
        lines += ["**验证备注：**"] + [f"- {n}" for n in notes] + [""]
    lines += ["### 四、漏洞影响",
              (_no_url(detail).strip()
               or f"攻击者可利用该{cname}漏洞获取未授权数据或干扰业务。"),
              "",
              "### 五、修复建议"]
    lines += [f"{i}. {fix}" for i, fix in enumerate(fixes, 1)]
    lines.append("")

    structured = {
        "title": f"某单位存在{cname}漏洞",
        "url": url, "level": level, "category": cname,
        "brief": _no_url(detail).strip()[:500],
        "fixes": fixes, "finding_id": finding["id"],
        "severity": finding["severity"], "status": finding["status"],
    }
    return "\n".join(lines), structured


def _testing_scope(repo) -> list[str]:
    """按漏洞类汇总 plan 终态 — 只声明真正测过的类。

    判定必须用 `complete()` (tested/waived/inapplicable 都算闭合), 不能只认 "tested":
    按"不适用"或"用户豁免"闭合的项会被误报成"该类结论未验证" —— 那等于报告在谎报
    覆盖 (cve-exploit 5 条本已按不适用闭合, 旧写法却说未验证; 同份报告的「复测缺口」
    却是空的, 自相矛盾)。
    """
    from rangers.core.completion import complete, item_result
    by_class: dict[str, dict[str, int]] = {}
    for item in repo.list_plan_items():
        bucket = by_class.setdefault(item["vuln_class"],
                                     {"terminal": 0, "open": 0, "inapplicable": 0, "waived": 0})
        result = item_result(repo, item)
        if complete(result):
            bucket["terminal"] += 1
            if result["status"] in ("inapplicable", "waived"):
                bucket[result["status"]] += 1
        else:
            bucket["open"] += 1
    lines = []
    for cls in sorted(by_class):
        bucket = by_class[cls]
        if bucket["open"] == 0:
            extra = []
            if bucket["inapplicable"]:
                extra.append(f"{bucket['inapplicable']} 项按不适用闭合")
            if bucket["waived"]:
                extra.append(f"{bucket['waived']} 项经用户豁免")
            suffix = f" ({'; '.join(extra)})" if extra else ""
            lines.append(f"- {cls}: 攻击计划 {bucket['terminal']} 项全部终态 (已测试){suffix}")
        else:
            lines.append(f"- {cls}: 攻击计划 {bucket['terminal'] + bucket['open']} 项,"
                         f"其中 {bucket['open']} 项未达终态 — 该类「无漏洞」结论未验证")
    return lines


def generate(repo, ws: Path, *, draft: bool = True) -> tuple[Path, Path]:
    """Render a read-only assessment snapshot; final exports require gates."""
    from rangers.graph.guards import final_report_gate, completeness_gaps
    from rangers.core.completion import item_result
    reason = final_report_gate(repo, ws)
    if not draft and reason:
        raise ValueError("Final report blocked: " + reason)
    review = {r["finding_id"] for r in repo.db.execute("SELECT finding_id FROM finding_review WHERE review_required=1").fetchall()}
    proven = {r["finding_id"] for r in repo.db.execute("SELECT finding_id FROM verification_result WHERE status='confirmed'").fetchall()}
    findings = [f for f in repo.list_findings() if f["status"] == "confirmed" and f["id"] not in review and f["id"] in proven]
    pending = [{"id": f["id"], "title": f["title"], "status": f["status"],
                "review_required": f["id"] in review} for f in repo.list_findings()
               if f["status"] not in ("confirmed", "rejected") or f["id"] in review or (f["status"] == "confirmed" and f["id"] not in proven)]
    gaps = [{"item_id": i["id"], "node_id": i["node_id"], **item_result(repo, i)} for i in completeness_gaps(repo)]
    run = repo.get_run()
    target = run["target_url"] if run else ""
    domain = _main_domain(target)

    header = [
        "# 补天漏洞提交报告" + ("（草稿：评估未完成）" if draft else "（正式）"),
        f"- 导出门禁：{reason or '通过'}",
        "## 待验证发现",
        *[f"- {f['id']} [{f['status']}] {f['title']}" + ("（待新规则复核）" if f["review_required"] else "") for f in pending],
        "## 复测缺口",
        *[f"- {g['item_id']}: {g['status']} / {g['reason']}" for g in gaps],
        "",
        "## 厂商信息（一次填写，整份报告通用）",
        "- 厂商名称：某单位",
        f"- 厂商资产范围：{target}",
        f"- 域名或ip：{domain or '（待用户补充）'}",
        "- 漏洞类别：Web漏洞",
        "- 漏洞类型：事件型",
        "- 参与的活动：未选择（默认不参与奖励计划）",
        "- 参与的任务：未选择（默认不参与）",
        "- 所属行业：（待用户补充）",
        "- 行业分类：（待用户补充）",
        "- 所属地区：（待用户补充）",
        "- 厂商联系方式：（待用户补充）",
        "- 匿名提交：是",
        "",
        "## Testing Scope（测试范围声明）",
        *_testing_scope(repo),
        "",
        "## 待确认清单",
        "- [ ] 厂商名称（当前以「某单位」占位）",
        "- [ ] 所属行业 / 行业分类",
        "- [ ] 所属地区",
        "- [ ] 厂商联系方式",
        "",
    ]

    sections: list[str] = []
    structured_findings: list[dict] = []
    for i, f in enumerate(findings, 1):
        sec, sdata = _finding_section(repo, ws, f, i)
        sections.append(sec)
        structured_findings.append(sdata)

    body = "\n".join(header)
    if sections:
        body += "\n" + "\n".join(sections)
    else:
        body += "\n当前没有通过准入条件的 confirmed 漏洞；不代表目标无漏洞。\n"

    reports = ws / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    stem = "butian-draft" if draft else "butian-submission"
    md = reports / f"{stem}.md"
    md.write_text(body, encoding="utf-8")

    data = {
        "draft": draft, "assessment_complete": not draft,
        "gate_reason": reason, "pending_findings": pending, "retest_items": gaps,
        "vendor": {
            "name": "某单位", "asset_scope": target, "domain_or_ip": domain,
            "category": "Web漏洞", "type": "事件型",
            "industry": "（待用户补充）", "region": "（待用户补充）",
            "contact": "（待用户补充）", "anonymous": True,
        },
        "pending_fields": ["厂商名称", "所属行业/行业分类", "所属地区", "厂商联系方式"],
        "findings": structured_findings,
    }
    js = reports / f"{stem}.json"
    js.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return md, js
