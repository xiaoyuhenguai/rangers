"""注入类测试: SQLi / XSS。

判定原语全部来自 `core/detection.py`(与 core/validation.py 共用同一组阈值):
- 报错注入看**强签名** (明确指向数据库引擎的句式), 弱词只记台账不定案;
- 布尔盲注走**成对样本** (真/假条件各三条), 要求三组都成立且两侧各自稳定;
- 时延盲注走**成对样本** (SLEEP(0) 对照 vs SLEEP(n) 各三条), 看中位差与 MAD;
- WAF 拦截由 `tools/wafdetect.py` 判定 (不再只看 403), 绕过 payload 走进编码变形矩阵。
"""
from __future__ import annotations

import json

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
from rangers.core.detection import classify_sql_error, paired_boolean_verdict, paired_delay_signal
from rangers.tools.payloadgen import TIME_DELAY_SECONDS, LabeledPayload, generate

XSS_REFLECT_SIGS = ("<script>alert(1)</script>", "onerror=alert(1)", "onload=alert(1)",
                    "ontoggle=alert(1)", "onmouseover=alert(1)")
# 报错注入的"报错类"技术: 这些技术的 payload 期望直接触发数据库报错。
ERROR_TECHNIQUES = ("quote", "error", "order-by", "limit-offset")


def _sql_error(text: str) -> str | None:
    """返回**强**报错签名 (弱词不算) —— core/validation.py 的严格判定也走这里。"""
    match = classify_sql_error(text)
    return match.signature if match.strength == "strong" else None


def _xss_reflected(text: str) -> bool:
    """原样反射检测 (启发式独立重放通道用): 只认未被编码的 marker 字面串。"""
    return any(sig in text for sig in XSS_REFLECT_SIGS)


def _best(current: str | None, new: str) -> str:
    rank = {"positive": 3, "blocked": 2, "suspected": 2, "negative": 1, "inapplicable": 0}
    if current is None:
        return new
    return new if rank.get(new, 0) > rank.get(current, 0) else current


def _paired(items: list[tuple]) -> list[tuple[dict, dict]]:
    """按 control/probe 角色把样本配成对 (阶梯已按成对顺序排列)。"""
    controls = [res for lp, res in items if lp.role == "control"]
    probes = [res for lp, res in items if lp.role == "probe"]
    return list(zip(controls, probes))


def _evidence_note(technique: str, notes: dict) -> str:
    return f"{technique}={(notes.get(technique) or '')[:60]}"


# ---- 判定 -------------------------------------------------------------------

def _judge_sqli(samples: dict[str, list[tuple]], base_text: str,
                waf=None) -> tuple[dict, dict]:
    """逐技术判定 + 备注。强签名/成对样本才有资格定案。"""
    verdicts: dict[str, str] = {}
    notes: dict[str, str] = {}
    baseline_match = classify_sql_error(base_text)
    strong: dict[str, str] = {}
    weak: dict[str, str] = {}
    for technique, items in samples.items():
        for lp, res in items:
            # sent_payload: 允许回显守卫识别"目标只是把我们的 payload 原样吐回来"
            match = classify_sql_error(res.get("text") or "", sent_payload=lp.payload)
            if match.strength == "strong" and baseline_match.strength != "strong":
                strong.setdefault(technique, match.signature)
            elif match.strength == "weak":
                weak.setdefault(technique, match.signature)

    for technique in ERROR_TECHNIQUES:
        if technique not in samples:
            continue
        if technique in strong:
            verdicts[technique] = "positive"
            notes[technique] = f"强报错签名: {strong[technique]}"
        else:
            verdicts[technique] = "negative"
            if technique in weak:
                notes[technique] = (f"仅弱特征命中 ({weak[technique]}), "
                                    f"未达报错注入门槛 (弱词不足以定案)")

    if "boolean" in samples:
        pairs = _paired(samples["boolean"])
        stats = paired_boolean_verdict([(c.get("text") or "", p.get("text") or "")
                                        for c, p in pairs])
        if "boolean" in strong:
            verdicts["boolean"] = "positive"
            notes["boolean"] = (f"布尔 payload 触发强报错签名: {strong['boolean']} "
                                f"(成对统计: {stats['reason']})")
        elif stats["confirmed"]:
            verdicts["boolean"] = "positive"
            notes["boolean"] = stats["reason"]
        else:
            verdicts["boolean"] = "negative"
            notes["boolean"] = f"布尔条件差异不成立: {stats['reason']}"

    if "time" in samples:
        pairs = _paired(samples["time"])
        stats = paired_delay_signal([(c.get("elapsed_ms") or 0, p.get("elapsed_ms") or 0)
                                     for c, p in pairs])
        if stats["confirmed"]:
            verdicts["time"] = "positive"
            notes["time"] = f"{stats['reason']} (对照组是声明延时 {TIME_DELAY_SECONDS}s 的零延时样本)"
        else:
            verdicts["time"] = "negative"
            notes["time"] = f"时延信号不成立: {stats['reason']}"

    # waf-bypass 是条件性技术: 无 WAF 时**根本没发**变形 payload, 但台账仍要如实记
    # "不适用 (未观测到 WAF)", 而不是静默缺失 —— 否则事后看台账会以为漏测了。
    if waf is None:
        verdicts["waf-bypass"] = "inapplicable"
        notes["waf-bypass"] = "未观测到 WAF 拦截 (无拦截页/挑战页/vendor 指纹), 跳过变形 payload"
    elif "waf-bypass" in strong:
        verdicts["waf-bypass"] = "positive"
        notes["waf-bypass"] = (f"编码变形 payload 穿透 WAF ({waf.vendor or 'generic'}/"
                               f"{waf.block_kind or 'status'}) 并触发强报错签名: "
                               f"{strong['waf-bypass']}")
    elif "waf-bypass" in samples:
        verdicts["waf-bypass"] = "negative"
        notes["waf-bypass"] = (f"变形 payload 未穿透 (WAF={waf.vendor or 'generic'}/"
                               f"{waf.block_kind or 'status'})")
    else:
        verdicts["waf-bypass"] = "blocked"
        notes["waf-bypass"] = f"变形 payload 全部被拦截: {(waf.signals or [''])[:1]}"
    return verdicts, notes


def _judge_xss(samples: dict[str, list[tuple]]) -> tuple[dict, dict]:
    """XSS 判定走上下文分析: 只有"原样落在可执行上下文"才算阳性。

    没有 `tools/xsscontext.py` 时退回字面串比对 (旧行为), 并注明能力降级。
    """
    verdicts: dict[str, str] = {}
    notes: dict[str, str] = {}
    analyzer = _load_xss_analyzer()
    for technique, items in samples.items():
        if technique == "dom":
            verdicts[technique] = "inapplicable"
            notes[technique] = ("DOM 型需浏览器执行判定; 静态 sink 信号由 jsanalyze 登记, "
                                "确认通道见 browser_verify_xss")
            continue
        positive_note = None
        for lp, res in items:
            text = res.get("text") or ""
            if analyzer is None:
                if _xss_reflected(text):
                    positive_note = "payload 原样反射 (无上下文分析能力, 按字面串判定)"
                    break
                continue
            reflection = analyzer(text, lp.payload)
            if reflection.found and reflection.executable:
                positive_note = f"落点 {reflection.context}: {reflection.evidence}"
                break
            if reflection.found and not reflection.executable:
                notes.setdefault(technique, f"反射但不可执行 ({reflection.encoding}): "
                                            f"{reflection.evidence}")
        if positive_note:
            verdicts[technique] = "positive"
            notes[technique] = positive_note
        else:
            verdicts[technique] = "negative"
    return verdicts, notes


def _load_xss_analyzer():
    try:
        from rangers.tools.xsscontext import analyze
    except Exception:
        return None
    return analyze


def _load_payload_plan():
    try:
        from rangers.tools.xsscontext import payload_plan
    except Exception:
        return None
    return payload_plan


def _context_payloads(samples: dict[str, list[tuple]], analyzer) -> list:
    """按反射落点生成针对性 payload (上下文闭合)。

    通用 payload 在"落点需要先闭合"时全部失效: 双引号属性里 `<script>` 无效, JS 字符串里
    `<img onerror>` 也无效, 得先突破引号/注释/textarea。所以当一轮通用 payload 都没判阳性、
    却看到了"原样反射但不可执行"（= 需要闭合）时, 用落点生成的 payload 再试一轮。
    """
    planner = _load_payload_plan()
    if analyzer is None or planner is None:
        return []
    plan: list[str] = []
    for items in samples.values():
        for lp, res in items:
            if lp.technique == "dom":
                continue
            reflection = analyzer(res.get("text") or "", lp.payload)
            if reflection.found and not reflection.executable:
                candidate = planner(reflection)
                if candidate:
                    plan = candidate       # 后出现的落点更接近真实反射点, 取最后一处
    return [LabeledPayload("filter-bypass", payload) for payload in plan[:3]]


def _waf_detect(res: dict, base: dict):
    """用 wafdetect 判定"这个响应是被拦了, 还是真的没漏洞"。模块缺失时返回 None。

    旧实现只看 `status == 403` —— 于是 200 + 拦截页的 WAF 被判成"无 WAF", 该技术
    从此不再测 (假阴性); 应用自身的 403 又被当成 WAF, 白折腾编码绕过。
    """
    try:
        from rangers.tools.wafdetect import detect
    except Exception:
        return None
    headers = res.get("headers") or {}
    return detect(status=res.get("status") or 0,
                  headers=dict(headers) if not isinstance(headers, dict) else headers,
                  body=(res.get("text") or "")[:20000],
                  baseline_status=base.get("status"),
                  baseline_body=(base.get("text") or "")[:20000],
                  elapsed_ms=res.get("elapsed_ms"))


GATEWAY_STATUS = frozenset({500, 502, 503, 504})


def _blocks_testing(verdict) -> bool:
    """这个响应能不能拿来做"没漏洞"的证据? 拦截类响应两种都不能。

    - `present=True`: 明确判定为 WAF 拦截 (挑战页/拦截页/vendor 指纹);
    - `present=False` 但 `retryable=True 且 confidence="low"`: **疑似拦截** —— 典型是
      没有任何 WAF 特征的裸 403。wafdetect 刻意不把它算作 WAF (避免全员误报), 但把 403
      当成"阴性样本"同样不对: 它什么都没证明。所以标为疑似拦截, 先试编码变形再说。
    """
    if verdict is None:
        return False
    return bool(verdict.present) or (bool(verdict.retryable) and verdict.confidence == "low")


def _inconclusive_reason(res: dict, lp) -> str | None:
    """网关错误页也不能当阴性证据 (返回原因表示不能)。

    5xx 什么都不证明: 拿它当 negative 等于把"站点坏了"记成"没有漏洞"。
    **但 5xx + 数据库报错是漏洞信号**, 必须放行 —— 报错注入恰恰经常返回 500
    (靶机的 `/search?q=` 就是), 所以这里要看正文里有没有强报错签名。
    """
    status = res.get("status") or 0
    if status not in GATEWAY_STATUS:
        return None
    match = classify_sql_error(res.get("text") or "", sent_payload=lp.payload)
    if match.strength == "strong":
        return None
    return f"网关错误 {status} 且正文非数据库报错, 该响应不能作为阴性证据 (需重试或人工确认)"


def _waf_note(verdict, res: dict, *, label: str) -> str:
    signals = verdict.signals or [""]
    return f"{label}: {verdict.summary()}; 依据: {signals[0][:80]}"


def _record_waf(ctx: RunContext, verdict, res: dict) -> None:
    detail = {"vendor": verdict.vendor, "block_kind": verdict.block_kind,
              "confidence": verdict.confidence, "retryable": verdict.retryable,
              "signals": verdict.signals[:5], "traffic": res.get("traffic_id"),
              "status": res.get("status"), "summary": verdict.summary()}
    ctx.event("injection.waf-detected", detail)
    ctx.repo.add_blackboard(
        "waf",
        f"{verdict.summary()}; 依据: {'; '.join(verdict.signals[:2])}",
        author="injection-agent")
    if verdict.retryable:
        ctx.repo.add_blackboard(
            "waf-note",
            "WAF 可重试: 已改用编码变形/参数污染 payload (大写交替、注释分隔、双重 URL、"
            "全角、空白变体、HPP)。若仍被拦, 需人工介入或调整测试策略。",
            author="injection-agent")


def _fingerprint_dbms(texts: list[str], headers: dict | None) -> tuple[str | None, list[str]]:
    """从整轮探测证据里定方言 → (dbms, signals)。

    三条门槛, 缺一不可:
    1. **证据冲突时不换方言**: 同一批响应里出现两个方言的中高权重证据 (常见于靶场/网关回显
       混杂、或应用把内部错误包装过) —— 这时换阶梯等于赌博, 保持既有方言继续探测更诚实;
    2. `high` 置信度可用; `medium` 只在证据来自报错页 (`source == "error"`) 时可用 ——
       裸版本号 (如 `3.45.1`) 是 medium, 版本串可能来自前端库/中间件, 不足以换掉整条阶梯;
    3. `low`/未知一律不换。
    """
    try:
        from rangers.tools.dbfingerprint import fingerprint
    except Exception:
        return None, []
    if not texts:
        return None, []
    # 整轮证据都要看: 只看最后几条会被"恰好落在窗口里的某种 payload"带偏 (曾经因为
    # time 类 payload 带引号触发 sqlite 报错, 就把整轮判成了 sqlite)。
    result = fingerprint(texts=texts[:24], headers=headers or None)
    if not result.is_known or result.conflict:
        return None, []
    usable = result.confidence == "high" or (result.confidence == "medium"
                                            and result.source == "error")
    return (result.dbms, list(result.signals[:5])) if usable else (None, [])


def _detected_dbms(repo) -> str | None:
    """取已识别的数据库方言 (由前一轮 SQLi 探测写进科技节点)。"""
    for node in repo.list_surface_nodes(kind="technology"):
        attrs = attrs_of(node)
        if attrs.get("kind") == "dbms" and attrs.get("name"):
            return str(attrs["name"])
    return None


def _record_dbms(ctx: RunContext, dbms: str, signals: list[str]) -> None:
    node_id = f"tech:dbms:{dbms}"
    if ctx.repo.get_surface_node(node_id) is None:
        ctx.repo.add_surface_node(node_id, "technology",
                                  attrs={"name": dbms, "kind": "dbms", "version": None,
                                         "confidence": "high", "signals": signals[:5]})
        ctx.event("fingerprint.dbms", {"dbms": dbms, "signals": signals[:5]})
        ctx.repo.add_blackboard("tech", f"数据库方言识别: {dbms} (依据: {'; '.join(signals[:3])})",
                                author="injection-agent")


def _strict_spec(vc: str, target: dict, positives) -> dict | None:
    """给 verification 复用的**结构化验证规格** (不含 traffic id)。

    只有条件真正成立的类才给出规格 —— 报错注入需要"基线 → 真的注入了 SQL 元字符的
    单变量变异", 由 verification 独立重放 N 轮后交给 core/validation.evaluate 判定。
    时延/布尔盲注需要结构化结果路径或配对控制值, 通用 Web 目标上不成立, 因此这里不给
    规格, 让 verification 走启发式回放并如实标注"未达结构化确认"。
    """
    if vc != "sqli":
        return None
    payload = next((p for t, p, _ in positives if t == "error"), None)
    if not payload:
        return None
    location = target.get("in")
    if location not in ("query", "form", "json"):
        return None
    return {"technique": "sql-error",
            "parameter": target["name"],
            "location": location,
            "occurrence": target.get("occurrence", 0),
            "json_path": target.get("json_path"),
            "control_value": str(target.get("baseline_value") or ""),
            "probe_value": payload}


def run_injection(ctx: RunContext) -> Outcome:
    guard = make_guard(ctx)
    client = make_client(ctx.cfg)
    findings = 0
    items_done = 0
    technique_positives: dict[str, int] = {}
    try:
        dbms = _detected_dbms(ctx.repo)
        for item in iter_role_items(ctx.repo, "injection-agent", ctx.task_id):
            vc = item["vuln_class"]
            node = ctx.repo.get_surface_node(item["node_id"])
            if node is None or node["kind"] != "parameter":
                ctx.repo.record_ledger(item["node_id"], vc, "scope", "inapplicable",
                                       note="注入类只针对参数节点")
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

            base_text = base.get("text") or ""
            samples: dict[str, list[tuple]] = {}
            blocked_techniques: dict[str, str] = {}
            probe_texts: list[str] = []
            probe_headers: dict | None = None
            waf = None
            for lp in generate(vc, target["baseline_value"], dbms=dbms):
                if lp.technique == "waf-bypass" and waf is None:
                    # 没观测到 WAF 就不发变形 payload: 省十几条无关请求, 也不制造噪声。
                    # (变形矩阵只有在"确实被拦了"时才有意义 —— 它属于条件性技术。)
                    continue
                res = probe_param(ctx, client, guard, target, lp.payload, strategy=lp.strategy)
                require_response(ctx, item, res, lp.technique, target["name"])
                if res.get("blocked"):
                    blocked_techniques.setdefault(
                        lp.technique, f"探测被拦截: {(res.get('reason') or '')[:80]}")
                    continue
                verdict = _waf_detect(res, base)
                if _blocks_testing(verdict):
                    if waf is None:
                        waf = verdict
                        _record_waf(ctx, verdict, res)
                    # 被拦截(或疑似拦截)的响应不是"阴性样本": 它什么都没证明, 不能拿来判定
                    label = "WAF 拦截" if verdict.present else "疑似拦截 (无 WAF 指纹)"
                    blocked_techniques.setdefault(
                        lp.technique, _waf_note(verdict, res, label=label))
                    continue
                inconclusive = _inconclusive_reason(res, lp)
                if inconclusive:
                    blocked_techniques.setdefault(lp.technique, inconclusive)
                    continue
                samples.setdefault(lp.technique, []).append((lp, res))
                if vc == "sqli":
                    probe_texts.append((res.get("text") or "")[:4000])
                    if probe_headers is None:
                        probe_headers = dict(res.get("headers") or {})

            # 方言识别: 先用整轮探测证据跑 fingerprint (版本回显/错误号/驱动函数等规则比
            # 单看报错文案更全), 再退回强签名; 识别结果供**后续参数**选方言阶梯。
            if vc == "sqli" and dbms is None:
                dbms, signals = _fingerprint_dbms(probe_texts, probe_headers)
                if dbms:
                    _record_dbms(ctx, dbms, signals)

            if vc == "sqli":
                verdicts, notes = _judge_sqli(samples, base_text, waf)
            elif vc == "xss":
                verdicts, notes = _judge_xss(samples)
                if "positive" not in verdicts.values():
                    # 通用 payload 全失效但看到了"原样反射需闭合" → 按落点再试一轮
                    for lp in _context_payloads(samples, _load_xss_analyzer()):
                        res = probe_param(ctx, client, guard, target, lp.payload,
                                          strategy=lp.strategy)
                        require_response(ctx, item, res, lp.technique, target["name"])
                        if res.get("blocked"):
                            blocked_techniques.setdefault(
                                lp.technique, f"探测被拦截: {(res.get('reason') or '')[:80]}")
                            continue
                        samples.setdefault(lp.technique, []).append((lp, res))
                    verdicts, notes = _judge_xss(samples)
            else:
                verdicts, notes = {}, {}
            for technique, reason in blocked_techniques.items():
                if technique not in verdicts:
                    verdicts[technique] = "blocked"
                    notes[technique] = reason

            positives: list[tuple[str, str, dict]] = []
            tech_traffic: dict[str, str] = {}
            for technique, verdict in verdicts.items():
                items_for = samples.get(technique) or []
                if verdict == "positive" and items_for:
                    lp, res = items_for[0]
                    positives.append((technique, lp.payload, res))
                    tech_traffic[technique] = res.get("traffic_id")
                ctx.repo.record_ledger(item["node_id"], vc, technique, verdict,
                                       param=target["name"],
                                       note=notes.get(technique),
                                       traffic_id=tech_traffic.get(technique))

            if positives:
                pos_techs = sorted({t for t, _, _ in positives})
                for t in pos_techs:
                    technique_positives[t] = technique_positives.get(t, 0) + 1
                first = positives[0][2]
                exchanges = [exchange("baseline", base)] + [
                    exchange(f"{t}:{p[:40]}", r) for t, p, r in positives[:3]
                ]
                comparison = {
                    "kind": "comparison",
                    "baseline": {"status": base.get("status"), "len": len(base_text)},
                    "probe": {"status": first.get("status"), "len": len(first.get("text") or "")},
                    "verdict": f"{vc} 阳性,techniques={pos_techs}",
                }
                basis = "; ".join(_evidence_note(t, notes) for t in pos_techs)
                fid = submit_finding(
                    ctx.repo,
                    title=f"参数 {target['name']} 存在{'SQL 注入' if vc == 'sqli' else '反射型 XSS'}"
                          f" ({', '.join(pos_techs)})",
                    vuln_class=vc, node_id=item["node_id"], role="injection-agent",
                    exchanges=exchanges, comparison=comparison,
                    detail=f"目标: {target['url']} 参数 {target['name']} (in={target['in']});"
                           f"阳性技术: {pos_techs}; 判定依据: {basis};"
                           f"payload 示例: {positives[0][1][:120]}",
                    validation=_strict_spec(vc, target, positives),
                )
                finish_item(ctx.repo, item, "positive", f"techniques={pos_techs}")
                if fid:
                    findings += 1
            else:
                finish_item(ctx.repo, item, "tested")
            items_done += 1
    finally:
        client.close()

    return Outcome("done", f"注入测试完成: {items_done} 个攻击点,阳性 {findings} 个"
                           f" (技术分布 {json.dumps(technique_positives, ensure_ascii=False)})",
                   {"items": items_done, "findings": findings,
                    "technique_positives": technique_positives,
                    "dbms": dbms})
