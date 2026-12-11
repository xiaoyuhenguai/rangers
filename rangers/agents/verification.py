from __future__ import annotations

import json
from pathlib import Path

from rangers.agents.base import Outcome, RunContext
from rangers.agents.business import ERROR_KEYWORDS
from rangers.agents.domain import (
    attrs_of,
    make_client,
    make_guard,
    strict_validation_of,
)
from rangers.agents.file import _lfi_hit
from rangers.agents.injection import _sql_error, _xss_reflected
from rangers.core.validation import evaluate
from rangers.tools.http_client import send

REPLAY_HEADERS = {"content-type", "authorization", "cookie", "x-requested-with", "accept"}
# 结构化验证需要**独立重放**至少两组"基线 → 单变量变异"样本 (evaluate 要求 pairs ≥ 2)
REPLAY_SAMPLES = 2

# 各漏洞类在弱通道下"为什么到此为止" — 写进 verification_result, 报告据此如实分级。
WEAK_CAP_REASON = {
    "xss": "反射只是被测信号; 确认需要浏览器执行无害 marker 的凭据 (browser_verify_xss)",
    "lfi": "缺独立已知文件摘要 (expected_sha256); 提供目标文件已知哈希后可结构化确认",
    "file-download": "缺独立已知文件摘要 (expected_sha256)",
    "idor": "缺第二独立身份的归属与访问策略证据",
    "auth": "匿名访问已独立重放; 结构化确认需对象归属与访问策略证据",
    "business-logic": "缺结构化状态指针/业务不变量证据 (state_pointer + invariant)",
    "hardcoded-credential": "凭证可用性验证需独立授权; 前端暴露这一事实已独立重放",
    "poc-verify": "PoC 执行结果需外部适配器/受控步骤证据",
    "upload": "上传产物的可达性与可执行性需独立证据",
    "cve-exploit": "版本/检索命中不构成可利用性证据",
}


def _parse_request(path: Path):
    """request.txt -> (method, url, body, headers) | None."""
    text = path.read_text(encoding="utf-8", errors="replace")
    head, _, body = text.partition("\n\n")
    lines = head.splitlines()
    if not lines or " " not in lines[0]:
        return None
    method, url = lines[0].split(" ", 1)
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ": " in line:
            k, v = line.split(": ", 1)
            if k.lower() in REPLAY_HEADERS:
                headers[k] = v
    return method.strip().upper(), url.strip(), body.strip() or None, headers or None


def _original_request(ctx: RunContext, ev: dict):
    """取回证据指向的原始结构化请求 (优先 traffic 快照, 退回 request.txt)。"""
    from rangers.core.requests import parse_raw
    from rangers.core.traffic import load_request
    traffic_id = ev.get("traffic")
    if not traffic_id and ev.get("evidence_dir"):
        row = ctx.repo.db.execute("SELECT id FROM traffic WHERE evidence_dir=?",
                                  (ev["evidence_dir"],)).fetchone()
        traffic_id = row["id"] if row else None
    if traffic_id:
        try:
            return load_request(ctx.repo, traffic_id)
        except ValueError:
            return None
    edir = ev.get("evidence_dir")
    if not edir:
        return None
    req_path = ctx.ws / edir / "request.txt"
    if not req_path.is_file():
        return None
    parsed = _parse_request(req_path)
    if parsed is None:
        return None
    method, url, body, headers = parsed
    return parse_raw(_render(method, url, headers, body).encode("utf-8"), url)


def _render(method: str, url: str, headers: dict | None, body: str | None) -> str:
    lines = [f"{method} {url}"] + [f"{k}: {v}" for k, v in (headers or {}).items()]
    return "\n".join(lines) + "\n\n" + (body or "")


def _replay(ctx: RunContext, guard, client, ev: dict) -> dict | None:
    original = _original_request(ctx, ev)
    if original is None:
        return None
    return send(ctx.repo, ctx.ws, ctx.cfg, original.method, original.url,
                purpose="domain testing", guard=guard, client=client,
                body=original.body, headers=list(original.headers))


def _verdict(vc: str, base: dict, probe: dict, probe_label: str,
             value_hint: str | None) -> bool | None:
    if vc == "sqli":
        if probe_label.startswith("time:"):
            return (probe.get("elapsed_ms") or 0) - (base.get("elapsed_ms") or 0) >= 1000
        return bool(_sql_error(probe.get("text") or "")) and not _sql_error(base.get("text") or "")
    if vc == "xss":
        return _xss_reflected(probe.get("text") or "")
    if vc == "lfi":
        return bool(_lfi_hit(probe.get("text") or "")) and not _lfi_hit(base.get("text") or "")
    if vc == "auth":
        return (probe.get("status") or 0) == 200
    if vc == "idor":
        return ((probe.get("status") or 0) == 200
                and (probe.get("text") or "") != (base.get("text") or ""))
    if vc == "business-logic":
        text = (probe.get("text") or "").lower()
        accepted = ((probe.get("status") or 0) in (200, 201, 202)
                    and not any(k in text for k in ERROR_KEYWORDS))
        return accepted and value_hint is not None and value_hint in (probe.get("text") or "")
    if vc == "hardcoded-credential":
        return value_hint is not None and value_hint[:40] in (probe.get("text") or "")
    return None


def _secret_value(repo, finding) -> str | None:
    node = repo.get_surface_node(finding["node_id"]) if finding["node_id"] else None
    if node is None:
        return None
    return attrs_of(node).get("value") or None


def _identity_count(repo) -> int:
    return repo.db.execute("SELECT COUNT(*) AS n FROM http_session").fetchone()["n"]


# ---- 结构化通道: 按声明的变异规格独立重放, 再交由 core/validation.evaluate 判定 ----

def _strict_replay(ctx: RunContext, guard, client, finding, items: list[dict],
                   exchanges: list[dict], spec: dict) -> str | None:
    """返回统计键; None 表示结构化通道不可用, 交给弱通道。"""
    from rangers.core.requests import mutate
    fid = finding["id"]
    technique = spec.get("technique") or ""
    fields = {key: spec[key] for key in
              ("parameter", "location", "occurrence", "json_path",
               "control_value", "probe_value") if key in spec}
    if not technique or "probe_value" not in fields or "parameter" not in fields:
        return None
    base_ev = next((e for e in exchanges if e.get("traffic") or e.get("evidence_dir")), None)
    if base_ev is None:
        return None
    original = _original_request(ctx, base_ev)
    if original is None:
        return None

    pairs: list[list[str]] = []
    for _ in range(REPLAY_SAMPLES):
        baseline = send(ctx.repo, ctx.ws, ctx.cfg, original.method, original.url,
                        purpose="domain testing", guard=guard, client=client,
                        body=original.body, headers=list(original.headers))
        if baseline.get("blocked") or baseline.get("error") or baseline.get("status") is None:
            return None
        try:
            mutated = mutate(original, fields["location"], fields["parameter"],
                             fields["probe_value"], occurrence=fields.get("occurrence", 0),
                             json_path=fields.get("json_path"))
        except (ValueError, UnicodeError) as exc:
            ctx.repo.record_verification(fid, technique, "candidate",
                                         f"无法按声明的变异规格重放: {exc}",
                                         evaluator="independent-replay")
            ctx.event("verification.spec-invalid", {"finding": fid, "error": str(exc)[:200]})
            return None
        probe = send(ctx.repo, ctx.ws, ctx.cfg, mutated.method, mutated.url,
                     purpose="domain testing", guard=guard, client=client,
                     body=mutated.body, headers=list(mutated.headers))
        if probe.get("blocked") or probe.get("error") or probe.get("status") is None:
            return None
        pairs.append([baseline["traffic_id"], probe["traffic_id"]])

    try:
        result = evaluate(ctx.repo, fid, technique, {"pairs": pairs, **fields},
                          evaluator="independent-replay")
    except (ValueError, KeyError, TypeError, IndexError) as exc:
        ctx.repo.record_verification(fid, technique, "candidate",
                                     f"结构化判定失败: {exc}", evaluator="independent-replay")
        return "kept"
    status = result["status"]
    if status == "confirmed":
        _append_replay_evidence(ctx, fid, items, pairs, technique)
        ctx.event("verification.confirmed", {"finding": fid, "technique": technique,
                                             "evaluator": "independent-replay"})
        return "confirmed"
    if status == "rejected":
        return "rejected"
    if status == "reproduced":
        return "reproduced"
    return "kept"


def _append_replay_evidence(ctx: RunContext, fid: str, items: list[dict],
                            pairs: list[list[str]], technique: str) -> None:
    """把独立重放的报文登记进证据, 报告里能直接看到"重放是什么时候发生的"。"""
    added = []
    for index, (baseline_tid, probe_tid) in enumerate(pairs, 1):
        for label, tid in (("baseline", baseline_tid), ("probe", probe_tid)):
            row = ctx.repo.db.execute(
                "SELECT t.url, t.status, t.evidence_dir, s.elapsed_ms FROM traffic t"
                " LEFT JOIN request_snapshot s ON s.traffic_id = t.id WHERE t.id=?",
                (tid,)).fetchone()
            added.append({"kind": "exchange",
                          "label": f"independent-replay:{technique}:{index}:{label}",
                          "method": "probe", "traffic": tid,
                          "url": row["url"] if row else None,
                          "status": row["status"] if row else None,
                          "elapsed_ms": row["elapsed_ms"] if row else None,
                          "evidence_dir": row["evidence_dir"] if row else None})
    ctx.repo.update_finding(fid, evidence=items + added)


# ---- 弱通道: 启发式独立重放, 最高只能到 reproduced ----

def _weak_replay(ctx: RunContext, guard, client, finding, items: list[dict],
                 exchanges: list[dict]) -> str:
    fid = finding["id"]
    vc = finding["vuln_class"]
    if len(exchanges) < 2:
        ctx.repo.record_verification(fid, "heuristic-replay", "candidate",
                                     "交换证据不足, 无法独立重放", evaluator="independent-replay")
        ctx.event("verification.no-channel", {"finding": fid, "reason": "交换证据不足"})
        return "no_channel"

    base_ev, probe_ev = exchanges[0], exchanges[1]
    base = _replay(ctx, guard, client, base_ev)
    probe = _replay(ctx, guard, client, probe_ev)
    if base is None or probe is None or base.get("blocked") or probe.get("blocked") \
            or base.get("error") or probe.get("error"):
        ctx.repo.update_finding(fid, evidence=items + [{
            "kind": "note",
            "text": f"独立重放未能完成 (base={bool(base and not base.get('blocked') and not base.get('error'))},"
                    f" probe={bool(probe and not probe.get('blocked') and not probe.get('error'))}),"
                    f"保持 candidate 待重试"}])
        ctx.repo.record_verification(fid, "heuristic-replay", "candidate",
                                     "独立重放未完成 (被拦截/传输错误), 保持候选待重试",
                                     evaluator="independent-replay")
        ctx.event("verification.replay-failed", {"finding": fid})
        return "kept"

    # IDOR 需要**第二个独立身份**才能成立; 没有身份时, "换个 ID 也返回 200" 不是越权证据。
    if vc == "idor" and _identity_count(ctx.repo) < 2:
        reason = ("无第二独立身份可用, 无法证明越权; 单独换 ID 返回 200 不构成 IDOR")
        ctx.repo.update_finding(fid, status="rejected",
                                evidence=items + [{"kind": "note", "text": reason}])
        ctx.repo.record_verification(fid, "heuristic-replay", "rejected", reason,
                                     evaluator="independent-replay")
        ctx.event("verification.rejected", {"finding": fid, "reason": reason})
        return "rejected"

    value_hint = None
    if vc == "business-logic" and "=" in (probe_ev.get("label") or ""):
        value_hint = probe_ev["label"].rsplit("=", 1)[-1]
    elif vc == "hardcoded-credential":
        value_hint = _secret_value(ctx.repo, finding)

    ok = _verdict(vc, base, probe, probe_ev.get("label") or "", value_hint)
    if ok is None:
        ctx.repo.update_finding(fid, evidence=items + [{
            "kind": "note", "text": "该类发现无自动重放判定通道,保持 candidate 待人工验证"}])
        ctx.repo.record_verification(fid, "heuristic-replay", "candidate",
                                     "无自动重放判定通道, 保持候选待人工验证",
                                     evaluator="independent-replay")
        ctx.event("verification.no-channel", {"finding": fid, "class": vc})
        return "no_channel"

    if ok:
        cap = WEAK_CAP_REASON.get(vc, "未提供结构化验证证据")
        reason = f"启发式独立重放复现; 未达结构化确认: {cap}"
        ctx.repo.record_verification(fid, "heuristic-replay", "reproduced", reason,
                                     evaluator="independent-replay")
        ctx.repo.update_finding(fid, status="reproduced", evidence=items + [
            {"kind": "exchange", "label": "independent-replay:baseline", "method": "probe",
             "url": base.get("url"), "status": base.get("status"),
             "elapsed_ms": base.get("elapsed_ms"), "evidence_dir": base.get("evidence_dir")},
            {"kind": "exchange", "label": "independent-replay:probe", "method": "probe",
             "url": probe.get("url"), "status": probe.get("status"),
             "elapsed_ms": probe.get("elapsed_ms"), "evidence_dir": probe.get("evidence_dir")},
            {"kind": "note", "text": reason},
        ])
        ctx.event("verification.reproduced", {"finding": fid, "class": vc, "cap": cap})
        return "reproduced"

    reason = (f"独立重放未再现原信号 (probe status={probe.get('status')}, "
              f"与基线无判定差异); 缺少有效证伪对照, 保持 candidate 待人工复核")
    ctx.repo.update_finding(fid, evidence=items + [{"kind": "note", "text": reason}])
    ctx.repo.record_verification(fid, "heuristic-replay", "candidate", reason,
                                 evaluator="independent-replay")
    ctx.event("verification.inconclusive", {"finding": fid, "class": vc})
    return "kept"


def replay_targets(repo) -> list:
    """需要独立重放的发现: candidate, 加上"已判终态但没有独立重放记录"的。

    报告门禁要求 confirmed/reproduced 必须带 evaluator='independent-replay' 的记录。
    只挑 candidate 的话, 一旦有 finding 通过别的通道 (人工确认/聊天里的结构化提交)
    变成 confirmed, 它就永远进不了报告 —— 门禁拦着, 又没人会去补那次重放。
    """
    targets = {f["id"]: f for f in repo.list_findings(status="candidate")}
    for finding in repo.list_findings():
        want = {"confirmed": "confirmed", "reproduced": "reproduced"}.get(finding["status"])
        if not want:
            continue
        rows = repo.list_verification_results(finding["id"])
        if not any(r["status"] == want and r["evaluator"] == "independent-replay"
                   for r in rows):
            targets[finding["id"]] = finding
    return list(targets.values())


def run_verification(ctx: RunContext) -> Outcome:
    """verification-001: 对 candidate 独立重放 (全新流量), 定 confirmed/reproduced/rejected。

    纪律: 只有**独立重放**可以升级状态; 结构化规格可用时优先走 core/validation.evaluate
    (并标记 evaluator=independent-replay), 否则启发式回放最高封顶 reproduced 并写明
    "未达结构化确认"的原因 —— 报告据此分级, 不会把启发式结论当成 confirmed。
    """
    guard = make_guard(ctx)
    client = make_client(ctx.cfg)
    stats = {"confirmed": 0, "reproduced": 0, "rejected": 0, "kept": 0, "no_channel": 0}
    try:
        for finding in replay_targets(ctx.repo):
            fid = finding["id"]
            items = json.loads(finding["evidence_json"]).get("items", [])
            exchanges = [i for i in items if i.get("kind") == "exchange"]
            spec = strict_validation_of(ctx.repo, finding)
            outcome = None
            if spec:
                outcome = _strict_replay(ctx, guard, client, finding, items, exchanges, spec)
            if outcome is None:
                outcome = _weak_replay(ctx, guard, client, finding, items, exchanges)
            stats[outcome] = stats.get(outcome, 0) + 1
    finally:
        client.close()

    summary = (f"独立重放验证: confirmed {stats['confirmed']} / reproduced {stats['reproduced']}"
               f" / rejected {stats['rejected']} / 保持 candidate {stats['kept'] + stats['no_channel']}")
    return Outcome("done", summary, stats)
