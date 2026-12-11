from __future__ import annotations

import json


def latest_verdicts(rows) -> dict[str, str]:
    """technique -> 最新结论 (同 param+technique 以最后一条台账为准)。"""
    latest = {(row["param"], row["technique"]): row for row in rows}
    return {row["technique"]: row["result"] for row in latest.values()}


def verified_techniques(rows) -> set[str]:
    """给出阳性/阴性的技术 —— **只有它算"测过"**。

    `inapplicable`/`blocked`/`error`/`suspected` 都不是结论: 要关闭一个**强制技术**
    只能给出判定, 要关闭"整个攻击点不适用"必须走 item 级 applicability (带证据) 或
    用户 waive。单一口径在本文件与 graph/guards.depth_gate 之间共用, 避免两处判定漂移。
    """
    return {technique for technique, result in latest_verdicts(rows).items()
            if result in ("positive", "negative")}


def stop_rule_excuses(repo, node_id: str, vuln_class: str, required) -> dict[str, str]:
    """知识停测条件 (frontmatter `stopConditions` 的结构化条目) 豁免的强制技术。

    语义: 某强制技术的最新台账结果落在规则声明的 `accept` 集合里 (默认只认带证据的
    `inapplicable`) 时, 该技术视为"已充分处理", 不再要求 positive/negative。这把
    "该技术在本目标上确实不适用"的**知识依据**变成可判定字段 —— 没有它, 非 PHP 目标
    上的 `php-filter`/`data-wrapper` 会让 lfi 项永远无法闭合 (永久缺口)。

    返回 {技术: 理由}; 只豁免规则**点名**的技术 (规则不点名 = 覆盖全部, 需谨慎)。
    """
    from rangers.core import knowledge
    rules = knowledge.stop_rules_for(vuln_class)
    if not rules:
        return {}
    latest = latest_verdicts(repo.list_ledger(node_id=node_id, vuln_class=vuln_class))
    out: dict[str, str] = {}
    for rule in rules:
        targets = set(rule.techniques) if rule.techniques else set(required)
        for technique in targets:
            if technique in out:
                continue
            if latest.get(technique) in rule.accept:
                out[technique] = rule.reason or "知识停测条件满足"
    return out


def item_result(repo, item) -> dict:
    status = item["status"]
    if status in ("waived", "inapplicable"):
        table = "user_waiver" if status == "waived" else "applicability"
        record = repo.db.execute(f"SELECT * FROM {table} WHERE item_id=?", (item["id"],)).fetchone()
        if record:
            return {"status": status, "reason": record["reason"]}
        return {"status": "blocked", "reason": "User waiver audit or applicability evidence required"}
    if status == "blocked":
        # item 级 blocked 是"没测出来"的显式状态 (例如上传点存在但只能人工验证),
        # 不能因为台账里有几条 inapplicable 就被推导成 tested。
        return {"status": "blocked", "reason": item["note"] or "Plan item blocked"}
    rows = repo.list_ledger(item["node_id"], item["vuln_class"])
    latest = {(r["param"], r["technique"]): r for r in rows}
    unresolved = [r for r in latest.values() if r["result"] in ("error", "blocked", "suspected")]
    if unresolved:
        return {"status": unresolved[-1]["result"], "reason": unresolved[-1]["note"] or "Unresolved test"}
    required = set(json.loads(item["depth_json"] or "[]"))
    valid = verified_techniques(rows)
    excused = stop_rule_excuses(repo, item["node_id"], item["vuln_class"], required)
    resolved = valid | set(excused)
    missing = required - resolved
    if not resolved or missing:
        return {"status": "pending",
                "reason": "Missing valid test results: " + ", ".join(sorted(missing))}
    # 证据核验: positive(声称有漏洞)必须能回溯到真实请求, 防空口记账/编造阳性
    for r in latest.values():
        if r["result"] == "positive" and not repo.ledger_traffic_exists(r["traffic_id"]):
            return {"status": "pending",
                    "reason": f"positive {r['technique']} 无绑定流量证据 — 需 record_ledger 带 traffic_id 重录"}
    if excused:
        return {"status": "tested",
                "reason": "Planned techniques resolved (知识停测条件豁免: "
                          + "; ".join(f"{t} — {r}" for t, r in sorted(excused.items())) + ")"}
    return {"status": "tested", "reason": "Planned techniques have terminal ledger results"}


def complete(result: dict) -> bool:
    return result["status"] in ("tested", "waived", "inapplicable")
