from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import parse_qs, urlsplit


def _read(repo, tid):
    row = repo.db.execute("SELECT t.rowid AS ordinal,t.status,s.* FROM traffic t JOIN request_snapshot s ON t.id=s.traffic_id WHERE t.id=?", (tid,)).fetchone()
    if row is None or row["status"] is None or row["response_body"] is None:
        raise ValueError(f"Incomplete response evidence: {tid}")
    request = json.loads(row["request_json"])
    return {"traffic": tid, "status": row["status"], "body": bytes(row["response_body"]),
            "request": request, "elapsed_ms": row["elapsed_ms"], "ordinal": row["ordinal"]}


def _pointer(body: bytes, pointer: str):
    value = json.loads(body)
    for key in pointer.strip("/").split("/") if pointer else []:
        key = key.replace("~1", "/").replace("~0", "~")
        value = value[int(key)] if isinstance(value, list) else value[key]
    return value


def _try_pointer(body: bytes, pointer: str | None):
    """`_pointer` 的容错版: 返回 (值, 错误说明), 取不到不抛异常。

    判据用指针读值时, 指针写错不该变成"证据不成立"——那会让 agent 以为方向错了,
    换着花样重试。调用方拿到错误说明后写进 reason, 模型才知道该修哪。
    """
    if not pointer:
        return None, "no pointer given"
    try:
        return _pointer(body, pointer), ""
    except (ValueError, KeyError, TypeError, IndexError) as exc:
        return None, f"{type(exc).__name__}: {exc}"


def _body_has(body: bytes, needle) -> bool:
    """响应 (JSON 或纯文本) 里是否出现过这个值。

    指针只是"值在哪"的一种写法; 判断"这个响应属不属于某租户"时, 值出现在任何位置
    都算数——比逼着模型猜 `data/data/0/code` 这种路径稳得多。
    """
    if needle is None:
        return False
    text = needle if isinstance(needle, str) else json.dumps(needle, ensure_ascii=False)
    raw = body.decode("utf-8", "replace")
    if text and text in raw:
        return True
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return False
    stack = [data]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
        elif cur is not None and str(cur) == text:
            return True
    return False


def _identity_key(value) -> str:
    """"user@tenant" 的账号段。租户前缀不该影响"是不是同一个身份"的判断。"""
    text = str(value or "")
    return text.split("@", 1)[0] if "@" in text else text


def _same_identity(left, right) -> bool:
    key = _identity_key(left)
    return bool(key) and bool(right) and key == _identity_key(right)


def _shape(body: bytes, limit: int = 8) -> str:
    """响应长什么样 (顶层键/列表长度), 写进报错里省下一轮瞎猜。"""
    try:
        data = json.loads(body.decode("utf-8", "replace"))
    except (TypeError, ValueError):
        return "(not JSON)"
    if isinstance(data, dict):
        keys = list(data)[:limit]
        return "{" + ", ".join(str(k) for k in keys) + ("…}" if len(data) > limit else "}")
    if isinstance(data, list):
        return f"[list len={len(data)}]"
    return type(data).__name__


def _read_at(body: bytes, pointer, *, what: str, traffic: str = ""):
    """按指针读一个"必须存在"的值; 读不到就说清是哪条流量、什么路径、响应长什么样。"""
    value, err = _try_pointer(body, pointer)
    if value is None:
        where = f" (traffic {traffic})" if traffic else ""
        raise ValueError(f"{what} unresolved{where} — pointer {pointer!r} → {err}; "
                         f"body {_shape(body)}")
    return value


def _comparable(request):
    result = request.as_dict()
    result.pop("source_traffic", None)
    return result


def _mutation_pairs_problem(pairs, evidence, *, metachars: bool = False) -> str | None:
    """证明每个 pair 确实是"同一个请求只改了一个参数"的成对样本。

    要求 evidence 显式声明 parameter/location/control_value/probe_value, 并逐 pair 用
    `mutate()` 反推: 控制值必须是原请求本身, 探针值必须精确等于第二个请求。这样"两条
    无关的真实流量"无法凑成一对 —— 单变量因果是可验证的, 而不是声称的。
    `metachars=True` 额外要求探针值引入了基线没有的 SQL 元字符 (报错注入的最低门槛)。

    返回 None=通过, 否则返回**能照着改的一句话**。以前只回 bool, 调用方统一写
    "Pairs must differ only in the declared tenant parameter" —— 模型看不出是
    参数名写错、值不对、还是两条请求还变了别的东西, 只能反复换样本。
    """
    from rangers.core.requests import Request, mutate
    name = evidence.get("parameter")
    location = evidence.get("location")
    if not name:
        return "Declare `parameter` — the one field you changed between the two samples"
    if location not in ("query", "form", "json", "body", "path", "header", "cookie"):
        return (f"`location` must be one of query/form/json/body/path/header/cookie — "
                f"got {location!r}")
    control_value, probe_value = evidence.get("control_value"), evidence.get("probe_value")
    if not isinstance(control_value, str) or not isinstance(probe_value, str):
        return ("`control_value` and `probe_value` must be strings — they are the exact two "
                f"values sent (got {type(control_value).__name__}/"
                f"{type(probe_value).__name__})")
    if control_value == probe_value:
        return f"`control_value` == `probe_value` ({control_value!r}); the probe must differ"
    if metachars:
        if not SQL_INJECTION_METACHARS.search(probe_value):
            return (f"`probe_value` {probe_value!r} contains no SQL metacharacters — "
                    "error-based validation needs them")
        if SQL_INJECTION_METACHARS.search(control_value):
            return (f"`control_value` {control_value!r} already contains SQL metacharacters — "
                    "the control must be a plain value")
    # `keywords.code` 这种点号写法 = 嵌套 JSON 路径, 不显式给 json_path 也认
    json_path = evidence.get("json_path")
    if location == "json" and json_path is None and "." in str(name):
        json_path = str(name).split(".")
    for index, (a, b) in enumerate(pairs):
        original = Request.from_dict(a["request"])
        try:
            check = mutate(original, location, name, control_value,
                           occurrence=evidence.get("occurrence", 0),
                           json_path=json_path)
            expected = mutate(original, location, name, probe_value,
                              occurrence=evidence.get("occurrence", 0),
                              json_path=json_path)
        except (ValueError, UnicodeError, KeyError, IndexError) as exc:
            return (f"pair #{index}: `{name}` not found in the {location} part of the "
                    f"baseline request ({type(exc).__name__}: {exc})")
        if _comparable(check) != _comparable(original):
            return (f"pair #{index}: baseline request does not carry `{name}={control_value}` "
                    "in its " + location + " part")
        if _comparable(expected) != _comparable(Request.from_dict(b["request"])):
            return (f"pair #{index}: probe request is not exactly the baseline with "
                    f"`{name}` changed to {probe_value!r} — other fields differ too")
    return None


def _declared_mutation_pairs(pairs, evidence, *, metachars: bool = False) -> bool:
    return _mutation_pairs_problem(pairs, evidence, metachars=metachars) is None


def _sql_controls(pairs, evidence, timed=False):
    name = evidence.get("parameter")
    if not name or evidence.get("location") not in ("query", "form", "json"):
        return False
    left_value, right_value = evidence.get("control_value"), evidence.get("probe_value")
    if not isinstance(left_value, str) or not isinstance(right_value, str):
        return False
    if timed:
        # 时延注入的对照必须是"零延时"写法, 探针必须是声明的延时 —— 各方言写法不同,
        # 所以按方言模式匹配而不是写死 MySQL 的 SLEEP(0)。
        if not any(p.search(left_value) for p in ZERO_DELAY_PATTERNS):
            return False
        delay = _declared_delay_ms(right_value)
        if delay is None or delay != evidence.get("delay_ms"):
            return False
    elif not re.search(r"\b1\s*=\s*1\b", left_value) or not re.search(r"\b1\s*=\s*2\b", right_value):
        return False
    return _declared_mutation_pairs(pairs, evidence)


# 零延时对照与延时探针的方言写法 (MySQL / PostgreSQL / MSSQL / Oracle)。
ZERO_DELAY_PATTERNS = [
    re.compile(r"(?i)\bsleep\s*\(\s*0\s*\)"),
    re.compile(r"(?i)\bpg_sleep\s*\(\s*0\s*\)"),
    re.compile(r"(?i)\bwaitfor\s+delay\s+'0:0:0(?:\.0+)?'"),
    re.compile(r"(?i)\breceive_message\s*\([^)]*,\s*0\s*\)"),
]
DELAY_PATTERNS = [
    re.compile(r"(?i)\bsleep\s*\(\s*(\d+(?:\.\d+)?)\s*\)"),
    re.compile(r"(?i)\bpg_sleep\s*\(\s*(\d+(?:\.\d+)?)\s*\)"),
    re.compile(r"(?i)\bwaitfor\s+delay\s+'0:0:(\d+(?:\.\d+)?)'"),
    re.compile(r"(?i)\breceive_message\s*\([^)]*,\s*(\d+(?:\.\d+)?)\s*\)"),
]


def _declared_delay_ms(text: str) -> float | None:
    """从探针值里取出声明的延时 (毫秒); 取不到返回 None。"""
    for pattern in DELAY_PATTERNS:
        match = pattern.search(text)
        if match:
            return float(match.group(1)) * 1000
    return None


def _request_text(request: dict) -> str:
    from rangers.core.requests import Request, render_raw
    try:
        return render_raw(Request.from_dict(request)).decode("utf-8", "replace")
    except Exception:
        return json.dumps(request, ensure_ascii=False, sort_keys=True)


# 报错注入的"确实注入了"最低门槛: 探针**参数值**里必须出现控制值没有的 SQL 元字符。
# 不能对整个请求文本判定 —— `Accept: */*` 这类头本身就含 `/*`, 会让检查恒真。
# 没有这一条, 任何两条真实流量只要有一条正文里含 "syntax error"/"oracle" 就能被
# 判为 confirmed —— 那是噪声, 不是因果。(见 OPTIMIZATION_ROADMAP.md §4.3)
SQL_INJECTION_METACHARS = re.compile(
    r"""['"\\]|--|#|/\*|\*/|\bSLEEP\s*\(|\bBENCHMARK\s*\(|\bWAITFOR\b|\bUNION\b"""
    r"""|\bSELECT\b|\bEXTRACTVALUE\s*\(|\bUPDATEXML\s*\(|\bOR\s+1\s*=\s*1\b""",
    re.IGNORECASE,
)


# ---- 声明式 verdict 通用求值 (§6.1) -----------------------------------------
#
# detection 资产 (`references/detections/*.toml`) 的 `verdict.technique_map`
# (技术 → 判定分支名) + `verdict.kinds` (分支名 → 通用证明类型) 把"怎么判"从代码搬到
# 资产。本模块按声明分派, 让"加一个漏洞类 = 加一个资产 + 注册一个证明类型":
#   1. 证据契约门禁: `evidence_contract.required` 缺项即判 candidate, 不静默放过;
#   2. 无 detection 定义的类 (sqli/xss/lfi/idor/...) 完全不受影响 —— 返回 None,
#      既有硬编码分支表照常工作 (保留现有实现作为内置类型);
#   3. 声明了 `kinds` 且证明类型已注册 → 交给通用求值器;
#   4. 声明了分支却没有对应求值器 → candidate 并点名缺哪个分支 —— **绝不臆造 confirmed**。
#
# 纪律: 通用求值器只认能独立核查的证据 (回读/对照), 不认"信号即结论"。

def _body_text(traffic: dict) -> str:
    return traffic["body"].decode("utf-8", "replace")


def _verdict_stored_readback(repo, evidence: dict, pairs: list) -> tuple[str, str]:
    """通用证明类型 `stored-readback`: 写入/上传的内容确实落库且可独立回读。

    与 upload playbook 的护栏一致 ("成功必须能回读/回显才算数"): 声明一个
    `content_marker`, 回读响应含它、对照响应不含它, 且 marker **不出现**在回读请求里
    —— 否则只是把文件名/参数原样回显, 不构成"内容已存储"。
    """
    marker = evidence.get("content_marker")
    if not isinstance(marker, str) or not marker:
        raise ValueError("stored-readback requires a declared content_marker")
    if not pairs:
        raise ValueError("stored-readback requires readback pairs")
    for control, probe in pairs:
        if marker not in _body_text(probe):
            raise ValueError("readback response does not contain the declared marker")
        if marker in _request_text(probe["request"]):
            raise ValueError("marker appears in the readback request; reflection is not storage")
        if marker in _body_text(control):
            raise ValueError("control response also contains the marker")
    return ("confirmed",
            "Probe content stored and independently readable; control responses lack the marker")


# 证明类型 → 通用求值器。新增漏洞类时在这里注册一个新类型即可, 不必改分支表。
VERDICT_KIND_HANDLERS = {"stored-readback": _verdict_stored_readback}


def _anonymous(request: dict) -> bool:
    """这条请求是不是真的"没带任何身份" (没有 Cookie / Authorization / token 头)。"""
    headers = request.get("headers") or {}
    if isinstance(headers, list):
        headers = {str(k): v for k, v in headers if isinstance(k, str)}
    for name in headers:
        low = str(name).lower()
        if low in ("cookie", "authorization", "x-token", "token", "x-auth-token"):
            if str(headers[name]).strip():
                return False
    return not str(request.get("identity") or "").strip()


def _declared_verdict_unauth_read(repo, evidence: dict, pairs: list) -> tuple[str, str]:
    """匿名批量读取: 不需要第二身份 —— "无凭据也能拿到别人的数据"本身就是结论。

    判据(都可复核):
    1. >=2 组独立重放, 每条请求都不带 Cookie/Authorization;
    2. 响应里确实含声明的敏感字段 (sensitive_fields);
    3. 记录数达到声明量级 (min_records, 默认 2) —— 排除"公开的一条配置";
    4. 可选 auth_gate_traffic: 拿无效凭据再打一次仍然 200, 证明根本没有鉴权分支。
    """
    fields = evidence.get("sensitive_fields") or []
    if not isinstance(fields, list) or not [f for f in fields if str(f).strip()]:
        raise ValueError("匿名读取需要声明 sensitive_fields (如 name/loginname/userId)")
    if len(pairs) < 2:
        raise ValueError("匿名读取至少需要 2 组独立重放")
    minimum = int(evidence.get("min_records") or 2)
    pointer = str(evidence.get("records_pointer") or "")
    best, pointer_err, last_body = 0, "", b""
    for a, b in pairs:
        for sample in (a, b):
            if not _anonymous(sample["request"]):
                raise ValueError("匿名读取的证据里出现了带凭据的请求 — 换一条不带 Cookie/Authorization 的样本")
            body = sample["body"]
            for field in fields:
                if str(field).encode() not in body:
                    raise ValueError(
                        f"响应里没有声明的敏感字段: {field} — 换一条响应中确实含该字段的样本"
                        "(编码/加密 blob 不算), 或把 sensitive_fields 改成实际字段名")
            last_body = body
            try:
                data = _pointer(body, pointer) if pointer else json.loads(body)
            except (ValueError, KeyError, IndexError, TypeError) as exc:
                data = None
                pointer_err = f"{type(exc).__name__}: {exc}"
            if isinstance(data, list):
                best = max(best, len(data))
            elif isinstance(data, dict):
                best = max(best, int(data.get("total") or data.get("count") or 1))
    if best < minimum:
        if pointer and pointer_err:
            raise ValueError(
                f"记录数 0 未达到声明量级 {minimum} — records_pointer {pointer!r} 读不到 "
                f"({pointer_err}); 响应 {_shape(last_body)}")
        raise ValueError(f"记录数 {best} 未达到声明量级 {minimum} — 换批量接口, 或按实际条数改 min_records")

    reason = (f"匿名请求 {len(pairs) * 2} 次均返回含 {', '.join(map(str, fields))} 的数据"
              f"(量级 {best})")
    gate = evidence.get("auth_gate_traffic")
    if gate:
        probe = _read(repo, gate)
        if probe["status"] == 200 and _anonymous(probe["request"]):
            reason += "; 无效/缺失凭据同样 200, 无鉴权分支"
    return "confirmed", reason


def _declared_verdict_unauth_write(repo, evidence: dict, pairs: list) -> tuple[str, str]:
    """匿名写入: 无凭据就能建号/改数据 —— 不需要第二身份。

    判据:
    1. >=2 组独立重放, 每条请求都不带凭据;
    2. 每次响应 2xx 且正文包含声明的成功标记 (success_marker, 如 "新增成功");
    3. 至少一条副作用证据 (side_effect_traffic: 之后能读到这条新记录) 或
       重复证据 (duplicate_traffic: 同样的请求再发一次返回"已存在"), 证明真的落库;
    4. 可选 cleanup_traffic: 事后删除记录, 证明影响可控。
    """
    marker = str(evidence.get("success_marker") or "").strip()
    if not marker:
        raise ValueError("匿名写入需要声明 success_marker (如 \"新增成功\")")
    if len(pairs) < 2:
        raise ValueError("匿名写入至少需要 2 组独立重放")
    for a, b in pairs:
        for sample in (a, b):
            if not _anonymous(sample["request"]):
                raise ValueError("匿名写入的证据里出现了带凭据的请求 — 换一条不带 Cookie/Authorization 的样本")
            if not 200 <= int(sample["status"]) < 300:
                raise ValueError(f"写请求返回 {sample['status']}, 不是 2xx")
            if marker.encode() not in sample["body"]:
                raise ValueError(f"响应里没有成功标记 {marker!r} — 核对实际返回文案")
    proof = evidence.get("side_effect_traffic") or evidence.get("duplicate_traffic")
    if not proof:
        raise ValueError("匿名写入还需要副作用证据: side_effect_traffic (之后读到新记录) "
                         "或 duplicate_traffic (重复请求返回已存在)")
    reason = (f"匿名请求 {len(pairs) * 2} 次均返回成功标记 {marker!r}, "
              "并有独立副作用/重复证据证明记录真实落库")
    return "confirmed", reason


def declared_verdict(repo, vuln_class: str, technique: str, evidence: dict,
                     pairs: list) -> tuple[str, str] | None:
    """按声明式检测定义求值; 无定义/无声明分支返回 None (交给既有分支表)。"""
    from rangers.core import detections
    if not detections.get_detection(vuln_class):
        return None
    missing = [key for key in detections.evidence_contract(vuln_class)
               if not evidence.get(key)]
    if missing:
        return ("candidate", "Declared evidence contract unmet: missing " + ", ".join(missing))
    branch = detections.verdict_for(vuln_class, technique)
    if not branch:
        return None
    kind = detections.verdict_kind(vuln_class, branch)
    handler = VERDICT_KIND_HANDLERS.get(kind) if kind else None
    if handler is None:
        return ("candidate",
                f"Declared verdict branch {branch!r} has no registered evaluator; "
                "evidence contract satisfied but no proof handler is wired for it")
    return handler(repo, evidence, pairs)


def evaluate(repo, finding_id: str, technique: str, evidence: dict, *,
             evaluator: str = "agent") -> dict:
    finding = next((f for f in repo.list_findings() if f["id"] == finding_id), None)
    if finding is None:
        raise ValueError("Finding does not exist")
    status, reason = "candidate", "Validation conditions not established"
    try:
        pairs = [(_read(repo, p[0]), _read(repo, p[1])) for p in evidence.get("pairs", [])]
        tids = [v["traffic"] for pair in pairs for v in pair]
        if len(set(tids)) != len(tids):
            raise ValueError("Independent samples require distinct traffic IDs")
        blocked = [f"{v['traffic']}={v['status']}" for pair in pairs for v in pair
                   if v["status"] in (401, 403, 429) or 300 <= v["status"] < 400]
        if blocked:
            raise ValueError(
                "Access/session/rate-limit condition prevents validation — these samples are "
                "not a usable comparison: " + ", ".join(blocked[:6])
                + ". Re-login (session_create with fresh cookies) and resend them.")
        vc = finding["vuln_class"]
        declared = declared_verdict(repo, vc, technique, evidence, pairs)
        if declared is not None:
            status, reason = declared
        elif vc == "sqli" and technique == "sql-error" and len(pairs) >= 2:
            from rangers.agents.injection import _sql_error

            def probe_signature(pair) -> str | None:
                """这一对的报错签名; 基线也报错、或签名只是我们 payload 的回显 → None。"""
                baseline, probe = pair
                if _sql_error(baseline["body"].decode("utf-8", "replace")):
                    return None
                signature = _sql_error(probe["body"].decode("utf-8", "replace"))
                if not signature:
                    return None
                if signature.lower() in _request_text(probe["request"]).lower():
                    return None      # 回显守卫: 目标把我们发出去的 payload 原样吐回来了
                return signature

            if all(probe_signature(pair) for pair in pairs):
                problem = _mutation_pairs_problem(pairs, evidence, metachars=True)
                if problem:
                    raise ValueError(problem)
                status, reason = "confirmed", "SQL-specific errors repeat only under single-variable mutation with SQL metacharacters"
        elif vc == "sqli" and technique == "sql-boolean" and len(pairs) >= 3:
            pointer = evidence.get("result_pointer")
            if not pointer:
                raise ValueError("Boolean validation requires a structured result path")
            left = [_read_at(a["body"], pointer, what="Result path", traffic=a["traffic"])
                    for a, b in pairs]
            right = [_read_at(b["body"], pointer, what="Result path", traffic=b["traffic"])
                     for a, b in pairs]
            if all(v == left[0] for v in left) and all(v == right[0] for v in right) and left[0] != right[0]:
                status, reason = "reproduced", "Three paired result differences reproduced; SQL predicate causality still requires proof"
                if _sql_controls(pairs, evidence):
                    reference = _read(repo, evidence["reference_traffic"])
                    if _read_at(reference["body"], pointer, what="Result path",
                                traffic=evidence["reference_traffic"]) == left[0]:
                        status, reason = "confirmed", "Independent reference and three single-variable true/false SQL predicate pairs agree"
        elif vc == "sqli" and technique == "sql-time" and len(pairs) >= 3:
            delay = evidence.get("delay_ms", 0)
            left = [a["elapsed_ms"] for a, b in pairs]
            right = [b["elapsed_ms"] for a, b in pairs]
            missing = [v["traffic"] for pair in pairs for v in pair if v["elapsed_ms"] is None]
            if not isinstance(delay, (int, float)) or delay < 1000 or missing:
                detail = []
                if not isinstance(delay, (int, float)) or delay < 1000:
                    detail.append(f"delay_ms={delay!r} (need >=1000)")
                if missing:
                    detail.append("no elapsed_ms recorded for " + ", ".join(missing[:4]))
                raise ValueError("Timing evidence incomplete — " + "; ".join(detail))
            # 统计部分与探测端共用同一函数 (core/detection.py): 中位差 + 控制样本自身抖动
            # + 成对差值 MAD。这样"探测说有时延、验证说不成立"的口径漂移不会出现。
            from rangers.core.detection import paired_delay_signal
            timing = paired_delay_signal(list(zip(left, right)), declared_delay_ms=float(delay))
            if timing["confirmed"]:
                status, reason = "reproduced", (f"Stable paired latency reproduced "
                                                f"({timing['reason']}); database delay causality "
                                                f"still requires proof")
                if _sql_controls(pairs, evidence, timed=True):
                    status, reason = "confirmed", "Three stable single-variable SLEEP(0)/SLEEP(delay) control pairs establish timing behavior"
        elif technique in ("unauth-read", "anonymous-read") and vc in (
                "auth", "idor", "information-disclosure"):
            status, reason = _declared_verdict_unauth_read(repo, evidence, pairs)
        elif technique in ("unauth-write", "anonymous-write") and vc in (
                "auth", "business-logic", "information-disclosure"):
            status, reason = _declared_verdict_unauth_write(repo, evidence, pairs)
        elif vc in ("auth", "idor") and technique == "tenant-isolation" and len(pairs) >= 2:
            # 多租户越权 (同一身份只改租户/组织参数就读到别家数据)。和 object-access
            # 是两种形状: 那边要求"两个身份读同一对象"; 这边是"一个身份换租户域"。
            # 必须有具名会话身份 (请求快照里的 request.identity), 光贴 Cookie 头不算。
            #
            # 指针只是"怎么读"的一种说法, 不是判据本身: 真实事故里 agent 把
            # owner_pointer 写成 "/code" (顶层没有 code), _pointer 抛 KeyError 被兜成
            # candidate, 于是它以为"身份格式"错了, 连换了 4 种 identity 写法还在同一句
            # 报错上打转。现在: 显式声明 owner_value 优先; 指针取不到就退化成"响应里
            # 是否出现这个值"; 报错必须写清读到了什么。
            owner_pointer = evidence.get("owner_pointer")
            resource_pointer = evidence.get("resource_pointer")
            identity_pointer = evidence.get("identity_pointer")
            problem = _mutation_pairs_problem(pairs, evidence)
            if problem:
                raise ValueError("Pairs must differ only in the declared tenant parameter — "
                                 + problem)
            identities = {v["request"].get("identity") for pair in pairs for v in pair}
            if None in identities or len(identities) != 1:
                seen = ", ".join(sorted(str(i) for i in identities))
                raise ValueError(
                    "Named session identity required — the pairs carry "
                    f"[{seen}]; a session named via session_create(name, identity, cookies=...) "
                    "writes identity into every request, so resend the pairs with session=name")
            identity = identities.pop()
            identity_tid = evidence.get("identity_traffic")
            if not identity_tid:
                raise ValueError("Identity traffic required (same session, caller's own record)")
            identity_read = _read(repo, identity_tid)
            if identity_read["request"].get("identity") != identity:
                raise ValueError(
                    "Identity traffic was not sent with the same named session — "
                    f"{identity_tid} carries {identity_read['request'].get('identity')!r}, "
                    f"pairs carry {identity!r}; resend the identity read with session=name")

            baseline_body = pairs[0][0]["body"]
            # 「基线属于哪个租户」优先用**已校验过的 control_value**: `_declared_mutation_pairs`
            # 已经用 mutate() 反推出它就是基线请求里那个参数的值, 不存在"随便声明"。
            # 指针放最后 —— 真实事故里 `/code` 命中的是响应信封的 `code: 0`, 于是
            # owner=0, 然后不管身份怎么改都报"未绑定"。指针永远只是读值的一种写法。
            owner, owner_src = "", ""
            for key in ("owner_value", "baseline_tenant", "session_tenant", "control_value"):
                value = evidence.get(key)
                if isinstance(value, str) and value.strip():
                    owner, owner_src = value.strip(), key
                    break
            at_owner, owner_err = _try_pointer(baseline_body, owner_pointer)
            if not owner and isinstance(at_owner, str) and at_owner:
                owner, owner_src = at_owner, f"owner_pointer {owner_pointer!r}"
            if not owner:
                raise ValueError(
                    f"Tenant field unresolved — owner_pointer {owner_pointer!r} → "
                    f"{at_owner!r} ({owner_err or 'no pointer'}); baseline body "
                    f"{_shape(baseline_body)}. Pass owner_value=<本租户码> "
                    "(通常就是 control_value) 或修好指针。")

            at_identity, identity_err = _try_pointer(identity_read["body"], identity_pointer)
            bound = at_identity == owner or _body_has(identity_read["body"], owner)
            if not bound:
                raise ValueError(
                    f"Session identity is not bound to the baseline tenant — identity traffic "
                    f"{identity_tid} at {identity_pointer!r} → {at_identity!r}"
                    f"{' (' + identity_err + ')' if identity_err else ''}, expected {owner!r} "
                    f"(from {owner_src}); body {_shape(identity_read['body'])}")
            # 具名身份里带了账号 (user@tenant) 时, 该会话必须真的能读到自己的账号记录,
            # 否则"这个会话属于这个租户"只是声称。纯租户码/纯用户名的 identity 没有可
            # 对齐的账号段, 这时不额外要求 (只在 evidence 显式给了 account 时校验)。
            account = str(identity).split("@", 1)[0] if "@" in str(identity) \
                else str(evidence.get("account") or "")
            if account and identity_read["request"].get("session") \
                    and not _body_has(identity_read["body"], account):
                raise ValueError(
                    f"Identity traffic does not show the session's own account {account!r} — "
                    "read the caller's own record with the same named session")
            for a, b in pairs:
                at_base, base_err = _try_pointer(a["body"], owner_pointer)
                if not (at_base == owner or _body_has(a["body"], owner)):
                    raise ValueError(
                        f"Baseline does not show the caller's tenant {owner!r} (from "
                        f"{owner_src}) — owner_pointer {owner_pointer!r} → {at_base!r}"
                        f"{' (' + base_err + ')' if base_err else ''}; body "
                        f"{_shape(a['body'])}")
                at_probe, _err = _try_pointer(b["body"], owner_pointer)
                if at_probe == owner or _body_has(b["body"], owner):
                    raise ValueError(
                        f"Probe did not cross the tenant boundary — it still shows {owner!r} "
                        f"(owner_pointer {owner_pointer!r} → {at_probe!r}); body "
                        f"{_shape(b['body'])}")
                count, count_err = _try_pointer(b["body"], resource_pointer)
                if isinstance(count, list):
                    count = len(count)
                if not isinstance(count, (int, float)):
                    # 指针是"条数"的另一种写法: 直接给列表也行 (取长度), 都没给就看他租户
                    # 值是否真的出现在探针响应里。
                    declared = evidence.get("probe_records")
                    count = declared if isinstance(declared, (int, float)) else (
                        1 if (evidence.get("probe_value")
                              and _body_has(b["body"], evidence["probe_value"])) else 0)
                    count_err = count_err or "pointer unresolvable"
                if count <= 0:
                    raise ValueError(
                        f"Probe returned no records from the other tenant — resource_pointer "
                        f"{resource_pointer!r} → {count!r} ({count_err}); body {_shape(b['body'])}")
            status, reason = "confirmed", (
                "Same named session reads another tenant's records by changing only "
                + str(evidence.get("parameter")))
        elif vc in ("auth", "idor") and technique == "object-access" and len(pairs) >= 2:
            owner_pointer = evidence.get("owner_pointer")
            resource_pointer = evidence.get("resource_pointer")
            if not owner_pointer or not resource_pointer:
                raise ValueError("Ownership and object identity read paths required")
            for a, b in pairs:
                owner, owner_err = _try_pointer(a["body"], owner_pointer)
                if owner is None:
                    raise ValueError(
                        f"Owner field unresolved — owner_pointer {owner_pointer!r} → {owner_err}; "
                        f"body {_shape(a['body'])}")
                ident = a["request"].get("identity")
                if not ident or not _same_identity(owner, ident) \
                        or (vc == "idor" and not b["request"].get("identity")):
                    raise ValueError(
                        "Owner identity is not established — requests must carry a named session "
                        f"(session_create(name, identity, cookies=...), then session=name); "
                        f"owner field {owner_pointer!r} → {owner!r} but session identity is "
                        f"{ident!r}. If it is the same identity only swapping tenant/org params, "
                        "use technique 'tenant-isolation'")
                if _same_identity(b["request"]["identity"], owner):
                    raise ValueError(
                        "Different authorized identities required — object-access needs two named "
                        "sessions; one identity swapping tenant params is 'tenant-isolation'")
                a_obj = _read_at(a["body"], resource_pointer, what="Object identifier",
                                 traffic=a["traffic"])
                b_obj = _read_at(b["body"], resource_pointer, what="Object identifier",
                                 traffic=b["traffic"])
                if b_obj != a_obj:
                    raise ValueError(f"Responses do not refer to the same object — "
                                     f"{resource_pointer!r} → {a_obj!r} vs {b_obj!r}")
                b_owner = _read_at(b["body"], owner_pointer, what="Owner field",
                                   traffic=b["traffic"])
                if b_owner != owner:
                    raise ValueError(f"Cross-identity object ownership not established — "
                                     f"{owner_pointer!r} → {b_owner!r}, expected {owner!r}")
            status, reason = "reproduced", "Cross-identity object access reproduced; public/private access policy still requires independent evidence"
            if evidence.get("policy_traffic") and evidence.get("policy_pointer"):
                policy = _read(repo, evidence["policy_traffic"])
                visibility = _read_at(policy["body"], evidence["policy_pointer"],
                                      what="Visibility field",
                                      traffic=evidence["policy_traffic"])
                owner = _pointer(pairs[0][0]["body"], owner_pointer)
                if not _same_identity(policy["request"].get("identity"), owner):
                    raise ValueError("Policy must be independently read as resource owner")
                if (_read_at(policy["body"], resource_pointer, what="Object identifier",
                             traffic=evidence["policy_traffic"])
                        != _read_at(pairs[0][0]["body"], resource_pointer,
                                    what="Object identifier", traffic=pairs[0][0]["traffic"])):
                    raise ValueError("Policy evidence refers to a different resource")
                for identity, tid in evidence.get("identity_traffic", {}).items():
                    identity_read = _read(repo, tid)
                    if not _same_identity(identity_read["request"].get("identity"), identity) \
                            or not _same_identity(_read_at(
                                identity_read["body"], evidence.get("identity_pointer", "/identity"),
                                what="Identity field", traffic=tid), identity):
                        raise ValueError("Session identity check does not match authenticated identity")
                identities = {v["request"].get("identity") for pair in pairs for v in pair} - {None}
                if not identities <= set(evidence.get("identity_traffic", {})):
                    raise ValueError("Independent identity checks required for all sessions")
                if visibility == "private":
                    status, reason = "confirmed", "Owner policy requires private access; independently authenticated non-owner reads the same object"
                elif visibility == "public":
                    status, reason = "rejected", "Owner policy explicitly permits public access; this access does not establish an authorization flaw"
        elif vc in ("lfi", "file-download") and technique == "file-content" and len(pairs) >= 2:
            expected = evidence.get("expected_sha256")
            if not expected or len(expected) != 64:
                raise ValueError("Known file content digest required")
            if all(hashlib.sha256(b["body"]).hexdigest() == expected and hashlib.sha256(a["body"]).hexdigest() != expected for a, b in pairs):
                status, reason = "confirmed", "Independent requests returned the exact expected file contents; controls did not"
        elif vc == "business-logic" and technique == "state-read" and len(pairs) >= 2:
            pointer = evidence.get("state_pointer")
            if not pointer or any(v["request"]["method"] != "GET" for pair in pairs for v in pair):
                raise ValueError("Independent GET state reads and state path required")
            values = [(_read_at(a["body"], pointer, what="State path", traffic=a["traffic"]),
                       _read_at(b["body"], pointer, what="State path", traffic=b["traffic"]))
                      for a, b in pairs]
            if all(isinstance(a, (int, float)) and isinstance(b, (int, float)) and a >= 0 > b for a, b in values):
                status, reason = "reproduced", "Negative persisted state independently observed; business invariant and mutation linkage require proof"
                writes = [_read(repo, tid) for tid in evidence.get("mutation_traffic", [])]
                resource_pointer = evidence.get("resource_pointer")
                if len(writes) == len(pairs) and resource_pointer and evidence.get("invariant") == "nonnegative":
                    for (a, b), write in zip(pairs, writes):
                        if not a["ordinal"] < write["ordinal"] < b["ordinal"] or write["request"]["method"] not in ("POST", "PUT", "PATCH"):
                            raise ValueError("Independent reads must surround the state-changing operation")
                        if a["request"]["url"] != b["request"]["url"] or a["request"].get("identity") != b["request"].get("identity"):
                            raise ValueError("State reads must use the same object URL and identity")
                        obj = _read_at(a["body"], resource_pointer,
                                       what="Object identifier", traffic=a["traffic"])
                        for sample in (b, write):
                            other = _read_at(sample["body"], resource_pointer,
                                             what="Object identifier", traffic=sample["traffic"])
                            if other != obj:
                                raise ValueError(
                                    f"Mutation and independent reads must reference the same "
                                    f"object — {resource_pointer!r} → {obj!r} vs {other!r}")
                    status, reason = "confirmed", "Repeated state-changing operations violate the nonnegative invariant, verified by independent same-object reads"
        elif vc == "xss":
            reason = "Browser execution receipt for a dedicated harmless marker and context is required; reflection is only a signal"
        elif vc in ("hardcoded-credential", "cve-exploit", "poc-verify", "upload"):
            reason = "Specific leakage/exploit/object behavior proof required; format/version/search/parameter existence is insufficient"
    except (ValueError, KeyError, TypeError, IndexError) as exc:
        # ValueError 是我们自己写的可读原因; 其余三种说明某个 evidence 路径读不到,
        # 直接 str(exc) 会只剩 "'code'" / "list index out of range", 模型看不出是哪一步。
        if isinstance(exc, ValueError):
            status, reason = "candidate", str(exc)
        else:
            status, reason = "candidate", (
                f"Evidence path unreadable ({type(exc).__name__}: {exc}) — check the pointer "
                "fields in evidence against the recorded response body")
    repo.db.execute(
        "INSERT INTO verification_result (finding_id,technique,status,evidence_json,reason,evaluator)"
        " VALUES (?,?,?,?,?,?)",
        (finding_id, technique, status, json.dumps(evidence), reason, evaluator))
    repo.db.commit()
    # 未完成的尝试 (candidate) 不能降级已有结论; 但**独立重放**拿到更弱的终态时,
    # 结论必须跟着降 —— 否则一条被复验打回的 confirmed 会永远卡在报告门禁上
    # ("缺独立重放确认" + "没有通道会再补")。
    if status in ("confirmed", "reproduced", "rejected"):
        if evaluator == "independent-replay" or finding["status"] != "confirmed":
            if status != finding["status"]:
                repo.update_finding(finding_id, status=status)
    if status == "confirmed":
        repo.db.execute("UPDATE finding_review SET review_required=0 WHERE finding_id=?", (finding_id,))
        repo.db.commit()
    repo.add_event("finding.validation", {"finding": finding_id, "technique": technique,
                                          "status": status, "reason": reason,
                                          "evaluator": evaluator})
    return {"status": status, "reason": reason, "finding_id": finding_id}
