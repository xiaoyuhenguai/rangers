from __future__ import annotations

import json
from urllib.parse import parse_qsl, urlencode, urlparse

import httpx

from rangers.agents.base import RunContext
from rangers.config import RangersConfig
from rangers.core.dag import CLASS_TO_ROLE
from rangers.core.scope import ScopeGuard
from rangers.core.state import StateRepo
from rangers.tools.http_client import build_client, send

SEVERITY = {
    "sqli": "high", "xss": "medium", "lfi": "high", "file-download": "medium",
    "upload": "high", "idor": "high", "auth": "medium", "business-logic": "medium",
    "hardcoded-credential": "high", "cve-exploit": "high", "poc-verify": "medium",
    "unauth-access": "medium", "ssrf": "high", "redirect": "low",
}

PRIVILEGED_HINTS = ("admin", "manage", "console", "dashboard", "backend", "system")

TERMINAL_ITEM_STATUS = {"tested", "positive", "inapplicable", "waived"}


class ProbeExecutionError(RuntimeError):
    pass


class ProbeBlocked(ProbeExecutionError):
    """目标根本没回应 (连接被重置/拒绝/WAF 断流) —— 重试也不会变好, 不该计入重试。"""


BLOCKED_HINTS = ("server disconnected", "connection reset", "connection refused",
                 "timed out", "timeout", "remote protocol", "eof occurred",
                 "temporarily unavailable", "too many requests")


def require_response(ctx: RunContext, item, res: dict, technique: str,
                     param: str | None = None) -> None:
    """A transport failure leaves the task retryable, never negative or waived."""
    if "error" not in res:
        if res.get("status") is not None:
            previous = [r for r in ctx.repo.list_ledger(item["node_id"], item["vuln_class"])
                        if r["technique"] == technique and r["param"] == param]
            if previous and previous[-1]["result"] == "error":
                ctx.repo.record_ledger(item["node_id"], item["vuln_class"], technique,
                                       "observed", param=param,
                                       note="Request recovered; test verdict recorded separately")
        return
    reason = str(res["error"]) or "HTTP transport error"
    ctx.repo.record_ledger(item["node_id"], item["vuln_class"], technique,
                           "error", param=param, note=reason)
    ctx.repo.update_plan_item(item["id"], status="pending", note=reason)
    ctx.repo.set_coverage(item["node_id"], "untested", reason)
    ctx.event("domain.request-error", {"item": item["id"], "technique": technique,
                                       "traffic": res.get("traffic_id"), "error": reason})
    # 连接层失败 = 目标在拒绝我们 (封 IP/断流), 与"参数不对"不同: 重试是纯浪费。
    if any(tag in reason.lower() for tag in BLOCKED_HINTS):
        raise ProbeBlocked(f"{item['id']} {technique}: {reason}")
    raise ProbeExecutionError(f"{item['id']} {technique}: {reason}")


def attrs_of(node) -> dict:
    try:
        return json.loads(node["attrs_json"] or "{}")
    except (json.JSONDecodeError, TypeError):
        return {}


def origin_of(repo: StateRepo) -> str:
    run = repo.get_run()
    if run is None:
        return "http://localhost"
    t = urlparse(run["target_url"])
    port = t.port or (443 if t.scheme == "https" else 80)
    default = (t.scheme == "http" and port == 80) or (t.scheme == "https" and port == 443)
    host = (t.hostname or "localhost").lower()
    return f"{t.scheme}://{host if default else f'{host}:{port}'}"


def route_url(repo: StateRepo, node) -> str:
    url = node["url"]
    if url and url.startswith("http"):
        return url
    return origin_of(repo) + (attrs_of(node).get("path") or "/")


def route_probe(repo: StateRepo, ctx: RunContext, client: httpx.Client,
                guard: ScopeGuard, route_node, *, method: str | None = None,
                body: str | None = None, purpose: str = "domain testing") -> dict:
    url = route_url(repo, route_node)
    m = (method or route_node["method"] or "GET").upper()
    headers = {"content-type": "application/x-www-form-urlencoded"} if body else None
    return send(repo, ctx.ws, ctx.cfg, m, url, purpose=purpose, guard=guard,
                client=client, body=body, headers=headers)


def _json_path_present(data, path: list) -> bool:
    """按 json_path 逐层定位（嵌套 JSON 的叶子参数）。"""
    for key in path:
        if isinstance(data, dict):
            if key not in data:
                return False
            data = data[key]
        elif isinstance(data, list):
            try:
                data = data[int(key)]
            except (ValueError, TypeError, IndexError):
                return False
        else:
            return False
    return True


def _param_present(request, location: str, name: str, occurrence: int,
                   json_path: list | None = None) -> bool:
    """该请求里确实存在这个参数的第 occurrence 个实例吗? (挑基线时必须核对)

    JSON 必须按 `json_path`（注册 surface 节点时记录的真实路径）定位 —— 只查顶层
    `name in data` 会让嵌套参数（`{"user":{"id":1}}`）找不到基线，从而把整类
    JSON-body SQLi/IDOR 记成 blocked。
    """
    from urllib.parse import parse_qsl
    try:
        if location == "query":
            raw = urlparse(request.url).query
        elif location == "form":
            raw = (request.body or b"").decode("ascii")
        elif location == "json":
            data = json.loads((request.body or b"").decode("utf-8"))
            path = json_path if isinstance(json_path, list) and json_path else [name]
            return _json_path_present(data, path)
        else:
            return False
    except (ValueError, UnicodeError, TypeError):
        return False
    values = [v for k, v in parse_qsl(raw, keep_blank_values=True) if k == name]
    return len(values) > occurrence


def _traffic_request_with_param(repo: StateRepo, url: str, method: str, location: str,
                                name: str, occurrence: int, *, json_path: list | None = None,
                                limit: int = 20):
    """按 url+method 倒序找**真正含该参数**的最近一条历史请求。

    只按 url+method 取最新一条是不够的: 同 URL 上任何一次无关 POST (例如业务逻辑
    阶段的空 body 探测) 都会成为"最新基线", 之后所有参数探测都因找不到参数而被判
    blocked, 复测任务因此反复返工并卡死。这里逐个核对参数是否存在, 取第一个命中的。
    """
    from rangers.core.traffic import load_request
    rows = repo.db.execute(
        "SELECT id FROM traffic WHERE url=? AND method=? ORDER BY rowid DESC LIMIT ?",
        (url, method, limit)).fetchall()
    for row in rows:
        try:
            request = load_request(repo, row["id"])
        except ValueError:
            continue
        if _param_present(request, location, name, occurrence, json_path):
            return request
    return None


def param_target(repo: StateRepo, node) -> dict | None:
    """Resolve a parameter node into a concrete probe target."""
    attrs = attrs_of(node)
    from rangers.core.requests import Request
    from rangers.core.traffic import load_request
    name = attrs.get("name")
    if not name:
        return None
    parent_id = attrs.get("parent")
    if not parent_id:
        edge = repo.db.execute("SELECT src FROM surface_edge WHERE dst=? AND rel='param' LIMIT 1", (node["id"],)).fetchone()
        parent_id = edge["src"] if edge else None
    parent = repo.get_surface_node(parent_id) if parent_id else None
    parent_attrs = attrs_of(parent) if parent else {}
    url = node["url"] or (parent["url"] if parent else None)
    method = node["method"] or (parent["method"] if parent else None)
    location = attrs.get("in")
    if location in (None, "import"):
        return None
    occurrence = attrs.get("occurrence", 0)
    json_path = attrs.get("json_path")

    request = None
    template = parent_attrs.get("request_template")
    if attrs.get("traffic_id"):
        try:
            request = load_request(repo, attrs["traffic_id"])
        except ValueError:
            request = None
    if request is None and template:
        # 爬虫为 <form> 建的模板: 参数齐全、取默认值 —— 表单测试的规范基线。
        # 它优先于"历史流量里的最新一条", 因为后者可能是被变异过的探测请求。
        candidate = Request.from_dict(template)
        if _param_present(candidate, location, name, occurrence, json_path):
            request = candidate
    if request is None and url and method:
        request = _traffic_request_with_param(repo, url, method, location, name, occurrence,
                                              json_path=json_path)
    if request is None and url and method and method.upper() in ("GET", "HEAD") and location == "query":
        candidate = Request(method.upper(), url)
        if _param_present(candidate, "query", name, occurrence):
            request = candidate
        else:
            # URL 里本来没有这个参数 (例如从导入流量登记的 query 参数): 补上它作为
            # 基线, 否则 mutate 会因"找不到该参数"抛错 → 探测被记 blocked → 覆盖缺口。
            request = Request(method.upper(), replace_query_param(url, name, ""))
    if request is None:
        return None

    base_val = attrs.get("value")
    if base_val is None and location in ("query", "form"):
        raw = urlparse(request.url).query if location == "query" else (request.body or b"").decode("ascii")
        values = [v for k, v in parse_qsl(raw, keep_blank_values=True) if k == name]
        base_val = values[occurrence] if len(values) > occurrence else ""
    return {"node_id": node["id"], "method": request.method, "url": request.url, "name": name,
            "in": location, "baseline_value": base_val, "request": request,
            "occurrence": occurrence, "json_path": json_path}


def sibling_params(repo: StateRepo, param_node) -> list[str]:
    """All param names sharing the parent route (for full form bodies)."""
    attrs = attrs_of(param_node)
    if attrs.get("in") != "form":
        return []
    parts = param_node["id"].split(":")
    host, method = parts[1], parts[2]
    path = ":".join(parts[3:-1])
    prefix = f"param:{host}:{method}:{path}:"
    return [n["id"].rsplit(":", 1)[-1] for n in repo.list_surface_nodes(kind="parameter")
            if n["id"].startswith(prefix)]


def replace_query_param(url: str, name: str, value: str) -> str:
    p = urlparse(url)
    qs = parse_qsl(p.query, keep_blank_values=True)
    if any(k == name for k, _ in qs):
        qs = [(k, value if k == name else v) for k, v in qs]
    else:
        qs = qs + [(name, value)]
    return p._replace(query=urlencode(qs)).geturl()


def probe_param(ctx: RunContext, client: httpx.Client, guard: ScopeGuard,
                target: dict, value: str, purpose: str = "domain testing", *,
                strategy: str = "") -> dict:
    """按 target 的原始请求做单变量变异后发送。

    `strategy="hpp"` 走**请求级**变形: 保留原参数再追加一个同名参数 (HTTP 参数污染)。
    WAF 取首个、后端取末个时两边看到的值不同, 是绕过规则匹配的常用手法; 它无法用
    "改 payload 字符串"实现, 所以必须在构造请求这一层做。
    """
    from rangers.core.requests import mutate
    request = target.get("request")
    if request is None:
        node = ctx.repo.get_surface_node(target["node_id"])
        resolved = param_target(ctx.repo, node) if node else None
        request = resolved.get("request") if resolved else None
    if request is None:
        return {"blocked": True, "reason": "Original request fields missing; recollect source traffic"}
    if strategy == "hpp" and target.get("in") == "query":
        request = duplicate_query_param(request, target["name"], value)
    elif value != target["baseline_value"]:
        try:
            request = mutate(request, target["in"], target["name"], value,
                             occurrence=target.get("occurrence", 0), json_path=target.get("json_path"))
        except (ValueError, UnicodeError) as exc:
            return {"blocked": True, "reason": str(exc)}
    return send(ctx.repo, ctx.ws, ctx.cfg, request.method, request.url, purpose=purpose,
                guard=guard, client=client, body=request.body, headers=list(request.headers))


def duplicate_query_param(request, name: str, value: str):
    """HPP: 保留原参数值, 追加一个同名参数 (payload 放在第二个)。

    编码与 `mutate`/`_pairs` 保持一致 (`quote(value, safe="")`, 空格用 %20) —— 用
    `urlencode` 会把空格变成 `+`, 而 `+` 只在表单解码里等于空格, URL query 里语义不一,
    服务端可能原样当成加号。
    """
    from dataclasses import replace
    from urllib.parse import quote
    p = urlparse(request.url)
    extra = f"{quote(name, safe='')}={quote(value, safe='')}"
    query = f"{p.query}&{extra}" if p.query else extra
    return replace(request, url=p._replace(query=query).geturl())


def iter_role_items(repo: StateRepo, role: str, task_id: str | None = None) -> list:
    linked = {r["item_id"] for r in repo.db.execute("SELECT item_id FROM task_plan_link WHERE task_id=?", (task_id,)).fetchall()} if task_id else set()
    items = [item for item in repo.list_plan_items() if item["id"] in linked] if linked else repo.list_plan_items(status="pending")
    return [item for item in items
            if CLASS_TO_ROLE.get(item["vuln_class"]) == role]


def finish_item(repo: StateRepo, item, status: str, note: str | None = None, *,
                applicability_evidence: list[str] | None = None) -> None:
    """收尾一个 plan 项。

    `inapplicable` 是**有证据的断言**, 不是免责声明: 必须提供适用性证据引用
    (traffic_id / 节点 id / 黑板 id 等)。没有证据就降级为 blocked —— 后者留给
    用户显式 waive, 而不是由 agent 自己声明"不适用"。
    """
    if status == "inapplicable" and repo.db.execute(
            "SELECT 1 FROM applicability WHERE item_id=?", (item["id"],)).fetchone() is None:
        if applicability_evidence:
            repo.record_applicability(item["id"],
                                      reason=(note or "").strip() or "不适用 (未给出原因)",
                                      evidence=list(applicability_evidence))
        else:
            status = "blocked"
    repo.update_plan_item(item["id"], status=status, note=note)
    if status in TERMINAL_ITEM_STATUS:
        repo.set_coverage(item["node_id"], status,
                          note or f"plan item {item['id']} -> {status}")


def exchange(label: str, res: dict) -> dict:
    return {
        "kind": "exchange", "label": label,
        "method": "probe", "url": res.get("url"),
        "status": res.get("status"), "elapsed_ms": res.get("elapsed_ms"),
        "evidence_dir": res.get("evidence_dir"),
    }


def submit_finding(repo: StateRepo, *, title: str, vuln_class: str, node_id: str,
                   role: str, exchanges: list[dict], comparison: dict,
                   detail: str = "", validation: dict | None = None) -> str:
    """证据门禁在这里执行: candidate 不足 2 组交换 + 1 组对比则拒绝立案,降级为黑板线索。

    `validation` 是给 verification 阶段复用的**结构化验证证据** (pairs/parameter/...)。
    它随发现一起落库, 这样"严格判定"不必依赖 agent 事后手工拼装, 也让 verification
    能对同一组条件做**独立重放后**再判定 (而不是重复断言已有结论)。
    """
    valid = [e for e in exchanges if e.get("kind") == "exchange" and e.get("evidence_dir")]
    if len(valid) < 2 or not comparison:
        repo.add_event("finding.rejected", {
            "title": title, "role": role, "node": node_id,
            "reason": f"证据不足: {len(valid)} exchanges + {1 if comparison else 0} comparison",
        })
        repo.add_blackboard("lead", f"[{role}] {title} — 证据不足未立案,待补证", author=role)
        return ""
    items = valid[:6] + [comparison]
    if validation:
        items.append({"kind": "validation", **validation})
    return repo.add_finding(
        title, vuln_class, severity=SEVERITY.get(vuln_class, "medium"),
        node_id=node_id, role=role,
        evidence=items,
        detail=detail,
    )


def strict_validation_of(repo: StateRepo, finding) -> dict | None:
    """取回发现携带的结构化验证证据 (无则 None)。"""
    for item in repo.finding_evidence(finding["id"]):
        if item.get("kind") == "validation":
            return item
    return None


def blocked_item(repo: StateRepo, item, ctx: RunContext, reason: str, target_desc: str) -> None:
    for tech in json.loads(item["depth_json"] or "[]") or ["probe"]:
        repo.record_ledger(item["node_id"], item["vuln_class"], tech, "blocked",
                           note=f"探测被拦截: {reason[:100]}")
    finish_item(repo, item, "blocked", f"探测被拦截: {reason[:100]} ({target_desc})")
    ctx.event("domain.blocked", {"item": item["id"], "reason": reason[:200]})


def make_guard(ctx: RunContext) -> ScopeGuard:
    return ScopeGuard(ctx.repo, ctx.cfg.runtime.dangerous_path_regex,
                       enforce=ctx.cfg.runtime.scope_enforce)


def make_client(cfg: RangersConfig) -> httpx.Client:
    return build_client(cfg)
