"""chat 模式工具层: 把 Rangers 全部能力包装成 LangChain tools。

纪律锁设计 — LLM 是大脑, 手脚全是工具, 工具内部强制:
- 每个出网请求走 ScopeGuard (scope/危险路径/风险审批), LLM 无法绕过
- 请求自动落 evidence + traffic, 证据纪律不因对话模式放松
- 主动扫描 (dirsearch/nmap) 缺审批时返回结构化提示, agent 转告用户去授权
- agent 没有任何授权 (grant) / 改 scope / 删数据的工具 — 那是人的事

工具返回完整 JSON; 执行层先持久化, 再向模型提供可分页读取的预览。
"""
from __future__ import annotations

import functools
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from langchain_core.tools import StructuredTool
from pydantic import BaseModel, ConfigDict, Field

from rangers.config import RangersConfig
from rangers.core.evidence import finding_evidence_from_traffic
from rangers.core.scope import ScopeGuard
from rangers.core.state import StateRepo
from rangers.tools import crawler as crawler_mod
from rangers.tools import fingerprint as fingerprint_mod
from rangers.tools import jsanalyze as js_mod
from rangers.tools import payloadgen
from rangers.tools import subdomains as subdomains_mod
from rangers.tools import websearch as websearch_mod
from rangers.tools.cve import CveDb, find_vulnify_db
from rangers.tools.http_client import send

BODY_PREVIEW = 1500

VULN_CLASSES = ("sqli", "xss", "lfi", "upload", "auth", "idor", "business-logic",
                "file-download", "ssrf", "hardcoded-credential", "cve-exploit",
                "information-disclosure")


def _cap(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, default=str)


def _guard(fn):
    """工具异常护栏: 内部错误返回结构化 JSON 给 LLM, 不炸 ReAct 图。

    必须用 functools.wraps 保留 __wrapped__/签名: LangChain
    StructuredTool.from_function 靠它推断参数 schema; 否则 wrapper(*args,**kwargs)
    会让无显式 args_schema 的工具(如 plan_add)对模型暴露成"任意参",
    模型只能乱传 {kwargs}/{args}/{node/class}, 触发 unexpected keyword argument。
    """
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except Exception as exc:
            return _cap({"error": f"{type(exc).__name__}: {exc}",
                         "hint": "工具内部错误已拦截 — 换参数重试或改用其他方式完成该步骤"})
    return wrapper


def _attrs(node) -> dict:
    try:
        return json.loads(node["attrs_json"] or "{}")
    except (json.JSONDecodeError, TypeError):
        return {}


class _HttpRequest(BaseModel):
    method: str = Field(description="HTTP 方法: GET/POST/PUT/DELETE/HEAD/OPTIONS")
    url: str = Field(description="完整 URL, 必须在工作区 scope 内")
    body: str | None = Field(default=None, description="请求体 (POST/PUT 的表单/JSON 内容)")
    headers_json: str | None = Field(default=None, description='额外请求头 JSON, 如 {"Authorization": "Bearer x"}')
    purpose: str = Field(default="chat probe", description="请求目的, 会记录在证据里")
    session: str | None = Field(
        default=None,
        description="具名会话 (session_create 建的 name)。用它会自动带上该会话的 Cookie, "
                    "并把 identity 写进证据 —— IDOR/越权验证必须这样发请求")


class _HttpBatchItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    method: str = Field(description="仅允许 GET 或 HEAD")
    url: str = Field(description="工作区 scope 内的完整 URL; 每项 URL 必须不同")
    purpose: str = Field(default="independent read batch", description="请求目的")


class _HttpBatch(BaseModel):
    requests: list[_HttpBatchItem] = Field(min_length=2, max_length=20,
                                            description="2 到 20 个相互独立的只读请求")


class _LedgerItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: str = Field(description="攻击面节点 id")
    vuln_class: str = Field(description="漏洞类, 如 sqli/xss/idor/auth")
    technique: str = Field(description="技术名, 必须是该类阶梯里的 (quote/boolean/... )")
    result: str = Field(description="positive/negative/suspected/inapplicable/error")
    note: str | None = Field(default=None, description="判定说明 (error/inapplicable 必填)")
    traffic_id: str | None = Field(default=None, description="positive/suspected 必填")
    scope: str = Field(default="local", description="local 逐端点 / wide 全 origin")


class _LedgerBatch(BaseModel):
    entries: list[_LedgerItem] = Field(min_length=1, max_length=40,
                                       description="1 到 40 条台账")


class _PlanCloseBatch(BaseModel):
    item_ids: list[str] = Field(min_length=1, max_length=40, description="计划项 id 列表")
    status: str = Field(default="tested", description="只允许 tested")


class _Crawl(BaseModel):
    start_url: str = Field(description="起始 URL (scope 内)")
    max_pages: int = Field(default=20, ge=1, le=50)
    max_depth: int = Field(default=2, ge=1, le=4)


class _CveProduct(BaseModel):
    product: str = Field(description="产品/组件名, 如 nginx, thinkphp")
    version: str | None = Field(default=None, description="版本号, 如 1.18.0")


class _CveText(BaseModel):
    query: str = Field(description="关键词, 如 'fastjson rce'")
    limit: int = Field(default=10, ge=1, le=30)


class _WebSearch(BaseModel):
    query: str = Field(description="检索关键词")
    provider: str | None = Field(default=None, description="指定源: bing/baidu/github, 缺省按链尝试")


class _PocSearch(BaseModel):
    cve_id: str = Field(description="CVE 编号, 如 CVE-2021-44228")


class _Subdomains(BaseModel):
    domain: str = Field(description="根域名, 如 example.com")


class _Nmap(BaseModel):
    host: str = Field(description="目标主机 (IP 或域名)")
    ports: str = Field(default="F", description="端口规格, F=常见千端口")


class _Dirsearch(BaseModel):
    url: str = Field(description="扫描起始 URL")
    extensions: str = Field(default="php,html,js,json,txt")


class _Payloads(BaseModel):
    vuln_class: str = Field(description=f"漏洞类: {', '.join(VULN_CLASSES)}")
    param_value: str = Field(default="1", description="参数当前值 (生成变体用)")
    oast_url: str = Field(default="", description="带外回调地址: 生成 ssrf 等带 {oast} 占位符的阶梯时, 先 oast_create 取地址再传入")


class _RecordFinding(BaseModel):
    title: str = Field(description="发现标题, 如 '/search q 参数 SQL 注入'")
    vuln_class: str = Field(description=f"漏洞类: {', '.join(VULN_CLASSES)}")
    severity: str = Field(description="严重度: critical/high/medium/low")
    traffic_ids: list[str] = Field(description="至少两个不同的真实 traffic id，按基线、变异请求顺序传入；必须有完整请求响应证据")
    evidence_summary: str = Field(description="证据说明: 变异前后差异、判定依据")
    node_id: str | None = Field(default=None, description="攻击面节点 id (可选, list_surface 可查)")
    detail: str | None = Field(default=None, description="复现步骤详述 (可选)")
    probe_label: str = Field(default="probe", description="变异标签，重放判定使用：如 error:payload、time:payload 或 amount=-1")


class _RecordLedger(BaseModel):
    node_id: str = Field(description="攻击面节点 id")
    vuln_class: str = Field(description="漏洞类")
    technique: str = Field(description="测试技术, 如 quote/boolean/error/time/traversal/unauth")
    result: str = Field(description="结果: positive (阳性) / negative / suspected / inapplicable / error (请求失败，不能记阴性)")
    note: str | None = Field(default=None, description="备注 (inapplicable 时必填原因)")
    traffic_id: str | None = Field(default=None,
                                   description="本次结论依据的 http_request 返回的 traffic_id (positive/suspected 必填,否则门禁判 pending)")
    scope: str = Field(default="local",
                       description="local=逐端点记账(默认); wide=整个 deployment 属性(JWT/TLS/安全头/CORS)按 origin 只测一次, 其他端点不再重复")


class _ReadReport(BaseModel):
    name: str = Field(description="报告名: recon-summary / butian-submission / attack-plan / recon / mobile / miniapp / sweep")
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=3000, ge=1, le=4000)
    query: str = Field(default="", max_length=200)


class _ShellRun(BaseModel):
    command: str = Field(
        description="要执行的本机命令 (Windows 用 cmd 语法, 其他平台用 sh 语法)。用于被集成的"
                    "外部工具 (ffuf/nmap/sqlmap/git/findstr 等)、文件处理、环境探查。")
    cwd: str = Field("", description="工作目录 (默认=当前工作区; 指向外部工具目录时显式给)")
    timeout_s: int = Field(120, description="超时秒数 (到点强杀进程树)")


class _RunScript(BaseModel):
    code: str = Field(
        description="完整 Python3 源码。只能读写本工作区 tmp/scripts 目录及其输出;"
                    "用于现有工具覆盖不到的即兴逻辑/批量处理/复现辅助")
    title: str = Field("辅助脚本", description="一句话说明脚本用途 (便于审批)")
    reason: str = Field("", description="为什么要写这个脚本 / 想验证什么 (意图自述)")
    mode: str = Field("full", description=(
        "full=返回 stdout/stderr; batch=多步批处理, 只有 emit() 的内容回上下文, "
        "脚本里可用 http()/save()/emit() (推荐: 一次跑完 N 个请求只回摘要)"))


class _BrowseNav(BaseModel):
    url: str = Field(description="要打开/跳转的 URL (须在授权 scope 内)")


class _BrowseClick(BaseModel):
    target: int = Field(description="browse_snapshot 返回的可点目标序号 (从 0 开始)")


class _BrowseFill(BaseModel):
    index: int = Field(description="browse_snapshot 返回的表单控件序号 (从 0 开始)")
    text: str = Field(description="填入的内容")


class _BrowseText(BaseModel):
    text: str = Field(description="向页面(焦点)键入的文本")


class _BrowseKey(BaseModel):
    key: str = Field(description="按键名: Enter/Tab/Escape/ArrowDown/Backspace/...")


class _BrowseGo(BaseModel):
    kind: str = Field(description="back | forward | refresh")


class _BrowseWalk(BaseModel):
    max_pages: int = Field(12, description="最多打开页数 (默认 12, 防跑飞)")


class _SolveCaptcha(BaseModel):
    image_path: str = Field(description="验证码图片路径 (workspace 内相对路径或绝对路径)")


def make_tools(repo: StateRepo, ws: Path, cfg: RangersConfig) -> list[StructuredTool]:
    from rangers.agent_chat.file_tools import make_file_tools
    """工厂: 绑定 workspace 资源, 产出全部 chat 工具。"""
    guard = ScopeGuard(repo, cfg.runtime.dangerous_path_regex,
                    enforce=cfg.runtime.scope_enforce)

    # ---- 出网/采集 ----

    def http_request(method: str, url: str, body: str | None = None,
                     headers_json: str | None = None, purpose: str = "chat probe",
                     session: str | None = None) -> str:
        headers: dict[str, str] | None = None
        if headers_json:
            try:
                headers = json.loads(headers_json)
            except json.JSONDecodeError:
                return _cap({"error": "headers_json 不是合法 JSON"})
        if session and session != "anonymous":
            # 具名会话不存在时明确报错, 别默默退回匿名 (那样 identity 又丢了,
            # 验证器只会回一句 "Owner identity is not established")。
            exists = repo.db.execute("SELECT 1 FROM http_session WHERE name=?", (session,)).fetchone()
            if exists is None:
                return _cap({"error": f"会话 {session} 不存在 — 先 session_create(name, identity, cookies=...)"})
        res = send(repo, ws, cfg, method, url, purpose=purpose, guard=guard,
                   body=body, headers=headers, session=session or "anonymous")
        if res.get("blocked"):
            return _cap({"blocked": True, "reason": res["reason"],
                         "hint": "scope 外或危险路径; 需要授权时让用户执行 rangers approvals grant"})
        if res.get("error"):
            return _cap({"error": res["error"], "url": url})
        out = {
            "status": res["status"], "reason": res["reason"], "url": res["url"],
            "traffic_id": res.get("traffic_id"),
            "evidence_dir": res.get("evidence_dir"),
            "elapsed_ms": res.get("elapsed_ms"),
            "headers": dict(list(res["headers"].items())[:20]),
            "body": (res["text"] or "")[:BODY_PREVIEW],
        }
        return _cap(out)

    def http_batch(requests: list[_HttpBatchItem]) -> str:
        items = [{"method": item.method.upper(), "url": item.url, "purpose": item.purpose}
                 for item in requests]
        if not 2 <= len(items) <= 20:
            return _cap({"error": "http_batch 接受 2 到 20 个请求; 更多请分批或用 run_script"})
        if any(item["method"] not in {"GET", "HEAD"} for item in items):
            return _cap({"error": "http_batch 仅允许 GET/HEAD; 写请求请逐项调用 http_request"})
        if len({item["url"] for item in items}) != len(items):
            return _cap({"error": "http_batch 不接受重复 URL"})

        def run(item):
            try:
                result = json.loads(http_request(**item))
                if isinstance(result, dict):
                    body = result.get("body")
                    if isinstance(body, str) and len(body) > 400:
                        result["body"] = body[:400]
                        result["body_truncated"] = True
                    # 2xx 不回头部 (省上下文); 异常响应才回头部, 便于看 WAF/错误类型
                    if int(result.get("status") or 0) < 400:
                        result.pop("headers", None)
                    elif isinstance(result.get("headers"), dict):
                        result["headers"] = {
                            str(key)[:60]: str(value)[:120]
                            for key, value in list(result["headers"].items())[:6]
                        }
                return result
            except Exception as exc:
                return {"url": item["url"], "error": f"{type(exc).__name__}: {exc}"}

        with ThreadPoolExecutor(max_workers=min(6, len(items))) as pool:
            results = list(pool.map(run, items))
        by_status: dict[str, int] = {}
        for item_result in results:
            key = str(item_result.get("status") or item_result.get("error") or "err")[:3]
            by_status[key] = by_status.get(key, 0) + 1
        return _cap({"count": len(results), "by_status": by_status, "results": results})

    def crawl_site(start_url: str, max_pages: int = 20, max_depth: int = 2) -> str:
        result = crawler_mod.crawl(repo, ws, cfg, start_url, max_pages=max_pages,
                                   max_depth=max_depth, guard=guard)
        return _cap({
            "visited": result.visited, "new_nodes": result.new_nodes,
            "forms": result.forms, "blocked": result.blocked,
            "blocked_urls": result.blocked_urls[:5], "errors": result.errors,
            "total_traffic": repo.count_traffic(),
        })

    def web_search(query: str, provider: str | None = None) -> str:
        # search() 返回 (provider_used, results) 二元组, 不能把整个返回值当列表
        provider_used, results = websearch_mod.search(
            query, providers=[provider] if provider else None, proxy=cfg.proxy.outbound)
        if results:
            websearch_mod.record_search(ws, query, provider_used, results)
        return _cap([{"title": r.title, "url": r.url, "snippet": r.snippet[:200]}
                     for r in results[:10]])

    def search_poc(cve_id: str) -> str:
        provider, results = websearch_mod.search_poc(cve_id, proxy=cfg.proxy.outbound)
        return _cap({"cve_id": cve_id, "provider": provider,
                     "results": [{"title": r.title, "url": r.url} for r in results[:10]]})

    def subdomains(domain: str) -> str:
        subs = subdomains_mod.collect(domain, proxy=cfg.proxy.outbound)
        return _cap({"domain": domain, "count": len(subs),
                     "hosts": [{"host": s.host, "source": s.source} for s in subs[:40]]})

    # ---- 分析 ----

    def fingerprint_scan() -> str:
        techs = fingerprint_mod.analyze(repo, ws)
        return _cap({"count": len(techs),
                     "technologies": [{"name": t.name, "version": t.version} for t in techs]})

    def js_analyze() -> str:
        from rangers.core import secret_actions

        chase_stats = js_mod.chase(repo, ws, cfg, max_files=20, guard=guard)
        result = js_mod.analyze_workspace(repo, ws, max_files=40)
        leads = secret_actions.record(repo, result["secrets"], source="js_analyze")
        return _cap({"chased": chase_stats["fetched"], "files": result["files"],
                     "secrets": result["secrets"], "api_paths": result["api_paths"],
                     "dom_sinks": result["sinks"], "secret_leads": leads,
                     "hint": "路由/密钥已写入攻击面; 密钥已生成待验证线索 — "
                             "用 secret_leads 看要做什么, 验完 secret_lead_close 记证据"})

    def js_audit(max_files: int = 10, budget_chunks: int = 12) -> str:
        """对已落盘的前端 bundle 做 AI 审计 (产物是带行号的假设, 不是漏洞)。"""
        from rangers.tools import js_audit as js_audit_mod

        stats = js_audit_mod.audit_workspace(
            repo, ws, cfg, max_files=max(1, min(40, int(max_files))),
            budget_chunks=max(1, min(60, int(budget_chunks))))
        return _cap({**stats,
                     "hint": "这些是假设: 用 js_hypotheses 看全部, 再按 evidence 指向的行去"
                             "代码里确认, 能落到接口/参数的转成 plan_item 验证"})

    def js_audit_skip(file: str, reason: str) -> str:
        """这个 bundle 不值得审 (要写理由) — 跳过也是审计结论。"""
        from rangers.tools import js_audit as js_audit_mod

        return _cap(js_audit_mod.skip_file(repo, ws, file, reason))

    def js_hypotheses(status: str = "hypothesis", limit: int = 30) -> str:
        """查看 JS 审计产出的假设 (按严重度排序, 带文件/行号)。"""
        from rangers.tools import js_audit as js_audit_mod

        items = js_audit_mod.list_findings(repo, status=status,
                                           limit=max(1, min(80, int(limit))))
        return _cap({"count": len(items), "items": items})

    def cve_lookup(product: str, version: str | None = None) -> str:
        db = CveDb()   # 本地快照优先, 无则联网 (CIRCL/NVD) + 本地缓存
        try:
            hits = db.analyze_product(product, version, limit=15)
            mode = getattr(db, "mode", "online")
        finally:
            db.close()
        return _cap({"product": product, "version": version, "count": len(hits),
                     "backend": mode,
                     "hits": [{"cve_id": h.cve_id, "severity": h.severity, "score": h.score,
                               "public_poc": h.public_poc, "summary": (h.summary or "")[:150]}
                              for h in hits]})

    def cve_text_search(query: str, limit: int = 10) -> str:
        db = CveDb()
        try:
            hits = db.search_text(query, limit=limit)
            mode = getattr(db, "mode", "online")
        finally:
            db.close()
        return _cap({"query": query, "count": len(hits), "backend": mode,
                     "hits": [{"cve_id": h.cve_id, "severity": h.severity,
                               "summary": (h.summary or "")[:150]} for h in hits]})

    def generate_payloads(vuln_class: str, param_value: str = "1", oast_url: str = "") -> str:
        items = payloadgen.generate(vuln_class, param_value, oast_url=oast_url or None)
        if not items:
            return _cap({"error": f"无 {vuln_class} 阶梯"})
        from rangers.core import detections as detections_mod

        verdicts = detections_mod.verdict_map(vuln_class)
        contract = detections_mod.evidence_contract(vuln_class)
        unresolved = sorted({p.technique for p in items if p.unresolved})
        out: dict = {
            "hint": "按阶梯顺序逐个测试, 引号/布尔/错误/时间/绕过都要走到才算测完",
            "payloads": [{"technique": p.technique, "payload": p.payload}
                         | ({"verdict": verdicts[p.technique]} if p.technique in verdicts else {})
                         | ({"unresolved": True} if p.unresolved else {})
                         for p in items],
        }
        if verdicts:
            out["verdict_map"] = verdicts
        if contract:
            out["evidence_contract"] = contract
        if unresolved:
            out["oast_required"] = (f"{unresolved} 需要带外回调: 先 oast_create 取回调地址, "
                                    f"再用 oast_url 重新生成")
        return _cap(out)

    # ---- 主动扫描 (审批锁) ----

    def nmap_scan(host: str, ports: str = "F") -> str:
        from rangers.tools.ext import nmap as nmap_mod

        try:
            result = nmap_mod.scan_ports(repo, cfg, host, ports=ports)
        except Exception as exc:  # ApprovalRequired / 未配置
            return _cap({"blocked": True, "reason": str(exc),
                         "hint": "让用户执行: rangers approvals grant <ws> P4 --purpose 'port scan'"})
        return _cap(result)

    def dirsearch_scan(url: str, extensions: str = "php,html,js,json,txt") -> str:
        from rangers.tools.ext import dirsearch as dirsearch_mod

        try:
            result = dirsearch_mod.discover(repo, ws, cfg, url, extensions=extensions)
        except Exception as exc:
            return _cap({"blocked": True, "reason": str(exc),
                         "hint": "让用户执行: rangers approvals grant <ws> P3 --purpose 'content discovery'"})
        if result.get("ok"):
            return _cap(result)
        return _cap(result)

    def solve_captcha(image_path: str) -> str:
        from rangers.tools.ext import ddddocr as ddddocr_mod

        path = Path(image_path)
        if not path.is_absolute():
            path = ws / image_path
        if not path.is_file():
            return _cap({"error": f"图片不存在: {image_path}"})
        text = ddddocr_mod.solve(cfg, path)
        return _cap({"text": text or "", "note": "空结果表示识别失败, 需人工"})

    # ---- 状态读写 (纪律入口) ----

    def workspace_status() -> str:
        run = repo.get_run()
        tasks = repo.list_tasks()
        by_status: dict[str, int] = {}
        for t in tasks:
            by_status[t["status"]] = by_status.get(t["status"], 0) + 1
        findings = repo.list_findings()
        return _cap({
            "target": run["target_url"] if run else None,
            "traffic_total": repo.count_traffic(),
            "traffic_trusted": repo.count_traffic(trusted=True),
            "tasks": by_status,
            "findings": [{"id": f["id"], "title": f["title"], "class": f["vuln_class"],
                          "severity": f["severity"], "status": f["status"]} for f in findings],
            "coverage": repo.coverage_summary(),
            "attack_paths": len(repo.list_attack_paths()),
        })

    def list_surface(kind: str = "route") -> str:
        """route / parameter / technology / file-surface"""
        nodes = repo.list_surface_nodes(kind=kind)
        out = []
        for n in nodes[:60]:
            attrs = _attrs(n)
            out.append({"id": n["id"], "method": n["method"], "url": n["url"], **{
                k: v for k, v in attrs.items() if k in ("path", "name", "in", "form", "version")}})
        return _cap({"kind": kind, "count": len(nodes), "nodes": out})

    def list_approvals() -> str:
        rows = repo.list_approvals()
        return _cap({"note": "agent 无权授权; 用户通过 CLI/console 授权",
                     "approvals": [{"id": a["id"], "risk": a["risk"], "purpose": a["purpose"],
                                    "uses": f'{a["uses_used"]}/{a["uses_granted"]}',
                                    "status": a["status"], "expires": a["expires_at"]}
                                   for a in rows]})

    def record_finding(title: str, vuln_class: str, severity: str,
                       traffic_ids: list[str], evidence_summary: str,
                       node_id: str | None = None, detail: str | None = None,
                       probe_label: str = "probe") -> str:
        if vuln_class not in VULN_CLASSES:
            return _cap({"error": f"vuln_class 必须是: {', '.join(VULN_CLASSES)}"})
        if severity not in ("critical", "high", "medium", "low"):
            return _cap({"error": "severity 必须是 critical/high/medium/low"})
        try:
            evidence = finding_evidence_from_traffic(
                repo, ws, traffic_ids, evidence_summary, probe_label=probe_label)
        except ValueError as exc:
            return _cap({"error": str(exc),
                         "hint": "先保存基线和变异请求的完整证据，再按顺序提供 traffic_ids"})
        fid = repo.add_finding(title, vuln_class, severity=severity, node_id=node_id,
                               evidence=evidence,
                               detail=detail, status="candidate", role="chat-agent")
        repo.add_event("chat.finding", {"id": fid, "title": title, "class": vuln_class})
        return _cap({"ok": True, "finding_id": fid,
                     "note": "已记录为 candidate; 独立重放确认后才会进入报告"})

    def record_ledger(node_id: str, vuln_class: str, technique: str, result: str,
                      note: str | None = None, traffic_id: str | None = None,
                      scope: str = "local") -> str:
        if result not in ("positive", "negative", "suspected", "inapplicable", "error"):
            return _cap({"error": "result 必须是 positive/negative/suspected/inapplicable/error"})
        if result in ("error", "inapplicable") and not (note or "").strip():
            return _cap({"error": f"{result} 必须提供 note 说明原因"})
        if scope not in ("local", "wide"):
            return _cap({"error": "scope 必须是 local (逐端点) 或 wide (整个 origin 只测一次)"})
        if repo.get_surface_node(node_id) is None:
            return _cap({"error": f"节点 {node_id} 不存在, 用 list_surface 查"})
        # positive/suspected 必须绑定真实请求证据 (http_request 返回的 traffic_id)
        if result in ("positive", "suspected") and not traffic_id:
            return _cap({"error": "positive/suspected 必须带 traffic_id — "
                                  "即 http_request 返回的证据 id; 无证据不能声称发现"})
        if traffic_id:
            ok = repo.db.execute("SELECT 1 FROM traffic WHERE id=?", (traffic_id,)).fetchone()
            if ok is None:
                return _cap({"error": f"traffic_id {traffic_id} 不存在 — 用 http_request 的返回值"})
        repo.record_ledger(node_id, vuln_class, technique, result, note=note,
                           traffic_id=traffic_id, scope=scope)
        return _cap({"ok": True, "scope": scope,
                     "note": "wide 台账对整个 origin 生效, 其他端点无需重复测该属性"
                     if scope == "wide" else "local 台账仅对该 node×class 生效"})

    def plan_close_batch(item_ids: list[str], status: str = "tested") -> str:
        """一次把多条计划项置为终态 (最多 40 项; 只允许 tested)。"""
        if not 1 <= len(item_ids) <= 40:
            return _cap({"error": "plan_close_batch 接受 1 到 40 项"})
        if status != "tested":
            return _cap({"error": "批量只允许 tested; 不适用/豁免走专门入口"})
        from rangers.core import planning

        closed, still_open = 0, []
        for item_id in item_ids:
            out = planning.update_plan(repo, item_id, status)
            if out.get("ok") and out.get("item_status") in ("tested", "done"):
                closed += 1
            else:
                still_open.append({"item": item_id, "reason": out.get("reason")
                                   or out.get("error")})
        return _cap({"ok": True, "closed": closed, "still_open": still_open[:10]})

    def record_ledger_batch(entries: list[_LedgerItem]) -> str:
        """一次记多条台账 (逐条走同一套校验; 最多 40 条)。"""
        if not 1 <= len(entries) <= 40:
            return _cap({"error": "record_ledger_batch 接受 1 到 40 条"})
        added, errors = 0, []
        for entry in entries:
            payload = entry.model_dump(exclude_none=True)
            raw = record_ledger(**payload)
            parsed = json.loads(raw)
            if parsed.get("ok"):
                added += 1
            else:
                errors.append({"node": entry.node_id, "technique": entry.technique,
                               "error": parsed.get("error")})
        return _cap({"ok": not errors, "added": added, "errors": errors[:10]})

    def read_report(name: str, offset: int = 0, limit: int = 3000, query: str = "") -> str:
        allowed = {
            "recon-summary": ws / "reports" / "recon-summary.md",
            "butian-submission": ws / "reports" / "butian-submission.md",
            "attack-plan": ws / "reports" / "attack-plan.md",
            **{name: ws / "reports" / f"{name}-report.md"
               for name in ("recon", "mobile", "miniapp", "sweep")},
        }
        path = allowed.get(name)
        if path is None or not path.exists():
            return _cap({"error": f"报告不存在: {name}",
                         "available": [k for k, v in allowed.items() if v.exists()]})
        content = path.read_text(encoding="utf-8")
        start = min(offset, len(content))
        if query:
            import re
            match = re.search(re.escape(query), content[offset:], re.IGNORECASE)
            start = offset + match.start() if match else -1
        end = min(len(content), start + limit) if start >= 0 else offset
        return json.dumps({"name": name, "offset": max(start, 0), "total_characters": len(content),
                           "content": content[start:end] if start >= 0 else "",
                           "matched": start >= 0 if query else None,
                           "truncated": end < len(content) if start >= 0 else False,
                           "next_offset": end if start >= 0 and end < len(content) else None}, ensure_ascii=False)

    def _browse_ready():
        from rangers.tools import browser_live as bl
        if not bl.PLAYWRIGHT_OK:
            return None, "playwright 未安装 — 无法使用内嵌浏览器 (pip install playwright)"
        try:
            bl.BROWSER.ensure_page(str(ws), ws, capture=True)
        except Exception as exc:
            return None, f"浏览器启动失败: {exc}"
        return bl, None

    def browse_navigate(url: str) -> str:
        bl, err = _browse_ready()
        if err:
            return _cap({"error": err})
        return _cap(bl.BROWSER.navigate(str(ws), url))

    def browse_snapshot() -> str:
        bl, err = _browse_ready()
        if err:
            return _cap({"error": err})
        snap = bl.BROWSER.snapshot(str(ws))
        return _cap({
            "url": snap["url"], "title": snap["title"],
            "hint": "targets=可点目标序号(用 browse_click 点); forms=表单输入序号(用 browse_fill 填)",
            "targets": [{**t, "i": i} for i, t in enumerate(snap["targets"])],
            "forms": [{**f, "i": i} for i, f in enumerate(snap["forms"])],
            "text": snap["text"][:6000],
        })

    def browse_click(target: int) -> str:
        bl, err = _browse_ready()
        if err:
            return _cap({"error": err})
        r = bl.BROWSER.click_target(str(ws), target)
        return _cap(r if "error" not in r else {"error": r["error"]})

    def browse_fill(index: int, text: str) -> str:
        bl, err = _browse_ready()
        if err:
            return _cap({"error": err})
        try:
            r = bl.BROWSER.action(str(ws), "fill", index=index, text=text)
            if r.get("error"):
                return _cap({"error": r["error"]})
            return _cap({"ok": True, "filled": index,
                         "hint": "填好了 — 下一步 browse_click 提交按钮 或 browse_key(Enter)",
                         **({"triggered": r["triggered"]} if r.get("triggered") else {})})
        except Exception as exc:
            return _cap({"error": str(exc)})

    def browse_type(text: str) -> str:
        bl, err = _browse_ready()
        if err:
            return _cap({"error": err})
        r = bl.BROWSER.action(str(ws), "type", text=text)
        if r.get("error"):
            return _cap({"error": r["error"]})
        return _cap({"ok": True,
                     **({"triggered": r["triggered"]} if r.get("triggered") else {})})

    def browse_key(key: str) -> str:
        bl, err = _browse_ready()
        if err:
            return _cap({"error": err})
        r = bl.BROWSER.action(str(ws), "key", key=key)
        if r.get("error"):
            return _cap({"error": r["error"]})
        return _cap({"ok": True, "key": key,
                     **({"triggered": r["triggered"]} if r.get("triggered") else {})})

    def browse_go(kind: str = "refresh") -> str:
        bl, err = _browse_ready()
        if err:
            return _cap({"error": err})
        kind = kind if kind in ("back", "forward", "refresh") else "refresh"
        r = bl.BROWSER.action(str(ws), kind)
        if r.get("error"):
            return _cap({"error": r["error"]})
        return _cap({"ok": True, "action": kind,
                     **({"triggered": r["triggered"]} if r.get("triggered") else {})})

    def browse_walk(max_pages: int = 12) -> str:
        """确定性同源走查: 从当前页 BFS 打开所有站内链接, 每页触发的请求自动登记攻击面。

        AI 主动点击会漏页面时用它兜底 (上游平台 discoverWithBrowser 思路); 返回 visited 页面清单。
        """
        bl, err = _browse_ready()
        if err:
            return _cap({"error": err})
        try:
            r = bl.BROWSER.walk(str(ws), max_pages=max(1, min(40, int(max_pages))))
        except Exception as exc:
            return _cap({"error": f"走查失败: {exc}"})
        return _cap(r)

    def exec_script(code: str, title: str = "辅助脚本", reason: str = "",
                    mode: str = "full") -> str:
        """mode="batch": 多步操作写进一个脚本, 只有 emit() 的内容回上下文 (省 token)。

        批量模式提供三个助手: http(method,url,headers,body) 带范围校验、
        save(name,content) 落盘只回路径、emit(...) 汇报要点。
        """
        from rangers.tools import script_run as sr

        perm = sr.get_permission(ws)
        if perm == "full":
            if str(mode) == "batch":
                from urllib.parse import urlsplit
                run_row = repo.get_run()
                run = dict(run_row) if run_row is not None else {}
                host = urlsplit(str(run.get("target_url") or "")).hostname or ""
                result = sr.run_batch(ws, code, scope_hosts=[host] if host else [])
                repo.add_event("script.batch", {"code": result.get("code"),
                                                "summary_len": len(result.get("summary") or ""),
                                                "artifacts": len(result.get("artifacts") or [])})
                return _cap({"mode": "batch", **result})
            result = sr.run_script(ws, code)
            repo.add_event("script.executed", {
                "mode": mode, "code": result.get("code"),
                "error": result.get("error"), "ok": result.get("ok"),
                "stdout_len": len(result.get("stdout", "")),
                "stderr_len": len(result.get("stderr", ""))})
            return _cap({
                "mode": mode, "ok": result.get("ok"), "code": result.get("code"),
                "error": result.get("error"),
                "duration_ms": result.get("duration_ms"),
                "stdout": (result.get("stdout") or "")[:4000],
                "stderr": (result.get("stderr") or "")[:2000]})
        pending = sr.create_pending(ws, code, title, reason)
        repo.add_event("script.pending", {"id": pending["id"], "title": pending["title"]})
        return _cap({
            "status": "awaiting_approval", "approval_id": pending["id"],
            "title": pending["title"], "script_path": pending["script_path"],
            "hint": "脚本已存盘待审批 — 用对话中的【批准/拒绝】卡片决定; 批准后才执行"})

    def shell_run(command: str, cwd: str = "", timeout_s: int = 120) -> str:
        """执行本机命令 (受权限开关约束; 普通权限下只生成待批卡片)。"""
        from rangers.tools import script_run as sr
        from rangers.tools import shell as shell_mod

        perm = sr.get_permission(ws)
        if perm != "full":
            pending = sr.create_pending(
                ws, command, title=f"命令: {command[:40]}",
                reason="Agent 请求执行本机命令 (当前为普通权限, 需人工批准)",
                kind="shell", command=command)
            repo.add_event("shell.pending", {"id": pending["id"], "command": command[:300]})
            return _cap({
                "status": "awaiting_approval", "approval_id": pending["id"],
                "hint": "命令待批准 — 界面上会出现【批准执行】卡片; 批准后才运行。"
                        "想让它直接跑, 把输入框右上角权限切成 full"})
        result = shell_mod.run_shell(ws, command, timeout=timeout_s, cwd=(cwd or None))
        repo.add_event("shell.executed", {
            "command": command[:500], "cwd": result.get("cwd"), "code": result.get("code"),
            "ok": result.get("ok"), "error": result.get("error"),
            "stdout_len": len(result.get("stdout") or ""),
            "stderr_len": len(result.get("stderr") or "")})
        return _cap({
            "ok": result.get("ok"), "code": result.get("code"), "cwd": result.get("cwd"),
            "duration_ms": result.get("duration_ms"), "error": result.get("error"),
            "stdout": (result.get("stdout") or "")[:6000],
            "stderr": (result.get("stderr") or "")[:2000]})

    def mk(fn, name: str, description: str, schema=None) -> StructuredTool:
        return StructuredTool.from_function(_guard(fn), name=name,
                                            description=description,
                                            args_schema=schema)

    from rangers.agent_chat.protocol_tools import make_protocol_tools
    from rangers.agent_chat.research_tools import make_research_tools
    return [
        # 出网/采集
        mk(http_request, "http_request",
           "发送 HTTP 请求 (核心工具): 自动 scope 校验/落证据/记流量。返回状态码/响应头/正文预览/traffic_id。所有测试请求都走这里。session=具名会话名(带登录态, 并把 identity 记进证据; 越权验证必须用)",
           _HttpRequest),
        mk(http_batch, "http_batch",
           "并发发送 2-4 个相互独立的只读 GET/HEAD 请求; 仅适合已知 URL 的基线/页面检查。每项仍独立执行 scope 校验并记录 traffic/evidence。禁止写请求、重复 URL 或依赖前一响应才能构造的请求。",
           _HttpBatch),
        mk(crawl_site, "crawl_site",
           "原生 HTTP 爬虫: 有界 BFS 抓取同源页面, 自动登记路由/参数/表单到攻击面", _Crawl),
        mk(web_search, "web_search",
           "联网检索 (bing→baidu→github 链), 用于查 PoC/技术资料/组件漏洞情报", _WebSearch),
        mk(search_poc, "search_poc", "按 CVE 编号检索公开 PoC", _PocSearch),
        mk(subdomains, "subdomains",
           "被动子域名收集 (CT 日志/DNS), 不发主动探测", _Subdomains),
        # 分析
        mk(fingerprint_scan, "fingerprint_scan",
           "对已采集流量做技术指纹识别 (双源规则, ~1万技术)"),
        mk(js_analyze, "js_analyze",
           "抓取并分析 JS 文件: 提取 API 路由/硬编码密钥/DOM sink"),
        mk(js_audit, "js_audit",
           "对已落盘的前端 bundle 做 AI 审计: 机械筛块 (密钥/sink/postMessage/权限字段) 后"
           "逐块判定, 产出带文件行号的假设 (不是漏洞)。同一文件只审一次"),
        mk(js_audit_skip, "js_audit_skip",
           "判定某个 JS bundle 不值得审 (vendor/压缩工具链/无业务逻辑), 必须写一句理由; "
           "跳过后不再提示, 也留审计记录"),
        mk(js_hypotheses, "js_hypotheses",
           "查看 JS 审计产出的假设, 按严重度排序, 带 evidence 行号; 可据此决定去哪验证"),
        mk(cve_lookup, "cve_lookup",
           "按产品名+版本查 CVE 情报 (联网 CIRCL + NVD, 带本地缓存), 返回 CVSS/公开 PoC 标记", _CveProduct),
        mk(cve_text_search, "cve_text_search", "按关键词全文检索 CVE 情报 (联网 + 缓存)", _CveText),
        mk(generate_payloads, "generate_payloads",
           "生成某漏洞类的注入测试阶梯 payload (引号/布尔/错误/时间/绕过)", _Payloads),
        # 主动扫描 (审批锁)
        mk(nmap_scan, "nmap_scan", "端口扫描 (需 P4 审批, 用户授权后才可用)", _Nmap),
        mk(dirsearch_scan, "dirsearch_scan",
           "目录/路径扫描 (需 P3 审批, 命中自动回灌攻击面)", _Dirsearch),
        mk(solve_captcha, "solve_captcha", "ddddocr 识别验证码图片", _SolveCaptcha),
        # 状态
        mk(workspace_status, "workspace_status",
           "工作区概览: 流量/发现/任务/coverage/攻击链"),
        mk(list_surface, "list_surface",
           "列出攻击面节点: kind=route/parameter/technology/file-surface"),
        mk(list_approvals, "list_approvals",
           "查看当前审批 (agent 无权授权, 缺审批时让用户去 CLI/console 授权)"),
        mk(record_finding, "record_finding",
           "记录漏洞发现 (强制证据: 必须传 traffic_ids)", _RecordFinding),
        mk(record_ledger_batch, "record_ledger_batch",
           "一次记多条台账 (1-40 条), 逐条走同一套校验; 批量探针后用它收尾", _LedgerBatch),
        mk(plan_close_batch, "plan_close_batch",
           "一次把多条计划项置为 tested (1-40 项); 不适用/豁免仍走专门入口", _PlanCloseBatch),
        mk(record_ledger, "record_ledger",
           "记录测试技术结果到台账 (覆盖完整性靠它)", _RecordLedger),
        mk(read_report, "read_report",
           "分页读取报告: recon-summary/butian-submission/attack-plan/recon/mobile/miniapp/sweep。"
           "offset/limit 为字符位置/页长，query 搜索关键词，使用 next_offset 继续读取。", _ReadReport),
        # 即兴脚本 (受控): 普通权限需人工批准, full access 直接执行
        mk(exec_script, "run_script",
           "起草并执行辅助 Python 脚本 (仅限本工作区 tmp/scripts)。mode='batch' 时多步操作"
           "写进一个脚本, 只有 emit() 的内容回上下文 (中间结果用 save() 落盘、只回路径), "
           "脚本内可用带范围校验的 http(method,url,headers,body); 普通权限下需你批准后执行",
           _RunScript),
        mk(shell_run, "shell_run",
           "执行本机命令行 (外部工具 ffuf/nmap/sqlmap/git、文件处理、环境探查等); "
           "默认在工作区执行, 超时强杀; 普通权限下需人工批准后才运行", _ShellRun),
        # 内嵌浏览器 (AI 操作, 与 🖥 浏览器同画面; 动作即点即见, 导航限 scope)
        # 交互走查闭环: snapshot 拿目标 → 动作 → 动作返回 triggered=本次触发的请求清单(已自动登记攻击面)
        mk(browse_navigate, "browse_navigate",
           "内嵌浏览器打开/跳转 URL (限授权 scope)。JS 渲染/登录态页面用它。返回带 triggered=本次导航触发的请求清单", _BrowseNav),   # noqa: E501
        mk(browse_snapshot, "browse_snapshot",
           "读当前浏览器页面: 标题/URL/可读文本/可点目标序号/表单控件序号"),
        mk(browse_click, "browse_click",
           "点击 browse_snapshot 返回的可点目标序号 (按钮/链接等)。返回带 triggered=本次点击触发的请求清单", _BrowseClick),   # noqa: E501
        mk(browse_fill, "browse_fill",
           "向 browse_snapshot 返回的表单控件序号填入文本 (输入后通常 browse_click 提交按钮)", _BrowseFill),
        mk(browse_type, "browse_type",
           "向当前焦点键入文本 (需先点中目标; 收尾用 browse_key Enter 提交)", _BrowseText),
        mk(browse_key, "browse_key",
           "发送键盘按键 Enter/Tab/Escape/ArrowDown 等 (Enter 常用来提交表单)", _BrowseKey),
        mk(browse_go, "browse_go",
           "浏览器后退/前进/刷新 (kind: back|forward|refresh)", _BrowseGo),
        mk(browse_walk, "browse_walk",
           "确定性同源走查 (BFS 自动打开站内链接, 每页触发请求自动登记攻击面; 交互点不到的漏页用它兜底)", _BrowseWalk),   # noqa: E501
    ] + make_protocol_tools(repo, ws, cfg) + make_research_tools(repo, ws, cfg) \
        + make_file_tools(ws)
