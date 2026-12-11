from __future__ import annotations

import json
import secrets

from rangers.core.requests import mutate
from rangers.core.scope import ScopeGuard
from rangers.core.state import new_id
from rangers.core.traffic import load_request, persist_exchange
from rangers.tools import sessions as sessions_mod


def _live_browser():
    from rangers.tools import browser_live
    if not browser_live.PLAYWRIGHT_OK:
        return None
    return browser_live.BROWSER


def _marker_payload(marker: str, via_url: str) -> str:
    """无害 marker payload: 图片 onerror 设置 window 全局 (不请求外部域)。"""
    return ('<img src="/rangers-verify-' + marker[:10] + '" '
            'onerror="window.__rangersMarker=\'' + marker + '\'">')


def verify_xss(repo, ws, cfg, finding_id: str, traffic_id: str, parameter: str, *,
               adapter=None) -> dict:
    """用真浏览器验证 XSS candidate (LiveBrowser 优先, MCP adapter 兜底)。

    支持: 任意 method / 命名会话 (登录态 cookie 同步) / form+json 参数;
    不再限制 匿名 GET。POST 类变异经 http 通道落证据后, 用浏览器加载落地页执行 marker。
    """
    finding = repo.get_finding(finding_id)
    if finding is None or finding["vuln_class"] != "xss":
        raise ValueError("An XSS candidate is required")
    request = load_request(repo, traffic_id)
    marker = "rangers_" + secrets.token_hex(16)
    payload = _marker_payload(marker, request.url)

    browser = None
    try:
        browser = _live_browser()
        if browser is not None:
            return _verify_via_live(browser, repo, ws, cfg, finding, finding_id,
                                    traffic_id, parameter, marker, payload, request)
        # 兜底: MCP adapter (仅能处理匿名 GET)
        if request.method != "GET" or request.session != "anonymous":
            return {"result": "blocked", "reason": "POST/named-session 验证需内嵌浏览器 (playwright)"}
        return _verify_via_mcp(repo, ws, cfg, finding_id, traffic_id, parameter,
                               marker, payload, request, adapter)
    finally:
        if browser is not None:
            try:
                browser.close("verify-" + finding_id)
            except Exception:
                pass


def _verify_via_live(browser, repo, ws, cfg, finding, finding_id, traffic_id,
                     parameter, marker, payload, request) -> dict:
    """LiveBrowser 验证: 同步会话 cookie → 发变异请求(任意 method) → 真浏览器加载并执行 marker。"""
    key = "verify-" + finding_id
    # 1) 同名会话 cookie 同步进浏览器 (登录态)
    session_name = request.session or "anonymous"
    if session_name != "anonymous":
        cookies, identity = sessions_mod.restore_cookies(repo, session_name)
        if cookies.jar:
            # 通过同源 seed 页注入 cookie: 先打开目标源一次
            run = repo.get_run()
            origin = _origin_of(run["target_url"] if run else None, request.url)
            try:
                browser.ensure_page(key, ws, capture=False, target_url=origin)
                browser.session_import(key, session_name)
            except Exception as exc:
                return {"result": "blocked", "reason": f"登录态同步失败: {exc}"}
    else:
        run = repo.get_run()
        origin = _origin_of(run["target_url"] if run else None, request.url)
        try:
            browser.ensure_page(key, ws, capture=False, target_url=origin)
        except Exception as exc:
            return {"result": "blocked", "reason": f"浏览器启动失败: {exc}"}

    # 2) 变异目标: GET/HEAD 由浏览器直接导航变异 URL (真执行 + 自动落 traffic);
    #    POST/form/json 经 http 通道落证据后用浏览器加载落地页。
    guard = ScopeGuard(repo, cfg.runtime.dangerous_path_regex,
                          enforce=cfg.runtime.scope_enforce)
    try:
        variant = mutate(request, _location_of(request), parameter, payload)
    except Exception as exc:
        return {"result": "blocked", "reason": f"变异失败: {exc}"}
    landing = variant.url
    evidence_traffic = None
    if request.method in ("GET", "HEAD"):
        try:
            nav = browser.navigate(key, variant.url)
            if nav.get("blocked"):
                return {"result": "blocked", "reason": nav["reason"]}
            evidence_traffic = _browser_captured_traffic(repo, browser, key, variant.url)
        except Exception as exc:
            return {"result": "blocked", "reason": f"浏览器导航失败: {exc}"}
    else:
        try:
            res = _send_variant(repo, ws, cfg, request, parameter, payload, guard)
        except Exception as exc:
            return {"result": "blocked", "reason": f"变异请求失败: {exc}"}
        if res.get("blocked") or res.get("error"):
            return {"result": "blocked", "reason": res.get("reason") or res.get("error")}
        landing = res.get("url") or variant.url
        evidence_traffic = res.get("traffic_id")
        try:
            browser.navigate(key, landing)
        except Exception as exc:
            return {"result": "blocked", "reason": f"浏览器加载落地页失败: {exc}"}
    # 3) 浏览器上下文执行 marker 校验
    try:
        raw = browser.evaluate_js(key, (
            "(() => JSON.stringify({marker: window.__rangersMarker ?? null, "
            "url: location.href, context: document.contentType}))()"))
    except Exception as exc:
        return {"result": "blocked", "reason": f"浏览器验证失败: {exc}"}
    try:
        value = json.loads(raw)
        if isinstance(value, str):
            value = json.loads(value)
    except (ValueError, TypeError):
        return {"result": "blocked", "reason": "浏览器需返回结构化执行凭据"}
    ok = (isinstance(value, dict) and value.get("marker") == marker
          and value.get("context") == "text/html")
    if not ok:
        return {"result": "blocked",
                "reason": "marker 未在预期的 HTML 上下文执行; 反射仅达 candidate 状态",
                "observe": value}
    identifier = new_id("browser-proof")
    directory = ws / "evidence" / "browser"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / (identifier + ".json")
    value["evidence_traffic"] = evidence_traffic
    path.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
    repo.db.execute("INSERT INTO browser_receipt VALUES (?,?,?,?,?,?)",
                    (identifier, finding_id, marker, landing, value["context"],
                     str(path.relative_to(ws))))
    repo.db.execute(
        "INSERT INTO verification_result (finding_id,technique,status,evidence_json,reason) "
        "VALUES (?,'browser-marker','confirmed',?,?)",
        (finding_id, json.dumps({"browser_receipt": identifier,
                                 "source_traffic": traffic_id,
                                 "variant_traffic": evidence_traffic}),
         "无害 marker 在真实浏览器 HTML 上下文执行 (任意 method/session)"))
    repo.db.commit()
    repo.update_finding(finding_id, status="confirmed")
    repo.db.execute("UPDATE finding_review SET review_required=0 WHERE finding_id=?", (finding_id,))
    repo.db.commit()
    repo.add_event("browser.xss-confirmed",
                   {"finding": finding_id, "receipt": identifier, "via": "live"})
    return {"status": "confirmed", "receipt": identifier}


def _send_variant(repo, ws, cfg, request, parameter: str, payload: str, guard) -> dict:
    """按参数位置变异请求并真实发送 (method 保真, session 保真), 返回含落地 url。

    浏览器验证通道直连目标 (不走观测代理), 与浏览器实际访问路径一致。
    """
    client = None
    try:
        import httpx
        client = httpx.Client(proxy=None, verify=cfg.runtime.verify_ssl, timeout=20.0,
                              follow_redirects=True,
                              headers={"user-agent": "rangers/0.1"})
        method = request.method or "GET"
        # 从请求结构推断参数位置 (query 优先, form/json 次之)
        lower_headers = {k.lower(): v for k, v in request.headers}
        ctype = lower_headers.get("content-type", "")
        location = "query"
        if request.body is not None and len(request.body) > 0:
            if "application/x-www-form-urlencoded" in ctype:
                location = "form"
            elif "application/json" in ctype:
                location = "json"
        variant = mutate(request, location, parameter, payload)
        # session cookie 直连注入
        from rangers.tools.sessions import restore_cookies
        try:
            cookies, identity = restore_cookies(repo, request.session)
            client.cookies = cookies
        except ValueError:
            pass
        resp = client.send(client.build_request(method.upper(), variant.url,
                                                content=variant.body,
                                                headers=list(variant.headers)))
        # 落库证据 (直连, 与浏览器一致)
        from rangers.core.requests import Request as _Req
        captured = _Req(method.upper(), str(resp.url), tuple(resp.headers.multi_items()),
                        resp.content, request.session, None)
        tid = persist_exchange(repo, ws, captured, status=resp.status_code,
                               response_headers=resp.headers.multi_items(),
                               response_body=resp.content, source="http", trusted=1,
                               elapsed_ms=0)
        return {"blocked": False, "status": resp.status_code, "url": str(resp.url),
                "text": resp.text[:400000], "traffic_id": tid,
                "evidence_dir": repo.db.execute(
                    "SELECT evidence_dir FROM traffic WHERE id=?", (tid,)).fetchone()["evidence_dir"]}
    except Exception as exc:
        return {"blocked": False, "error": str(exc), "url": request.url}
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def _verify_via_mcp(repo, ws, cfg, finding_id, traffic_id, parameter, marker, payload,
                    request, adapter=None) -> dict:
    """MCP adapter 兜底 (仅匿名 GET), 行为与原实现一致。"""
    from rangers.core.scope import ScopeGuard as _SG
    variant = mutate(request, "query", parameter, payload)
    decision = _SG(repo, cfg.runtime.dangerous_path_regex).check(
        "GET", variant.url, purpose="browser validation")
    if not decision.allowed:
        return {"result": "blocked", "reason": decision.reason}
    from rangers.tools.mcp_adapter import BrowserMcpAdapter
    browser = adapter or BrowserMcpAdapter(cfg)
    if not browser.available():
        return {"result": "blocked", "reason": "无可用浏览器执行能力; 反射保持 candidate"}
    try:
        browser.call("navigate", {"url": variant.url})
        raw = browser.call("evaluate", {"function": "() => JSON.stringify({marker: window.__rangersMarker ?? null, url: location.href, context: document.contentType})"})
        try:
            value = json.loads(raw)
            if isinstance(value, str):
                value = json.loads(value)
        except (ValueError, TypeError):
            return {"result": "blocked", "reason": "浏览器需返回结构化执行凭据"}
        if not isinstance(value, dict) or value.get("marker") != marker or value.get("context") != "text/html" or value.get("url") != variant.url:
            return {"result": "blocked", "reason": "专用 marker 未在预期 HTML 上下文执行"}
        identifier = new_id("browser-proof")
        directory = ws / "evidence" / "browser"
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / (identifier + ".json")
        path.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
        repo.db.execute("INSERT INTO browser_receipt VALUES (?,?,?,?,?,?)",
                        (identifier, finding_id, marker, variant.url, value["context"], str(path.relative_to(ws))))
        repo.db.execute("INSERT INTO verification_result (finding_id,technique,status,evidence_json,reason) VALUES (?,'browser-marker','confirmed',?,?)",
                        (finding_id, json.dumps({"browser_receipt": identifier, "source_traffic": traffic_id}), "无害 marker 在浏览器 HTML 上下文执行"))
        repo.db.commit()
        repo.update_finding(finding_id, status="confirmed")
        repo.db.execute("UPDATE finding_review SET review_required=0 WHERE finding_id=?", (finding_id,))
        repo.db.commit()
        repo.add_event("browser.xss-confirmed", {"finding": finding_id, "receipt": identifier, "via": "mcp"})
        return {"status": "confirmed", "receipt": identifier}
    except Exception as exc:
        return {"result": "blocked", "reason": str(exc)}
    finally:
        browser.close()


def _origin_of(target: str | None, fallback_url: str) -> str:
    from urllib.parse import urlparse
    for u in (target, fallback_url):
        if not u:
            continue
        try:
            p = urlparse(u)
            if p.scheme in ("http", "https") and p.hostname:
                port = p.port or (443 if p.scheme == "https" else 80)
                default = (p.scheme == "http" and port == 80) or (p.scheme == "https" and port == 443)
                host = (p.hostname or "").lower()
                return f"{p.scheme}://{host if default else host + ':' + str(port)}"
        except Exception:
            continue
    return "about:blank"


def _location_of(request) -> str:
    """从请求推断注入参数位置: query 优先, form/json 次之。"""
    lower_headers = {k.lower(): v for k, v in request.headers}
    ctype = lower_headers.get("content-type", "")
    if request.body is not None and len(request.body) > 0:
        if "application/x-www-form-urlencoded" in ctype:
            return "form"
        if "application/json" in ctype:
            return "json"
    return "query"


def _browser_captured_traffic(repo, browser, key: str, url: str) -> str | None:
    """浏览器导航变异 URL 后, 回查该 URL 最近一次落库 traffic (marker 证据)。"""
    import time
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        row = repo.db.execute(
            "SELECT id FROM traffic WHERE url=? AND status IS NOT NULL "
            "ORDER BY rowid DESC LIMIT 1", (url,)).fetchone()
        if row:
            return row["id"]
        time.sleep(0.2)
    return None
