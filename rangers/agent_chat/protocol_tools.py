from __future__ import annotations

import json

from langchain_core.tools import StructuredTool

from rangers.core.requests import Request, mutate
from rangers.core.traffic import load_request
from rangers.tools.comparison import compare
from rangers.tools.http_client import send
from rangers.tools.raw_replay import replay
from rangers.tools.request_flow import run_flow
from rangers.tools.sessions import create_session, set_validity


def make_protocol_tools(repo, ws, cfg):
    def request_read(traffic_id: str) -> dict:
        """Read the complete structured request for a traffic ID."""
        return load_request(repo, traffic_id).as_dict()

    def request_mutate(traffic_id: str, location: str, name: str, value: str,
                       occurrence: int = 0, json_path: list | None = None) -> dict:
        """Prepare a single-variable mutation while preserving all other fields."""
        return mutate(load_request(repo, traffic_id), location, name, value, occurrence=occurrence, json_path=json_path).as_dict()

    def request_replay(request: dict, raw_channel: bool = False,
                       session: str | None = None) -> dict:
        """Replay a structured request through scope checks and evidence capture.

        `session` 可以覆盖原请求的会话 —— 把早先"贴 Cookie 发出去"的流量重新挂到
        具名会话上, 新流量就会带上 request.identity (IDOR/越权验证需要它)。
        """
        original = Request.from_dict(request)
        if original.body is None:
            return {"blocked": True, "reason": "Original body missing"}
        if raw_channel:
            return replay(repo, ws, cfg, original)
        return send(repo, ws, cfg, original.method, original.url, body=original.body,
                    headers=list(original.headers), session=session or original.session,
                    purpose="domain testing")

    def response_compare(baseline: str, probe: str, ignore_json_paths: list[str] = [],
                         ignore_headers: list[str] = [], body_filters: list[str] = []) -> dict:
        """Compare immutable responses with explicit dynamic-field filter rules."""
        return compare(repo, baseline, probe, ignore_json_paths=ignore_json_paths, ignore_headers=ignore_headers, body_filters=body_filters)

    def session_create(name: str, identity: str | None = None, cookies: str = "") -> dict:
        """Create (or update) an isolated named HTTP session linked to an identity.

        `identity` 会写进此后用该会话发出的每条请求 (request.identity) —— IDOR/越权
        验证判"这个请求是谁发的"靠它。`cookies` 用来接管已有登录态:
        把浏览器/登录响应里的 Cookie 头整段贴进来 ("a=1; b=2"), 之后
        http_request(session=name) 自动带上, 不必再跑一遍登录流程。
        """
        from rangers.tools.sessions import restore_cookies
        info = create_session(repo, name, identity, cookie_header=cookies)
        jar, saved_identity = restore_cookies(repo, name)
        return {"ok": True, "name": name, "identity": saved_identity,
                "cookies": len(list(jar.jar)), "skipped": info["skipped"],
                "warning": info["warning"]}

    def session_check(name: str, url: str, expected_status: int, expected_text: str) -> dict:
        """Check a named session against an explicit authenticated response marker."""
        result = send(repo, ws, cfg, "GET", url, session=name)
        if result.get("blocked") or result.get("error"):
            return result
        text = result.get("text") or ""
        marker_seen = bool(expected_text) and expected_text in text
        valid = result["status"] == expected_status and marker_seen
        # 失败时说清是哪一条不满足: 状态码不对? 还是 200 但标记不在?
        # 不给这两个数, agent 只能猜"会话失效"并反复重建会话。
        detail = ("status and marker both matched" if valid else
                  f"expected status {expected_status}, got {result['status']}; "
                  f"expected text {expected_text!r} "
                  f"{'present' if marker_seen else 'not found'}")
        set_validity(repo, name, valid, f"Validity check traffic {result['traffic_id']}: {detail}")
        return {"valid": valid, "traffic_id": result["traffic_id"],
                "status": result["status"], "detail": detail,
                "excerpt": text[:200]}

    def request_flow(flow_id: str, steps: list[dict]) -> dict:
        """Run or resume an ordered request flow with JSON-pointer extraction."""
        return run_flow(repo, ws, cfg, flow_id, steps)

    def finding_validate(finding_id: str, technique: str, evidence: dict) -> dict:
        """Submit structured class-specific verification evidence; gates decide status.

        idor/auth 两种常见形状:
        - `object-access`: 两个**不同身份**读同一个对象 (需 session_create 建两个具名会话);
        - `tenant-isolation`: **同一个身份**只改租户/组织参数就读到别家数据。
          evidence 最少: pairs(>=2 组) + parameter/location/control_value/probe_value
          + identity_traffic + resource_pointer；租户归属直接给 `owner_value`(=control_value)
          最稳, owner_pointer/identity_pointer 是可选的读值方式 (写错不影响判定)。
        """
        from rangers.core import chain
        from rangers.core.validation import evaluate

        result = evaluate(repo, finding_id, technique, evidence)
        # 确认不是终点: 给下一跳建议 (不做强推, 但必须让它看见)
        if str(result.get("status") or "") == "confirmed":
            finding = repo.get_finding(finding_id)
            steps = chain.hints_for(finding["vuln_class"] if finding else "")
            if steps:
                result["next_steps"] = steps
                repo.add_event("finding.chain", {"finding": finding_id,
                                                 "class": finding["vuln_class"] if finding else "",
                                                 "steps": len(steps)})
        return result

    def browser_verify_xss(finding_id: str, traffic_id: str, parameter: str) -> dict:
        """Verify XSS using a fresh harmless browser execution marker in the original query parameter."""
        from rangers.tools.browser_verify import verify_xss
        return verify_xss(repo, ws, cfg, finding_id, traffic_id, parameter)

    def passive_scan(limit: int = 300, traffic_id: str | None = None) -> dict:
        """Scan already-captured traffic with passive rules (no new requests); read per-traffic notes."""
        from rangers.core import passive
        if traffic_id:
            return {"traffic": traffic_id, "hits": passive.hits_for(repo, traffic_id)}
        return passive.scan_all(repo, limit=limit)

    def session_logout_check(session: str, logout_url: str, verify_url: str,
                             expect_marker: str | None = None, method: str = "GET") -> dict:
        """Replay an authenticated request with the old cookie after logout (CWE-613)."""
        from rangers.tools.sessions import check_logout
        return check_logout(repo, ws, cfg, session=session, logout_url=logout_url,
                            verify_url=verify_url, expect_marker=expect_marker,
                            method=method)

    return [StructuredTool.from_function(fn) for fn in (
        request_read, request_mutate, request_replay, response_compare,
        session_create, session_check, request_flow, finding_validate, browser_verify_xss,
        passive_scan, session_logout_check)]
