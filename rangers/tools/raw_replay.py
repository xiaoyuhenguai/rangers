from __future__ import annotations

import http.client
import socket
import ssl
import time
from urllib.parse import urlsplit

from rangers.core.requests import Request, parse_raw, render_raw
from rangers.core.scope import ScopeGuard
from rangers.core.traffic import persist_exchange


class _CaptureFile:
    def __init__(self, stream, capture):
        self.stream, self.capture = stream, capture

    def read(self, *args):
        data = self.stream.read(*args)
        self.capture.extend(data)
        return data

    def readline(self, *args):
        data = self.stream.readline(*args)
        self.capture.extend(data)
        return data

    def __getattr__(self, name):
        return getattr(self.stream, name)


class _CaptureSocket:
    def __init__(self, sock):
        self.sock = sock
        self.capture = bytearray()

    def makefile(self, *args, **kwargs):
        return _CaptureFile(self.sock.makefile(*args, **kwargs), self.capture)


def replay(repo, ws, cfg, request: Request, *, raw: bytes | None = None, purpose="domain testing", guard=None):
    guard = guard or ScopeGuard(repo, cfg.runtime.dangerous_path_regex,
                                          enforce=cfg.runtime.scope_enforce)
    payload = raw if raw is not None else render_raw(request)
    parsed_request = parse_raw(payload, request.url)
    if parsed_request.method != request.method:
        return {"blocked": True, "reason": "Raw method differs from scoped request"}
    target = payload.splitlines()[0].split()[1].decode("latin-1")
    expected = urlsplit(request.url)
    expected_target = (expected.path or "/") + ("?" + expected.query if expected.query else "")
    if target not in (request.url, expected_target):
        return {"blocked": True, "reason": "Raw request target differs from scoped URL"}
    for key, value in parsed_request.headers:
        if key.lower() == "host" and value.lower() != expected.netloc.lower():
            return {"blocked": True, "reason": "Raw Host differs from scoped origin"}
    # 命名会话: 把会话 Cookie 注入原始报文 (仅当报文中没有 Cookie 头, 保留抓包原样优先)
    if request.session != "anonymous":
        from rangers.tools.sessions import restore_cookies
        try:
            cookies, identity = restore_cookies(repo, request.session)
        except ValueError as exc:
            return {"blocked": True, "reason": f"Raw named session unavailable: {exc}"}
        if parsed_request.header("cookie"):
            return {"blocked": True, "reason": "Raw request already carries a Cookie header; drop it to use named-session injection"}
        values = [(c.name, c.value) for c in cookies.jar]
        if values:
            cookie_line = "Cookie: " + "; ".join(f"{name}={value}" for name, value in values)
            if b"\r\n\r\n" in payload:
                payload = payload.replace(b"\r\n\r\n", ("\r\n" + cookie_line + "\r\n\r\n").encode("latin-1"), 1)
            elif b"\n\n" in payload:
                payload = payload.replace(b"\n\n", ("\n" + cookie_line + "\n\n").encode("latin-1"), 1)
            parsed_request = parse_raw(payload, request.url)
            parsed_request = Request(parsed_request.method, parsed_request.url, parsed_request.headers,
                                     parsed_request.body, request.session, identity, request.source_traffic)
    decision = guard.check(request.method, request.url, purpose=purpose)
    if not decision.allowed:
        return {"blocked": True, "reason": decision.reason}
    if cfg.proxy.target:
        return {"blocked": True, "reason": "Raw replay proxy adapter is unavailable"}
    origin = urlsplit(request.url)
    started = time.monotonic()
    try:
        with socket.create_connection((origin.hostname, origin.port or (443 if origin.scheme == "https" else 80)), timeout=15) as sock:
            if origin.scheme == "https":
                context = ssl.create_default_context() if cfg.runtime.verify_ssl else ssl._create_unverified_context()
                sock = context.wrap_socket(sock, server_hostname=origin.hostname)
            try:
                sock.sendall(payload)
                captured_socket = _CaptureSocket(sock)
                response = http.client.HTTPResponse(captured_socket)
                response.begin()
                body = response.read()
                headers = response.getheaders()
                status = response.status
            finally:
                sock.close()
    except (OSError, http.client.HTTPException) as exc:
        tid = persist_exchange(repo, ws, parsed_request, status=None, raw_request=payload, source="raw-replay")
        return {"error": str(exc), "traffic_id": tid, "result": "unknown"}
    elapsed = int((time.monotonic() - started) * 1000)
    tid = persist_exchange(repo, ws, parsed_request, status=status, response_headers=headers,
                           response_body=body, raw_request=payload, raw_response=bytes(captured_socket.capture), source="raw-replay", elapsed_ms=elapsed)
    repo.add_event("http.raw-replay", {"traffic": tid, "status": status})
    return {"traffic_id": tid, "status": status, "elapsed_ms": elapsed, "text": body[:2_000_000].decode("utf-8", "replace")}
