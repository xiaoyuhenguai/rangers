"""Raw replay 命名会话: Cookie 注入、保真与不可用即阻塞 (C04/C05 边界)。"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from rangers.config import RangersConfig
from rangers.core.requests import Request
from rangers.core.state import StateRepo
from rangers.tools.raw_replay import replay
from rangers.tools.sessions import create_session, save_cookies


class CookieEchoHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = f"cookie:{self.headers.get('Cookie', '')}".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture()
def echo_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), CookieEchoHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    yield f"http://127.0.0.1:{port}"
    server.shutdown()


def _env(tmp_path, origin):
    ws = tmp_path / "ws"
    for sub in ("evidence", "reports", "traffic"):
        (ws / sub).mkdir(parents=True, exist_ok=True)
    repo = StateRepo(tmp_path / "state.sqlite")
    repo.create_run(origin)
    repo.add_scope_origin("http", "127.0.0.1", int(origin.rsplit(":", 1)[1]))
    return repo, ws, RangersConfig()


def _raw_get(origin: str) -> bytes:
    return (f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{origin.rsplit(':', 1)[1]}\r\n"
            "Connection: close\r\n\r\n").encode("latin-1")


def test_named_session_cookie_injected_into_raw_replay(tmp_path, echo_server):
    repo, ws, cfg = _env(tmp_path, echo_server)
    create_session(repo, "userA", identity="alice")
    cookies = httpx.Cookies()
    cookies.set("sid", "secret-a", domain="127.0.0.1", path="/")
    save_cookies(repo, "userA", cookies)
    request = Request("GET", echo_server + "/", session="userA")
    result = replay(repo, ws, cfg, request, raw=_raw_get(echo_server))
    assert result.get("blocked") is not True, result
    assert result["status"] == 200
    assert "sid=secret-a" in (result.get("text") or "")


def test_anonymous_raw_replay_carries_no_cookie(tmp_path, echo_server):
    repo, ws, cfg = _env(tmp_path, echo_server)
    result = replay(repo, ws, cfg, Request("GET", echo_server + "/"), raw=_raw_get(echo_server))
    assert result["status"] == 200
    assert "cookie:" in (result.get("text") or "")
    assert "sid=" not in (result.get("text") or "")


def test_raw_named_session_invalid_is_blocked(tmp_path, echo_server):
    repo, ws, cfg = _env(tmp_path, echo_server)
    request = Request("GET", echo_server + "/", session="ghost")
    result = replay(repo, ws, cfg, request, raw=_raw_get(echo_server))
    assert result.get("blocked") is True
    assert "unavailable" in result["reason"]


def test_raw_with_existing_cookie_never_overridden(tmp_path, echo_server):
    repo, ws, cfg = _env(tmp_path, echo_server)
    create_session(repo, "userB")
    cookies = httpx.Cookies()
    cookies.set("sid", "from-session", domain="127.0.0.1", path="/")
    save_cookies(repo, "userB", cookies)
    raw = _raw_get(echo_server).replace(b"\r\n\r\n", b"\r\nCookie: sid=from-wire\r\n\r\n", 1)
    request = Request("GET", echo_server + "/", session="userB")
    result = replay(repo, ws, cfg, request, raw=raw)
    assert result.get("blocked") is True
    assert "already carries" in result["reason"]


def test_raw_session_identity_kept_in_evidence(tmp_path, echo_server):
    import json as _json
    repo, ws, cfg = _env(tmp_path, echo_server)
    create_session(repo, "userA", identity="alice")
    cookies = httpx.Cookies()
    cookies.set("sid", "secret-a", domain="127.0.0.1", path="/")
    save_cookies(repo, "userA", cookies)
    result = replay(repo, ws, cfg, Request("GET", echo_server + "/", session="userA"), raw=_raw_get(echo_server))
    assert result.get("blocked") is not True
    row = repo.db.execute("SELECT request_json FROM request_snapshot WHERE traffic_id=?", (result["traffic_id"],)).fetchone()
    snap = _json.loads(row["request_json"])
    assert snap["session"] == "userA"
    assert snap["identity"] == "alice"
