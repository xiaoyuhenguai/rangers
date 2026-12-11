"""browser_verify_live: XSS 验证走真浏览器 (LiveBrowser), 支持任意 method/session。"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from rangers.config import RangersConfig
from rangers.core.state import StateRepo
from rangers.tools.browser_live import PLAYWRIGHT_OK
from rangers.tools.browser_verify import verify_xss

pytestmark = pytest.mark.skipif(not PLAYWRIGHT_OK, reason="playwright 未安装")


@pytest.fixture(scope="module", autouse=True)
def _stop_browser_after_module():
    from rangers.tools.browser_live import BROWSER
    yield
    BROWSER.stop_all()


class _EchoHandler(BaseHTTPRequestHandler):
    """把 query 原样反射进 HTML body (无转义, 供 marker 真实执行)。"""
    def log_message(self, *args):
        pass

    def do_GET(self):
        q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
        body = f"<html><body>echo: {q}</body></html>".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture()
def echo_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _EchoHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def _seed_reflected_xss(repo, ws, target) -> str:
    """构造反射型 XSS candidate: baseline + probe 两笔直连流量 (不依赖 send/代理)。"""
    from rangers.core.requests import Request
    from rangers.core.traffic import persist_exchange
    base_tid = persist_exchange(repo, ws, Request("GET", f"{target}/search?q=hello"),
                                status=200, response_body=b"<html>ok</html>", source="http")
    probe_tid = persist_exchange(repo, ws, Request("GET", f"{target}/search?q=%3Cb%3Ex%3C%2Fb%3E"),
                                 status=200, response_body=b"<html>ok</html>", source="http")
    ev = [
        {"kind": "exchange", "label": "baseline", "url": f"{target}/search?q=hello",
         "status": 200, "evidence_dir": _evidence_dir(repo, base_tid)},
        {"kind": "exchange", "label": "probe-tag", "url": f"{target}/search?q=%3Cb%3Ex%3C%2Fb%3E",
         "status": 200, "evidence_dir": _evidence_dir(repo, probe_tid)},
        {"kind": "comparison", "baseline": {"status": 200},
         "probe": {"status": 200}, "verdict": "反射型 XSS 候选"},
    ]
    return repo.add_finding("reflected xss in q", "xss", node_id=None, evidence=ev,
                            status="candidate", role="injection-agent")


def _evidence_dir(repo, tid) -> str:
    row = repo.db.execute("SELECT evidence_dir FROM traffic WHERE id=?", (tid,)).fetchone()
    return row["evidence_dir"] if row else None


def test_live_browser_confirms_reflected_xss(tmp_path, echo_server):
    """LiveBrowser 真执行 marker → candidate 提升 confirmed (不再依赖 MCP adapter)。"""
    from rangers.tools.browser_live import BROWSER
    ws = tmp_path / "ws"
    for sub in ("evidence", "reports", "traffic"):
        (ws / sub).mkdir(parents=True, exist_ok=True)
    repo = StateRepo(ws / "pentest-state.sqlite")
    repo.create_run(echo_server)
    parsed = urlparse(echo_server)
    repo.add_scope_origin(parsed.scheme, parsed.hostname, parsed.port)
    try:
        fid = _seed_reflected_xss(repo, ws, echo_server)
        result = verify_xss(repo, ws, RangersConfig(), fid,
                            _probe_tid(repo), "q")
        assert result["status"] == "confirmed", result
        assert repo.get_finding(fid)["status"] == "confirmed"
        # 浏览器凭据留痕
        receipt = repo.db.execute(
            "SELECT * FROM browser_receipt ORDER BY rowid DESC LIMIT 1").fetchone()
        assert receipt is not None and receipt["finding_id"] == fid
        vr = repo.db.execute(
            "SELECT * FROM verification_result WHERE finding_id=? AND technique='browser-marker'",
            (fid,)).fetchone()
        assert vr is not None and vr["status"] == "confirmed"
    finally:
        repo.close()


def _probe_tid(repo) -> str:
    row = repo.db.execute(
        "SELECT traffic_id FROM request_snapshot ORDER BY rowid DESC LIMIT 1").fetchone()
    assert row
    return row["traffic_id"]
