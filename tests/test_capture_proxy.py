"""抓包代理: 浏览器把 HTTP 代理指过来, 流量直接落进"流量"页。

只测真实转发+入库, 不测 HTTPS 解密 (这一版本来就不解密, 只留 CONNECT 元信息)。
"""
from __future__ import annotations

import http.client
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from rangers.core.paths import DB_NAME
from rangers.core.state import StateRepo


class _Target(BaseHTTPRequestHandler):
    def do_GET(self):                                   # noqa: N802
        body = ('{"ok": true, "path": "%s"}' % self.path).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


def _wait_row(repo, sql: str, params=(), timeout: float = 3.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        row = repo.db.execute(sql, params).fetchone()
        if row is not None:
            return row
        time.sleep(0.02)
    return None


def test_capture_proxy_records_plain_http(tmp_path):
    from rangers.tools.capture_proxy import CAPTURE

    ws = Path(tmp_path) / "ws"
    ws.mkdir()
    repo = StateRepo(ws / DB_NAME)

    target = ThreadingHTTPServer(("127.0.0.1", 0), _Target)
    threading.Thread(target=target.serve_forever, daemon=True).start()
    target_port = target.server_address[1]
    info = CAPTURE.start(ws, port=0)
    assert info["ok"], info
    proxy_port = info["port"]
    try:
        conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=10)
        conn.request("GET", f"http://127.0.0.1:{target_port}/hello?x=1",
                     headers={"Host": f"127.0.0.1:{target_port}"})
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        assert resp.status == 200 and b"/hello?x=1" in body

        row = _wait_row(repo, "SELECT * FROM traffic WHERE source='proxy'")
        assert row is not None, f"代理流量没有入库: {CAPTURE.status()}"
        assert row["method"] == "GET" and row["status"] == 200
        assert "/hello" in row["url"] and row["host"] == "127.0.0.1"
        snap = repo.db.execute("SELECT * FROM request_snapshot WHERE traffic_id=?",
                               (row["id"],)).fetchone()
        assert snap is not None and b"/hello?x=1" in bytes(snap["response_body"])
    finally:
        CAPTURE.stop()
        target.shutdown()
        target.server_close()
        repo.close()


def test_list_entries_searches_beyond_display_limit(repo):
    """列表只显示最近 N 条, 但搜索要能翻到 N 条以前的老流量。"""
    from rangers.desktop.http_api import list_entries

    for i in range(620):
        repo.record_traffic(method="GET", url=f"http://t/api/{i}", host="t",
                            path=f"/api/{i}", status=200, source="tool")
    repo.record_traffic(method="GET", url="http://t/needle/old", host="t",
                        path="/needle/old", status=200, source="tool")
    # 再造 600 条更新流量, 把 needle 挤出"最近 500 条"
    for i in range(600):
        repo.record_traffic(method="GET", url=f"http://t/new/{i}", host="t",
                            path=f"/new/{i}", status=200, source="tool")

    latest = list_entries(repo, limit=500)
    assert latest["count"] == 500
    assert all("needle" not in item["url"] for item in latest["items"])

    found = list_entries(repo, url="needle", limit=500)
    assert found["count"] == 1 and found["items"][0]["url"].endswith("/needle/old")
    assert found["filtered"] is True


def test_list_entries_text_search_decodes_request_body(repo, tmp_path):
    """请求正文在库里是 base64, 搜中文要解码后再匹配 —— 而且能翻到 500 条以前。"""
    from rangers.core.requests import Request
    from rangers.core.traffic import persist_exchange
    from rangers.desktop.http_api import list_entries

    ws = Path(tmp_path) / "ws-text"
    ws.mkdir()
    body = "旧工单编号 ZX-7788".encode("utf-8")
    persist_exchange(repo, ws, Request("POST", "http://t/old/submit", (("Host", "t"),), body),
                     status=200, response_body=b'{"ok": true}')
    for i in range(600):
        repo.record_traffic(method="GET", url=f"http://t/new/{i}", host="t",
                            path=f"/new/{i}", status=200, source="tool")

    assert all("ZX-7788" not in (i["url"] or "") for i in list_entries(repo, limit=500)["items"])
    hit = list_entries(repo, req="ZX-7788", limit=500)
    assert hit["count"] == 1
    assert hit["items"][0]["url"].endswith("/old/submit")
