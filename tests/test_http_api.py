"""HTTP 历史列表/详情/筛选 + 重发器 raw 保真发送 (模块级)。"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from rangers.config import RangersConfig
from rangers.core.requests import Request
from rangers.core.state import StateRepo
from rangers.core.traffic import persist_exchange
from rangers.desktop import http_api


class EchoHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _reply(self):
        length = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(length) if length else b""
        echo = (f"echo method={self.command} path={self.path} xa={self.headers.get('X-A')} "
                f"body={body.decode('utf-8', 'replace')}").encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("X-Echo", "1")
        self.send_header("Content-Length", str(len(echo)))
        self.end_headers()
        self.wfile.write(echo)

    do_GET = _reply
    do_POST = _reply


def _lab():
    server = ThreadingHTTPServer(("127.0.0.1", 0), EchoHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    return server, f"http://127.0.0.1:{port}"


def _env(tmp_path):
    ws = tmp_path / "ws"
    for sub in ("evidence", "reports", "traffic"):
        (ws / sub).mkdir(parents=True, exist_ok=True)
    repo = StateRepo(ws / "pentest-state.sqlite")
    return repo, ws


def test_list_entries_and_filters(tmp_path):
    repo, ws = _env(tmp_path)
    ids = []
    for url in ("http://t/a?q=one", "http://t/b?q=two"):
        ids.append(persist_exchange(repo, ws, Request("GET", url), status=200,
                                    response_body=b"hello body abc"))
    data = http_api.list_entries(repo)
    assert {i["tid"] for i in data["items"]} == set(ids)
    assert http_api.list_entries(repo, url="a?q=one")["count"] == 1
    assert http_api.list_entries(repo, method="GET")["count"] == 2
    assert http_api.list_entries(repo, status="200")["count"] == 2
    # 请求原文与响应原文过滤
    assert http_api.list_entries(repo, req="q=one")["count"] == 1
    assert http_api.list_entries(repo, resp="hello body")["count"] == 2
    assert http_api.list_entries(repo, resp="nope")["count"] == 0
    repo.close()


def test_entry_detail_raw_text_and_hex(tmp_path):
    repo, ws = _env(tmp_path)
    body = b"reply \x00\xff binary"
    tid = persist_exchange(repo, ws, Request("POST", "http://t/p", body=b"ab"), status=201,
                           response_headers=[("X-H", "1")], response_body=body)
    detail = http_api.entry_detail(ws, tid)
    assert detail is not None
    assert detail["req_raw"].startswith("POST /p HTTP/1.1")
    assert "Host: t" in detail["req_raw"]
    assert detail["resp_raw"].startswith("HTTP/1.1 201")
    assert "X-H: 1" in detail["resp_raw"]
    assert detail["resp_b64"]
    assert detail["resp_len"] == len(detail["resp_raw"].encode("latin-1"))
    # 二进制正文 → 解码视图给 b64 提示而非乱码硬解
    assert "base64" in detail["resp_encoding"]
    assert "二进制正文" in detail["resp_view"]
    repo.close()


def test_entry_detail_decodes_gzip_and_charset(tmp_path):
    """乱码修复: 压缩/非 UTF-8 响应在解码视图可读。"""
    import gzip
    repo, ws = _env(tmp_path)

    # gzip 压缩 (http_client 落库 raw=iter_raw 压缩字节)
    html = "<html><body><h1>你好世界 gzip</h1></body></html>".encode("utf-8")
    gz = gzip.compress(html)
    head = ("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
            "Content-Encoding: gzip\r\n\r\n").encode("latin-1")
    tid = persist_exchange(repo, ws, Request("GET", "http://t/gz"), status=200,
                           response_headers=[("Content-Type", "text/html; charset=utf-8"),
                                             ("Content-Encoding", "gzip")],
                           response_body=html, raw_response=head + gz)
    detail = http_api.entry_detail(ws, tid)
    assert "你好世界" in detail["resp_view"], "gzip 应在解码视图可读"
    assert detail["resp_encoding"] == "utf-8"

    # gb2312 旧站 (无压缩但非 utf-8)
    gb_html = "<html><body>中文GBK页面</body></html>".encode("gb18030")
    head2 = ("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=gb2312\r\n\r\n").encode("latin-1")
    tid2 = persist_exchange(repo, ws, Request("GET", "http://t/gb"), status=200,
                            response_headers=[("Content-Type", "text/html; charset=gb2312")],
                            response_body=gb_html, raw_response=head2 + gb_html)
    d2 = http_api.entry_detail(ws, tid2)
    assert "中文GBK页面" in d2["resp_view"], "gb2312 应按 charset 解码"
    assert d2["resp_encoding"] in ("gb18030", "gb2312")

    # raw 视图保留原样 (重发器/取证用), 解码视图干净
    assert "Content-Encoding: gzip" in detail["resp_raw"]
    repo.close()


def test_send_raw_repeater_success_and_blocked(tmp_path):
    server, origin = _lab()
    try:
        port = int(origin.rsplit(":", 1)[1])
        repo, ws = _env(tmp_path)
        repo.add_scope_origin("http", "127.0.0.1", port)
        repo.grant_approval("P2", "domain testing", uses=5)
        cfg = RangersConfig()

        raw = (f"POST /echo?q=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
               "X-A: first\r\nX-A: second\r\nContent-Length: 3\r\n\r\nabc").encode("latin-1")
        res = http_api.send_raw(repo, ws, cfg, raw.decode("latin-1"))
        assert res.get("blocked") is not True, res
        assert res["status"] == 200
        assert "echo method=POST" in res["text"]
        # 已作为新 traffic 落盘 → 出现在历史
        assert http_api.list_entries(repo, req="X-A: second")["count"] == 1

        # 越界 Host → blocked (默认通道仍守 scope)
        bad = ("GET / HTTP/1.1\r\nHost: other.example\r\n\r\n").encode("latin-1")
        res2 = http_api.send_raw(repo, ws, cfg, bad.decode("latin-1"))
        assert res2.get("blocked") is True

        # force=True (重发器手动调试): 不经 scope 直发 — 未登记 scope 也能成功打本地回显
        server2, origin2 = _lab()
        try:
            port2 = int(origin2.rsplit(":", 1)[1])
            raw2 = (f"GET /ping HTTP/1.1\r\nHost: 127.0.0.1:{port2}\r\n\r\n").encode("latin-1")
            res3 = http_api.send_raw(repo, ws, cfg, raw2.decode("latin-1"), force=True)
            assert res3.get("blocked") is not True, res3
            assert res3["status"] == 200
        finally:
            server2.shutdown()
    finally:
        server.shutdown()


def test_repeater_tabs_roundtrip(tmp_path):
    repo, ws = _env(tmp_path)
    tabs = [{"id": "r1", "name": "GET /x", "raw": "GET /x HTTP/1.1\r\nHost: a\r\n\r\n"}]
    http_api.save_tabs(ws, tabs)
    loaded = http_api.load_tabs(ws)
    assert len(loaded) == 1 and loaded[0]["id"] == "r1"
    assert loaded[0]["raw"] == tabs[0]["raw"]
    repo.close()
