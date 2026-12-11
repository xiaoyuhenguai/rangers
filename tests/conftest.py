import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import pytest

from rangers.core.state import StateRepo


class VulnAppHandler(BaseHTTPRequestHandler):
    """Minimal vulnerable app used as an e2e fixture target."""

    app_pages = {
        "/": (
            "<html><head><title>home</title></head><body>"
            "<a href='/search?q=1'>search</a> "
            "<a href='/about'>about</a> "
            "<a href='/admin'>admin</a> "
            "<a href='/download?file=report.pdf'>download</a> "
            "<form action='/login' method='POST'>"
            "<input name='username'><input name='password'></form>"
            "<form action='/order' method='POST'><input name='amount'></form>"
            "<script src='/static/app.js'></script>"
            "<!-- TODO: remove debug -->"
            "</body></html>"
        ),
        "/about": "<html><body>about page <a href='/'>home</a></body></html>",
        "/admin": "<html><body>admin console</body></html>",
        "/search": None,  # dynamic
        "/login": "logged in",
        "/user": None,    # dynamic, id param
        "/download": None,  # dynamic, file param (path traversal)
        "/order": None,   # dynamic POST, amount param
        "/static/app.js": (
            "var API_BASE = 'https://api.example.com/v2';"
            "fetch('/api/orders/list');"
            "var accessKey = 'AKID1234567890abcdef1234';"
            "el.innerHTML = location.hash;"
            "localStorage.setItem('auth_token', t);"
        ),
    }

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/robots.txt":
            body = "User-agent: *\nDisallow: /admin\nSitemap: http://127.0.0.1:{}/sitemap.xml\n".format(self.server.server_address[1])
            self._send(200, body, "text/plain")
        elif path == "/sitemap.xml":
            body = ('<?xml version="1.0"?><urlset>'
                    '<url><loc>http://127.0.0.1:{}/user?id=1</loc></url>'
                    '<url><loc>http://127.0.0.1:{}/about</loc></url>'
                    '</urlset>').format(self.server.server_address[1], self.server.server_address[1])
            self._send(200, body, "application/xml")
        elif path == "/search":
            q = qs.get("q", [""])[0]
            if "updatexml" in q or "SQL" in q.upper() and "syntax" in q:
                self._send(500, "You have an error in your SQL syntax", "text/html")
                return
            if "extractvalue" in q:
                self._send(500, "XPATH syntax error: '~ver'", "text/html")
                return
            if q and ("'" in q or '"' in q):
                self._send(500, "sqlite3.OperationalError: unrecognized token", "text/html")
                return
            if "SLEEP" in q.upper():
                import time
                time.sleep(1.5)
                self._send(200, f"results for {q}", "text/html")
                return
            if "<script>" in q or "onerror=" in q or "onload=" in q:
                self._send(200, f"<html><body>results for {q}</body></html>", "text/html")
                return
            self._send(200, f"<html><body>results for {q}</body></html>", "text/html")
        elif path == "/user":
            uid = qs.get("id", ["1"])[0]
            self._send(200, f"<html><body>user profile {uid}</body></html>", "text/html")
        elif path == "/download":
            fname = qs.get("file", [""])[0]
            if ".." in fname:
                self._send(200, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/bin/sh",
                           "text/plain")
            else:
                self._send(200, f"file content of {fname}", "application/octet-stream")
        elif path == "/static/app.js":
            self._send(200, self.app_pages[path], "application/javascript")
        elif path in self.app_pages and self.app_pages[path] is not None:
            self._send(200, self.app_pages[path], "text/html")
        else:
            self._send(404, "not found", "text/html")

    def do_POST(self):
        length = int(self.headers.get("content-length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        parsed = urlparse(self.path)
        if parsed.path == "/login":
            self._send(200, "welcome", "text/html")
        elif parsed.path == "/order":
            amount = parse_qs(raw).get("amount", ["0"])[0]
            try:
                total = int(amount) * 100
            except ValueError:
                total = 0
            self._send(200, f"order created: {amount}, total: {total}", "text/html")
        else:
            self._send(404, "not found", "text/html")

    def _send(self, status, body, ctype):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Server", "nginx/1.18.0")
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture(scope="session")
def target_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), VulnAppHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    yield f"http://127.0.0.1:{port}"
    server.shutdown()


@pytest.fixture(autouse=True)
def local_target_bypasses_environment_proxy(request, monkeypatch):
    if "target_server" in request.fixturenames:
        existing = os.environ.get("no_proxy", os.environ.get("NO_PROXY", ""))
        bypass = ",".join(filter(None, (existing, "127.0.0.1", "localhost")))
        monkeypatch.setenv("NO_PROXY", bypass)
        monkeypatch.setenv("no_proxy", bypass)


@pytest.fixture()
def repo(tmp_path):
    return StateRepo(tmp_path / "state.sqlite")


@pytest.fixture()
def workspace(tmp_path, repo):
    ws = tmp_path / "workspace" / "target"
    for sub in ("evidence", "reports", "traffic"):
        (ws / sub).mkdir(parents=True, exist_ok=True)
    return ws
