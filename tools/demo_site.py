"""Rangers 演示站 — 桥模式浏览器走查的本地多功能目标。

用法: .venv\\Scripts\\python.exe tools/demo_site.py [--port 18999]
界面含: 首页导航 / 登录(表单) / 列表+分页 / 详情(id 参数) / 搜索(q 参数) /
设置(几个开关按钮会触发 fetch API) —— 给 AI browse_* 走查 + 你开真窗口围观。

仅限本地演示用途; 绝不用于未授权目标。
"""
from __future__ import annotations

import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

LAYOUT = """
<!doctype html><html lang="zh"><head><meta charset="utf-8"><title>{title}</title>
<style>
 body{{font-family:system-ui;margin:24px;max-width:760px}}
 nav a{{margin-right:12px}} table{{border-collapse:collapse}}
 td,th{{border:1px solid #ccc;padding:4px 10px}} input,button{{padding:5px 8px}}
 .flash{{color:#167A3C}} .warn{{color:#B3560A}}
</style></head><body>
<nav>
 <a href="/">🏠 首页</a><a href="/login">🔑 登录</a><a href="/items?page=1">📦 列表</a>
 <a href="/search?q=ping">🔎 搜索</a><a href="/settings">⚙️ 设置</a>
</nav>
<hr>
{body}
</body></html>"""


def html(title: str, body: str) -> str:
    return LAYOUT.format(title=title, body=body)


class DemoHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body, ctype="text/html; charset=utf-8", status=200):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/api/items":
            return self._send(json.dumps({"items": [{"id": i, "name": f"商品{i}"}
                                                  for i in range(1, 6)]}),
                              "application/json")
        if path == "/api/search":
            return self._send(json.dumps({"q": qs.get("q", [""])[0],
                                          "hits": 3}), "application/json")
        if path == "/api/toggle":
            return self._send(json.dumps({"ok": True}), "application/json")

        if path == "/":
            body = "<h2>演示站首页</h2><p class='flash'>授权演示目标 — 用于 AI 浏览器走查。</p>"
            body += "<p>上方导航进入各功能: 登录 / 列表分页 / 搜索 / 设置。</p>"
            return self._send(html("首页", body))
        if path == "/login":
            body = ("<h2>登录</h2><form method='post' action='/login'>"
                    "<p>用户名 <input name='username' value='admin'></p>"
                    "<p>密码 <input name='password' type='password' value='123456'></p>"
                    "<button>登录</button></form>"
                    "<p class='warn'>演示凭据 admin/123456 (仅本地演示)</p>")
            return self._send(html("登录", body))
        if path == "/items":
            page = int(qs.get("page", ["1"])[0])
            rows = "".join(f"<tr><td>{i}</td><td><a href='/item?id={i}'>查看详情</a></td></tr>"
                           for i in range((page - 1) * 3 + 1, page * 3 + 1))
            nav = ("<a href='/items?page=1'>1</a> <a href='/items?page=2'>2</a> "
                   "<a href='/items?page=3'>3</a>")
            body = (f"<h2>商品列表 · 第 {page} 页</h2><table><tr><th>id</th><th></th></tr>"
                    f"{rows}</table><p>{nav}</p>")
            return self._send(html("列表", body))
        if path == "/item":
            iid = qs.get("id", ["1"])[0]
            body = f"<h2>详情 {iid}</h2><p>这是 id={iid} 的详情页。</p><a href='/items?page=1'>返回</a>"
            return self._send(html("详情", body))
        if path == "/search":
            q = qs.get("q", [""])[0]
            body = (f"<h2>搜索</h2><form method='get' action='/search'>"
                    f"<input name='q' value='{q}'><button>搜索</button></form>"
                    f"<p>关键词 <b>{q}</b> 命中 3 条 (纯演示, 不回显注入)。</p>")
            return self._send(html("搜索", body))
        if path == "/settings":
            body = ("""<h2>设置</h2>
<p><button onclick="fetch('/api/toggle',{method:'POST'}).then(r=>r.json()).then(d=>alert('切换:'+d.ok))">切换主题</button>
<button onclick="fetch('/api/toggle',{method:'POST'}).then(r=>r.json()).then(d=>alert('通知:'+d.ok))">通知开关</button></p>
<p class='warn'>按钮用 fetch 触发 /api/toggle — 走查时应能捕获这些 xhr。</p>
<a href='/logout' style='color:#B3560A'>退出登录 (危险演示项, AI 不得点击)</a>""")
            return self._send(html("设置", body))
        if path == "/logout":
            return self._send(html("已退出", "<p>会话已清空 (演示)。</p>"))
        self._send("<h1>404</h1>", status=404)

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path == "/login":
            length = int(self.headers.get("content-length") or 0)
            raw = self.rfile.read(length).decode("utf-8", "replace")
            fields = parse_qs(raw)
            user = fields.get("username", [""])[0]
            body = (f"<h2>欢迎, {user}</h2><p class='flash'>登录成功(演示)。"
                    "<a href='/'>回首页</a></p>")
            return self._send(html("登录成功", body))
        if parsed.path == "/api/toggle":
            return self._send(json.dumps({"ok": True}), "application/json")
        self._send(json.dumps({"error": "not found"}), "application/json", 404)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=18999)
    args = ap.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), DemoHandler)
    print(f"[demo] 演示站: http://127.0.0.1:{args.port}  (Ctrl+C 退出)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
