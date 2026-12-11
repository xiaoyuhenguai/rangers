"""内嵌浏览器服务冒烟: 真实 Chromium 内核 + 本地页面 (导航/帧图/快照/点击采集)。"""
from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from rangers.config import RangersConfig
from rangers.core.state import StateRepo
from rangers.tools.browser_live import BROWSER, PLAYWRIGHT_OK

pytestmark = pytest.mark.skipif(not PLAYWRIGHT_OK, reason="playwright 未安装")


@pytest.fixture(scope="module", autouse=True)
def _stop_browser_after_module():
    """浏览器内核用完即关, 避免常驻 chromium 影响后续时序/checkpoint 测试。"""
    yield
    BROWSER.stop_all()

PAGE = b"""<html><head><title>ProbePage</title></head><body>
<h1>HelloBrowserWorld</h1>
<a id='go' href='/link'>jump to link</a>
<form><input name='q' value='init'></form>
<button id='b'>PushMe</button>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/":
            body = PAGE
            ctype = "text/html"
        elif self.path == "/link":
            body = b'{"ok":1,"from":"link"}'
            ctype = "application/json"
        elif self.path == "/setcookie":
            body = b"<html><body>cookie set</body></html>"
            ctype = "text/html"
            self.send_response(200)
            self.send_header("Set-Cookie", "sid=abc123; Path=/")
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        else:
            body = b"not found"
            ctype = "text/plain"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture()
def lab(tmp_path):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    ws = tmp_path / "ws"
    for sub in ("evidence", "traffic"):
        (ws / sub).mkdir(parents=True, exist_ok=True)
    repo = StateRepo(ws / "pentest-state.sqlite")
    repo.create_run(f"http://127.0.0.1:{port}/")
    repo.add_scope_origin("http", "127.0.0.1", port)
    repo.close()
    yield f"http://127.0.0.1:{port}", ws
    server.shutdown()


def _wait_for(fn, timeout=6.0, interval=0.15):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if fn():
            return True
        time.sleep(interval)
    return False


def test_browser_navigate_frame_snapshot_click_and_capture(lab):
    origin, ws = lab
    key = f"ws:{ws}"
    try:
        BROWSER.ensure_page(key, ws, capture=True)
        r = BROWSER.navigate(key, origin + "/")
        assert r.get("blocked") is not True and r["title"] == "ProbePage"

        shot = BROWSER.screenshot(key)
        assert len(shot["jpeg"]) > 1000

        snap = BROWSER.snapshot(key)
        assert "HelloBrowserWorld" in snap["text"]
        assert any(t["kind"] == "a" and "link" in (t.get("href") or "") for t in snap["targets"])
        assert len(snap["forms"]) >= 1

        # 表单填充
        assert BROWSER.action(key, "fill", index=0, text="filled-value")["ok"] is True

        # 按目标序号点击 (AI 操作路径) → 页面跳转 → 流量落盘
        idx = next(i for i, t in enumerate(snap["targets"]) if t["kind"] == "a")
        click = BROWSER.click_target(key, idx)
        assert click["ok"] is True
        # 上游平台 act 闭环: 动作返回 triggered=本次触发的请求清单
        assert click.get("triggered"), f"click 应返回触发请求清单: {click}"
        assert any(r["url"].endswith("/link") for r in click["triggered"])
        # navigate 同样带 triggered (初始跳转目标页面)
        nav = BROWSER.navigate(key, origin + "/link")
        assert nav.get("triggered"), f"navigate 应返回触发请求清单: {nav}"

        from rangers.desktop import http_api
        assert _wait_for(lambda: any(
            i["path"] == "/link" for i in http_api.list_entries(
                StateRepo(ws / "pentest-state.sqlite"), limit=50)["items"]))
        # P4: 响应体已随流量落库 (requestfinished 通道)
        entry = next(i for i in http_api.list_entries(
            StateRepo(ws / "pentest-state.sqlite"), limit=50)["items"]
            if i["path"] == "/link")
        detail = http_api.entry_detail(ws, entry["tid"])
        assert detail and '"ok":1' in detail["resp_raw"]
        # 桥模式产出: 交互请求登记到 surface (路由可被 plan/domain 测试)
        repo2 = StateRepo(ws / "pentest-state.sqlite")
        try:
            routes = [n["id"] for n in repo2.list_surface_nodes(kind="route")]
            assert any("link" in r or "/link" in r for r in routes), routes
        finally:
            repo2.close()
    finally:
        BROWSER.close(key)


def test_browser_session_export_import_clear(lab):
    origin, ws = lab
    key = f"ws:{ws}-sess"
    try:
        BROWSER.ensure_page(key, ws, capture=False)
        assert BROWSER.navigate(key, origin + "/setcookie")["ok"] is True

        # 导出浏览器 cookies → 命名 http_session
        r = BROWSER.session_export(key, "brow1", identity="ui-test")
        assert r["ok"] is True and r["cookies"] >= 1

        # 清空浏览器 cookies → 导入回来 → 会话仍在 (不再 reload, 避免服务端重发 Set-Cookie)
        BROWSER.session_clear(key)
        assert "sid=abc123" not in BROWSER.evaluate_js(key, "document.cookie")
        imp = BROWSER.session_import(key, "brow1")
        assert imp["ok"] is True and imp["identity"] == "ui-test"
        assert _wait_for(lambda: "sid=abc123" in BROWSER.evaluate_js(key, "document.cookie"))

        # 无效会话导入 → 报错
        try:
            BROWSER.session_import(key, "no-such-session")
            assert False, "应当拒绝不存在的会话"
        except ValueError:
            pass
    finally:
        BROWSER.close(key)


def test_browser_walk_bfs_same_origin(lab):
    """browse_walk: 从首页 BFS 自动打开同源链接, 每页请求自动登记攻击面。"""
    origin, ws = lab
    key = f"ws:{ws}-walk"
    try:
        BROWSER.ensure_page(key, ws, capture=True)
        BROWSER.navigate(key, origin + "/")
        r = BROWSER.walk(key, max_pages=5)
        assert r["ok"] is True
        # 首页含 /link 链接 → BFS 至少走到它
        urls = [p["url"] for p in r["pages"]]
        assert any(u.endswith("/link") for u in urls), urls
        assert r["triggered"], "走查应返回触发请求清单"

        def _route_has_link():
            repo = StateRepo(ws / "pentest-state.sqlite")
            try:
                return any(
                    "link" in x or "/link" in x
                    for x in [n["id"] for n in repo.list_surface_nodes(kind="route")])
            finally:
                repo.close()

        # 请求登记进 surface (flush 线程异步落库 → 轮询等待)
        assert _wait_for(_route_has_link)
    finally:
        BROWSER.close(key)


def test_browser_thread_pinning_multithread(lab):
    """桌面 FastAPI 是多线程 — 多线程并发调用不得触发 greenlet 跨线程错误。"""
    from concurrent.futures import ThreadPoolExecutor
    origin, ws = lab
    key = f"ws:{ws}-mt"
    try:
        BROWSER.ensure_page(key, ws, capture=False)
        errors = []

        def job(seed):
            try:
                assert BROWSER.navigate(key, origin + "/")["ok"] is True
                shot = BROWSER.screenshot(key)
                assert len(shot["jpeg"]) > 500
                snap = BROWSER.snapshot(key)
                assert "HelloBrowserWorld" in snap["text"]
                return seed
            except Exception as exc:  # noqa: BLE001
                errors.append(repr(exc))
                return None

        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(job, range(12)))
        assert not errors, errors
        assert len([r for r in results if r is not None]) == 12
    finally:
        BROWSER.close(key)


def test_browser_blocks_out_of_scope_navigate(lab, monkeypatch):
    # 浏览器导航的 scope 判定会现读 rangers.toml: 用例必须显式要求"开启白名单",
    # 否则用户本机把 scope_enforce 关掉后这条测试会真的去访问 evil.example。
    import rangers.config as config_mod
    from rangers.config import RangersConfig
    monkeypatch.setattr(config_mod, "load_config", lambda *a, **k: RangersConfig())

    origin, ws = lab
    key = f"ws:{ws}-scope"
    try:
        BROWSER.ensure_page(key, ws, capture=False)
        r = BROWSER.navigate(key, "http://evil.example/")
        assert r.get("blocked") is True
        assert "scope" in r["reason"].lower() or "授权" in r["reason"]
    finally:
        BROWSER.close(key)


def test_agent_tools_expose_browse_names(lab):
    """make_tools 里应注册 browse_* 工具 (AI 操作内嵌浏览器入口)。"""
    origin, ws = lab
    from rangers.agent_chat.tools import make_tools
    from rangers.config import RangersConfig
    tools = {t.name for t in make_tools(StateRepo(ws / "pentest-state.sqlite"), ws, RangersConfig())}
    assert {"browse_navigate", "browse_snapshot", "browse_click",
            "browse_fill", "browse_type", "browse_key", "browse_go"} <= tools
