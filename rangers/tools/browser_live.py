"""内嵌 AI 可操作浏览器 (画面流 + DOM 目标 + 动作) — Rangers 桌面「🖥 浏览器」。

用系统 Chrome/Edge(channel) 跑 headless Playwright, 任务工作区级页面:
- 帧画面: screenshot(jpeg) 每 ~0.7s 一帧给前端贴图; viewport=device_scale_factor=1,
  前端点画面坐标即页面 CSS 坐标, 1:1 映射;
- 快照: 可读文本 + 可点目标(按钮/链接/输入…)带中心坐标, 供 AI/前端操作;
- 动作: navigate/click(x,y)/fill(index,text)/type/key/scroll/back/forward/refresh;
- 采集: 页面 document/xhr/fetch 响应 → scope 校验 → persist_exchange 落 traffic
  (进 📡历史), 与 http_session 身份/scope 共用同一纪律;
- 可见可打断: 所有动作即时反映在画面上, stop 可关页。

AI 操作边界按用户设定: 不单独拦敏感动作(仅 scope), 但全程可看可回退。
"""
from __future__ import annotations

import base64
import importlib.util
import threading
import time
from pathlib import Path
from urllib.parse import urljoin, urlparse

from rangers.core.requests import Request
from rangers.core.scope import ScopeGuard
from rangers.core.state import StateRepo
from rangers.core.traffic import persist_exchange

VIEW_W, VIEW_H = 1280, 860
CAPTURE_TYPES = {"document", "xhr", "fetch", "form", "other", "ping"}
BODY_CAP = 4_000_000
PLAYWRIGHT_OK = importlib.util.find_spec("playwright") is not None


class BrowserUnavailable(Exception):
    pass


class _PageSlot:
    def __init__(self, ws: Path, capture: bool):
        self.ws = ws
        self.capture = capture
        self.page = None
        self.url: str | None = None
        self.title = ""
        self.last_error: str | None = None
        self.pending: list[tuple] = []  # handler 轻量收集, 独立线程落库
        self.req_log: list[dict] = []   # 动作反馈: 每次触发请求的轻量元数据 (同线程 append)
        self.resp_handler = None        # page.on("response") 引用, 关闭前先摘除防 EPIPE
        self.closing = False            # 关闭中标记: 摘除后残余事件直接丢弃


class LiveBrowser:
    """Playwright 托管浏览器单例 (全应用共享内核, 每任务一个 PageSlot)。"""

    def __init__(self):
        from concurrent.futures import ThreadPoolExecutor
        self._lock = threading.RLock()
        self._pw = None
        self._browser = None
        self._slots: dict[str, _PageSlot] = {}
        self._stop = False
        self._headless: bool = True  # 默认无头; 桌面端可在设置里开"真窗口"
        # Playwright sync API 要求同一对象始终在同一线程调用:
        # 桌面 FastAPI/agent 是多线程, 全部浏览器调用统一压到单 worker 串行执行
        self._pool = ThreadPoolExecutor(max_workers=1,
                                        thread_name_prefix="rangers-browser")
        threading.Thread(target=self._flush_loop, daemon=True).start()

    def _run(self, fn, timeout: float = 300.0):
        from concurrent.futures import ThreadPoolExecutor
        try:
            future = self._pool.submit(fn)
        except RuntimeError:
            # 池曾被 stop_all 关闭(如测试收尾), 桌面/后续调用自动重建
            self._pool = ThreadPoolExecutor(max_workers=1,
                                            thread_name_prefix="rangers-browser")
            future = self._pool.submit(fn)
        try:
            return future.result(timeout=timeout)
        except BrokenPipeError:
            # driver 管道断裂 (EPIPE): chromium/驱动进程已被杀 → 清状态自愈, 下次调用重建
            self._teardown_after_epipe()
            raise BrowserUnavailable(
                "浏览器驱动连接已断开 (EPIPE) — 已自动清理, 请重试该操作") from None
        except Exception as exc:
            # Playwright 关闭竞态常以 Target closed / connection closed 形式抛到 Python 侧
            name = type(exc).__name__.lower()
            msg = str(exc).lower()
            if "closed" in name or "closed" in msg or "econnreset" in msg or "epipe" in msg:
                self._teardown_after_epipe()
                raise BrowserUnavailable(
                    f"浏览器已关闭 ({type(exc).__name__}) — 已自动清理, 请重试该操作") from None
            raise

    def _teardown_after_epipe(self) -> None:
        """EPIPE/驱动死亡后清理: 置空全部 playwright/chromium 引用, 池留着下次重建。"""
        try:
            with self._lock:
                self._slots.clear()
                try:
                    if self._pw is not None:
                        self._pw.stop()
                except Exception:
                    pass
                self._pw = None
                self._browser = None
        except Exception:
            pass

    def configure(self, headed: bool) -> dict:
        """真窗口模式: headed=True 弹出可见窗口; 同模式幂等, 不打断当前浏览器。"""
        def work():
            with self._lock:
                target = not headed
                if target == self._headless:
                    return  # 模式没变, 不动现有浏览器
                if self._browser is not None:
                    for key in list(self._slots):
                        try:
                            self._close(key)
                        except Exception:
                            pass
                    try:
                        self._browser.close()
                    except Exception:
                        pass
                    self._browser = None
                if self._pw is not None:
                    try:
                        self._pw.stop()
                    except Exception:
                        pass
                    self._pw = None
                self._headless = target
        self._run(work)
        return {"ok": True, "headed": headed}

    # ---- 生命周期 ----

    def available(self) -> bool:
        return PLAYWRIGHT_OK

    def _launch_builtin(self):
        """自带内核启动。

        无头模式在 Playwright 1.5x 默认用独立的 headless shell; 只打 chromium 的
        安装包里没有它 (少 271MB), 这时退回 `channel="chromium"` 的新无头模式。
        """
        try:
            return self._pw.chromium.launch(headless=self._headless)
        except Exception as exc:
            if not self._headless:
                raise
            first = exc
            try:
                return self._pw.chromium.launch(headless=True, channel="chromium")
            except Exception:
                raise first

    def _ensure_browser(self):
        if self._browser is not None:
            return
        if not PLAYWRIGHT_OK:
            raise BrowserUnavailable("playwright 未安装 — pip install playwright")
        from playwright.sync_api import sync_playwright
        self._pw = sync_playwright().start()
        errors = []
        # 1) 自带内核优先 (随包携带, 或 playwright install chromium 下到缓存)
        try:
            exe = Path(self._pw.chromium.executable_path)
            if exe.exists():
                self._browser = self._launch_builtin()
        except Exception as exc:
            errors.append(f"builtin-chromium: {exc}")
        # 2) 系统浏览器兜底 (Edge/Chrome)
        if self._browser is None:
            for channel in ("msedge", "chrome"):
                try:
                    self._browser = self._pw.chromium.launch(
                        headless=self._headless, channel=channel)
                    break
                except Exception as exc:
                    errors.append(f"{channel}: {exc}")
        if self._browser is None:
            self._pw.stop()
            self._pw = None
            raise BrowserUnavailable(
                "没有可用浏览器内核 — 在左下角 设置 → 浏览器 点「安装自带内核」"
                "(或运行 .venv\\Scripts\\python.exe -m playwright install chromium)。"
                + (" 详情: " + "; ".join(errors) if errors else ""))

    def engine_status(self) -> dict:
        """自带内核路径是否已就位 + 系统浏览器是否可用 (给设置页/诊断用)。"""
        import os as _os
        import shutil
        from rangers.core.frozen import bundled_browser_available, is_frozen
        out = {"builtin_exe": None, "has_builtin": False,
               "has_system": bool(shutil.which("msedge") or shutil.which("chrome")
                                  or Path("C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe").exists()
                                  or Path("C:/Program Files/Google/Chrome/Application/chrome.exe").exists()),
               "playwright": PLAYWRIGHT_OK,
               # 随包携带的内核: 装好即用, 不需要联网下载
               "bundled": bundled_browser_available(),
               "frozen": is_frozen(),
               "browsers_path": _os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "")}
        if PLAYWRIGHT_OK:
            try:
                from playwright.sync_api import sync_playwright
                pw = sync_playwright().start()
                try:
                    exe = Path(pw.chromium.executable_path)
                    out["builtin_exe"] = str(exe)
                    out["has_builtin"] = exe.exists()
                finally:
                    pw.stop()
            except Exception:
                pass
        return out

    def _slot(self, key: str) -> _PageSlot:
        return self._slots[key]

    def _act(self, key: str, fn, *, settle: float = 0.45) -> dict:
        """在 driver 线程执行浏览器动作, 返回该动作触发的请求清单 (上游平台 act 闭环)。

        Playwright 事件在动作执行/等待期间于同一线程派发; 动作返回后再短暂
        settle 泵收尾的 XHR/fetch, 把 req_log 增量作为 triggered 反馈给 AI:
        AI 每次点击/填表后能看到"页面发生了什么请求", 据此登记攻击面继续走查。
        """
        def work():
            with self._lock:
                slot = self._slots.get(key)
                base = len(slot.req_log) if slot else 0
            result = fn()
            if settle > 0:
                import time as _time
                _time.sleep(settle)
            with self._lock:
                slot = self._slots.get(key)
                if slot is not None:
                    trig = [r for r in slot.req_log[base:]
                            if r.get("url", "").startswith("http")]
                    if trig:
                        result["triggered"] = trig
            return result
        return self._run(work)

    def ensure_page(self, key: str, ws: Path, *, capture: bool = True, target_url: str | None = None):
        return self._run(lambda: self._ensure_page(key, ws, capture=capture, target_url=target_url))

    def _ensure_page(self, key: str, ws: Path, *, capture: bool = True, target_url: str | None = None):
        with self._lock:
            self._ensure_browser()
            if key not in self._slots:
                self._slots[key] = _PageSlot(ws, capture)
            slot = self._slots[key]
            if slot.page is None:
                context = self._browser.new_context(
                    viewport={"width": VIEW_W, "height": VIEW_H}, device_scale_factor=1,
                    ignore_https_errors=True, user_agent=(
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                        "(KHTML, like Gecko) Chrome/126.0 Safari/537.36"))
                page = context.new_page()
                page.set_default_timeout(20_000)
                slot.page = page
                if slot.capture:
                    # response 回调里只做轻量快照+读已完成的 body(不碰 DB), 落库交给独立线程;
                    # 保存 handler 引用, 关闭前 remove_listener 防 EPIPE (driver 管道断裂)
                    def _on_response(resp, k=key):
                        self._collect(k, resp)
                    slot.resp_handler = _on_response
                    page.on("response", _on_response)
            if slot.url is None and target_url:
                self._navigate(key, target_url)
            return slot

    def evaluate_js(self, key: str, expression: str) -> str:
        """在浏览器上下文执行小段 JS 并返回字符串 (走同一单线程, 跨线程安全)。"""
        return self._run(lambda: self._evaluate_js(key, expression))

    def _evaluate_js(self, key: str, expression: str) -> str:
        with self._lock:
            slot = self._slot(key)
            value = slot.page.evaluate(expression)
            return "" if value is None else str(value)

    def close(self, key: str) -> None:
        self._run(lambda: self._close(key))

    def _close(self, key: str) -> None:
        with self._lock:
            slot = self._slots.pop(key, None)
            if slot is None:
                return
            slot.closing = True
            page = slot.page
            if page is not None:
                # 先摘 response 监听再关 context: 关闭瞬间 driver 仍会派发在途事件,
                # 若不摘除 → _collect 里读 body 时 driver 管道已断 → EPIPE 崩溃
                try:
                    if slot.resp_handler is not None:
                        page.remove_listener("response", slot.resp_handler)
                except Exception:
                    pass
                slot.resp_handler = None
                try:
                    page.context.close()
                except Exception:
                    pass
            slot.page = None

    # ---- 会话互导 (browser cookies ⇄ http_session) ----

    def session_export(self, key: str, session: str, identity: str | None = None) -> dict:
        return self._run(lambda: self._session_export(key, session, identity))

    def _session_export(self, key: str, session: str, identity: str | None = None) -> dict:
        """把浏览器当前 cookies 存进命名 http_session (与 http/raw 通道身份互通)。"""
        import httpx
        from rangers.tools import sessions as sessions_mod
        with self._lock:
            slot = self._slot(key)
            cookies = httpx.Cookies()
            for c in slot.page.context.cookies():
                try:
                    cookies.set(c["name"], c["value"], domain=c.get("domain") or "",
                                path=c.get("path") or "/")
                except Exception:
                    continue
            repo = StateRepo(slot.ws / "pentest-state.sqlite")
            try:
                if repo.db.execute("SELECT 1 FROM http_session WHERE name=?",
                                   (session,)).fetchone() is None:
                    sessions_mod.create_session(repo, session, identity=identity)
                sessions_mod.save_cookies(repo, session, cookies)
                repo.add_event("browser.session-export",
                               {"session": session, "cookies": len(cookies.jar)})
            finally:
                repo.close()
            return {"ok": True, "session": session, "cookies": len(cookies.jar)}

    def session_import(self, key: str, session: str) -> dict:
        return self._run(lambda: self._session_import(key, session))

    def _session_import(self, key: str, session: str) -> dict:
        """把命名会话 cookies 注入浏览器上下文 (登录态复用)。"""
        from rangers.tools import sessions as sessions_mod
        with self._lock:
            slot = self._slot(key)
            repo = StateRepo(slot.ws / "pentest-state.sqlite")
            try:
                cookies, identity = sessions_mod.restore_cookies(repo, session)
            finally:
                repo.close()
            add = [{"name": c.name, "value": c.value,
                    "domain": c.domain or "", "path": c.path or "/"}
                   for c in cookies.jar]
            if add:
                slot.page.context.add_cookies(add)
            return {"ok": True, "session": session, "cookies": len(add),
                    "identity": identity}

    def session_clear(self, key: str) -> dict:
        return self._run(lambda: self._session_clear(key))

    def _session_clear(self, key: str) -> dict:
        with self._lock:
            slot = self._slot(key)
            slot.page.context.clear_cookies()
            return {"ok": True}

    def stop_all(self) -> None:
        def work():
            with self._lock:
                self._stop = True
                for key in list(self._slots):
                    try:
                        self._close(key)   # 私有实现, 避免嵌套提交死锁
                    except Exception:
                        pass
                if self._browser is not None:
                    try:
                        self._browser.close()
                    except Exception:
                        pass
                    self._browser = None
                if self._pw is not None:
                    try:
                        self._pw.stop()
                    except Exception:
                        pass
                    self._pw = None
        try:
            self._run(work, timeout=120)
        except Exception:
            pass
        self._pool.shutdown(wait=False)

    # ---- scope 帮助 ----

    def _scope_allowed(self, ws: Path, url: str, method: str = "GET") -> tuple[bool, str]:
        repo = StateRepo(ws / "pentest-state.sqlite")
        try:
            from rangers.config import load_config
            cfg = load_config()
            decision = ScopeGuard(repo, cfg.runtime.dangerous_path_regex,
                                              enforce=cfg.runtime.scope_enforce).check(
                method, url, purpose="browser")
            return decision.allowed, decision.reason
        finally:
            repo.close()

    def state(self, key: str) -> dict | None:
        slot = self._slots.get(key)
        if slot is None:
            return None
        return {"url": slot.url, "title": slot.title,
                "capture": slot.capture, "last_error": slot.last_error}

    # ---- 动作 ----

    def navigate(self, key: str, url: str) -> dict:
        return self._act(key, lambda: self._navigate(key, url))

    def walk(self, key: str, max_pages: int = 12) -> dict:
        """确定性同源走查 (上游平台 discoverWithBrowser 思路):
        从当前页开始 BFS 打开同源内部链接, 每页触发请求自动入 traffic/surface;
        不点表单/按钮, 只走 a[href] 静态导航; 危险路径在 scope 层已被拦。"""
        return self._run(lambda: self._walk(key, max_pages))

    def _walk(self, key: str, max_pages: int = 12) -> dict:
        import time as _time
        with self._lock:
            slot = self._slot(key)
            start_log = len(slot.req_log)
            visited: set[str] = set()
            order: list[dict] = []
            seed = slot.url or ""
            queue = [seed]
            while queue and len(order) < max_pages:
                current = queue.pop(0)
                if not current or current in visited:
                    continue
                visited.add(current)
                try:
                    self._navigate(key, current)
                except Exception:
                    continue
                snap = self._snapshot(key)
                order.append({"url": snap["url"], "title": snap["title"]})
                if len(order) >= max_pages:
                    break
                # 收集同源内部链接入队 (BFS)
                try:
                    base = urlparse(snap["url"])
                except Exception:
                    continue
                for t in snap["targets"]:
                    href = (t.get("href") or "").strip()
                    if not href or href.startswith(("javascript:", "#", "mailto:")):
                        continue
                    try:
                        joined = urljoin(snap["url"], href)
                    except Exception:
                        continue
                    up = urlparse(joined)
                    if (up.scheme, up.hostname) != (base.scheme, base.hostname):
                        continue  # 只走同源
                    if joined.split("?")[0] == base.path:
                        continue  # 纯锚点/同页
                    if joined not in visited and joined not in queue:
                        queue.append(joined)
            _time.sleep(0.3)  # 泵收尾请求
            triggered = [r for r in slot.req_log[start_log:]
                         if r.get("url", "").startswith("http")]
            return {"ok": True, "pages": order, "visited": len(order),
                    "triggered": triggered[:200],
                    "note": "每页触发的请求已自动登记 traffic/surface — 用 list_surface 查看"}

    def _navigate(self, key: str, url: str) -> dict:
        with self._lock:
            slot = self._slot(key)
            slot.last_error = None
            allowed, reason = self._scope_allowed(slot.ws, url)
            if not allowed:
                return {"blocked": True, "reason": reason,
                        "hint": "目标不在授权 scope 内; 需扩展授权后再浏览"}
            page = slot.page
            page.goto(url, wait_until="domcontentloaded", timeout=25_000)
            slot.url = page.url
            slot.title = page.title()
            return {"ok": True, "url": slot.url, "title": slot.title}

    def screenshot(self, key: str) -> dict:
        return self._run(lambda: self._screenshot(key))

    def _screenshot(self, key: str) -> dict:
        with self._lock:
            slot = self._slot(key)
            data = slot.page.screenshot(type="jpeg", quality=68)
            return {"jpeg": base64.b64encode(data).decode("ascii"),
                    "w": VIEW_W, "h": VIEW_H}

    def action(self, slot_key: str, kind: str, **kw) -> dict:
        # 注意: 首参命名避开 kw 里的动作字段 (key/x/y/...) 以免重复传参
        return self._act(slot_key, lambda: self._action(slot_key, kind, **kw))

    def _action(self, slot_key: str, kind: str, **kw) -> dict:
        with self._lock:
            slot = self._slot(slot_key)
            page = slot.page
            slot.last_error = None
            if kind in ("back", "back_forward"):
                page.go_back(wait_until="domcontentloaded")
            elif kind == "forward":
                page.go_forward(wait_until="domcontentloaded")
            elif kind == "refresh":
                page.reload(wait_until="domcontentloaded")
            elif kind == "click":
                self._click_at(page, float(kw["x"]), float(kw["y"]))
            elif kind == "rightclick":
                page.mouse.click(float(kw["x"]), float(kw["y"]), button="right")
            elif kind == "dblclick":
                page.mouse.dblclick(float(kw["x"]), float(kw["y"]))
            elif kind == "move":
                page.mouse.move(float(kw["x"]), float(kw["y"]))
            elif kind == "scroll":
                page.mouse.wheel(float(kw.get("dx", 0)), float(kw.get("dy", 0)))
            elif kind == "key":
                page.keyboard.press(str(kw["key"]))
            elif kind == "type":
                page.keyboard.type(str(kw["text"]), delay=int(kw.get("delay", 8)))
            elif kind == "fill":
                self._fill(page, int(kw["index"]), str(kw["text"]))
            else:
                return {"error": f"未知动作: {kind}"}
            slot.url = page.url
            slot.title = page.title()
            return {"ok": True, "url": slot.url}

    def _click_at(self, page, x: float, y: float) -> None:
        """点坐标: 命中可点元素 → DOM click(锚点包 expect_navigation), 否则真实鼠标。"""
        hit = page.evaluate(
            """(p) => {
                const e = document.elementFromPoint(p.x, p.y);
                const c = e && e.closest(
                  'a,button,label,summary,input:not([type=hidden]),textarea,select,[role=button],[role=link],[role=tab]');
                if (!c) return null;
                return {tag: c.tagName.toLowerCase(),
                        href: c.getAttribute ? (c.getAttribute('href') || '') : ''};
            }""", {"x": x, "y": y})
        if hit is None:
            page.mouse.click(x, y)
            return

        def _do():
            page.evaluate(
                """(p) => {
                    const e = document.elementFromPoint(p.x, p.y);
                    const c = e && e.closest('a,button,label,summary,input:not([type=hidden]),textarea,select,[role=button],[role=link],[role=tab]');
                    if (c) c.click();
                }""", {"x": x, "y": y})

        is_link = (hit.get("tag") == "a" and hit.get("href")
                   and not hit["href"].lstrip().lower().startswith("javascript:"))
        if is_link:
            from playwright.sync_api import TimeoutError as PWTimeout
            try:
                with page.expect_navigation(wait_until="domcontentloaded", timeout=12_000):
                    _do()
            except PWTimeout:
                pass  # 已点但没发生整页导航(如 target=_blank) → 忽略
        else:
            _do()

    def click_target(self, key: str, index: int) -> dict:
        return self._act(key, lambda: self._click_target(key, index))

    def _click_target(self, key: str, index: int) -> dict:
        """按快照目标序号点击 (AI 用): 序号顺序与 snapshot() 的 targets 一致。"""
        with self._lock:
            slot = self._slot(key)
            rect = slot.page.evaluate(
                """(i) => {
                    const els = [...document.querySelectorAll(
                      'a[href],button,input:not([type=hidden]),textarea,select,[role="button"],[role="link"],[role="tab"],summary,label[for],input[type=checkbox],input[type=radio]')];
                    const el = els[i];
                    if (!el) return null;
                    const r = el.getBoundingClientRect();
                    return {x: Math.round(r.x + r.width / 2), y: Math.round(r.y + r.height / 2)};
                }""", int(index))
            if rect is None:
                return {"error": "目标序号不存在, 先 browser_snapshot 获取列表"}
            self._click_at(slot.page, rect["x"], rect["y"])
            return {"ok": True, "clicked": index, "url": slot.page.url}

    def _fill(self, page, index: int, text: str):
        ok = page.evaluate(
            """(args) => {
                const els = [...document.querySelectorAll(
                  'input:not([type=hidden]):not([type=checkbox]):not([type=radio]),textarea,select,[contenteditable=true]')];
                const el = els[args.index];
                if (!el) return false;
                if (el.tagName === 'SELECT') {
                  el.value = args.text;
                } else if (el.isContentEditable) {
                  el.textContent = args.text;
                } else {
                  const setter = Object.getOwnPropertyDescriptor(
                    window.HTMLInputElement.prototype, 'value') ||
                    Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, 'value');
                  setter.set.call(el, args.text);
                }
                el.dispatchEvent(new Event('input', {bubbles: true}));
                el.dispatchEvent(new Event('change', {bubbles: true}));
                return true;
            }""", {"index": index, "text": str(text)})
        if not ok:
            raise ValueError("fill 目标不存在 (索引超出当前表单控件)")

    def snapshot(self, key: str) -> dict:
        return self._run(lambda: self._snapshot(key))

    def _snapshot(self, key: str) -> dict:
        with self._lock:
            slot = self._slot(key)
            data = slot.page.evaluate(
                """() => {
                  const pick = el => ({
                    kind: (el.tagName||'').toLowerCase(),
                    text: (el.innerText || el.value || el.textContent || '').trim().slice(0,90),
                    href: el.getAttribute ? (el.getAttribute('href')||'') : '',
                    rect: (()=>{const r=el.getBoundingClientRect();
                      return {x:Math.round(r.x),y:Math.round(r.y),w:Math.round(r.width),h:Math.round(r.height)}})()
                  });
                  const targets = [];
                  document.querySelectorAll('a[href],button,input:not([type=hidden]),textarea,select,[role="button"],[role="link"],[role="tab"],summary,label[for],input[type=checkbox],input[type=radio]')
                    .forEach(el => {
                      const p = pick(el);
                      if (p.text || p.href || p.kind==='input' || p.kind==='textarea' || p.kind==='select') targets.push(p);
                    });
                  const forms = [];
                  document.querySelectorAll('input:not([type=hidden]):not([type=checkbox]):not([type=radio]),textarea,select,[contenteditable=true]')
                    .forEach(el => forms.push(pick(el)));
                  return {title: document.title, url: location.href,
                    text: (document.body && document.body.innerText || '').slice(0, 30000),
                    targets, forms};
                }""")
            slot.url = data.get("url") or slot.url
            slot.title = data.get("title") or slot.title
            return {"url": slot.url, "title": slot.title, "text": data["text"],
                    "targets": data["targets"], "forms": data["forms"]}

    # ---- 采集回灌 (handler 轻量收集 → 独立线程落库, 避免阻塞导航) ----

    def _collect(self, key: str, response) -> None:
        """driver 线程内只做轻量快照(含读已完成的响应体), 不碰 DB。"""
        try:
            slot = self._slots.get(key)
            # 关闭中/已摘除: 残余 response 事件直接丢弃 (防 driver 已断时读 body → EPIPE)
            if slot is None or not slot.capture or slot.closing or slot.page is None:
                return
            if (response.request.resource_type or "other") not in CAPTURE_TYPES:
                return
            url = response.url
            if not url.startswith("http"):
                return
            req = response.request
            try:
                body = response.body()[:BODY_CAP]
            except Exception:
                body = None
            # 动作反馈队列: 供 navigate/click/fill 等返回"本次动作触发的请求"
            slot.req_log.append({
                "method": req.method or "GET",
                "url": url[:400],
                "status": response.status,
            })
            if len(slot.req_log) > 500:
                del slot.req_log[: len(slot.req_log) - 500]
            entry = (req.method or "GET", url,
                     list((req.headers or {}).items())[:60],
                     req.post_data_buffer, response.status,
                     list(response.headers.items()), body)
            slot.pending.append(entry)
        except Exception:
            pass  # 采集失败不打断浏览

    def _flush_loop(self) -> None:
        while not self._stop:
            time.sleep(0.2)
            with self._lock:
                for key, slot in list(self._slots.items()):
                    if not slot.pending:
                        continue
                    entries, slot.pending = slot.pending, []
                    for entry in entries:
                        self._persist_entry(slot, entry)

    def _persist_entry(self, slot: _PageSlot, entry) -> None:
        method, url, req_headers, post, status, resp_headers, body = entry
        try:
            allowed, _ = self._scope_allowed(slot.ws, url)
            if not allowed:
                return
            request = Request(method, url, tuple(req_headers),
                              body=post if post is not None else b"")
            repo = StateRepo(slot.ws / "pentest-state.sqlite")
            try:
                tid = persist_exchange(repo, slot.ws, request, status=status,
                                       response_headers=resp_headers,
                                       response_body=body, source="browser", trusted=0)
                # 桥模式产出: 交互触发的请求同时登记到 surface (路由/参数可测)
                from rangers.core.traffic import register_request
                try:
                    register_request(repo, request, tid)
                except Exception:
                    pass
            finally:
                repo.close()
        except Exception:
            pass


BROWSER = LiveBrowser()
