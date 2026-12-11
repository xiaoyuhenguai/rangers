from __future__ import annotations

import asyncio
import importlib.util
import json
import re
import threading
from pathlib import Path
from urllib.parse import urlparse

from rangers.config import RangersConfig
from rangers.core.scope import ScopeGuard
from rangers.core.state import StateRepo
from rangers.tools.ext.runner import split_command
from rangers.tools.http_client import build_client, send

URL_IN_TEXT = re.compile(r"https?://[^\s'\"<>()\[\]]+")
NETLOG_LINE = re.compile(
    r"(?i)^\s*(GET|POST|PUT|PATCH|DELETE|HEAD)\s+(\S+)\s*(?:(\d{3}))?.*$")
MAX_LINKS = 80
MAX_INTERACTIONS = 5


class BrowserMcpUnavailable(Exception):
    """浏览器 MCP 未配置/不可用 — 调用方降级并记录限制。"""


class _LoopThread:
    """常驻事件循环线程: MCP 会话跨调用复用,不反复重启浏览器。"""

    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()

    def run(self, coro, timeout: float = 120):
        from concurrent.futures import TimeoutError
        from rangers.core.runtime import check_cancelled
        import time
        future = asyncio.run_coroutine_threadsafe(coro, self.loop)
        deadline = time.monotonic() + timeout
        try:
            while True:
                check_cancelled()
                try:
                    return future.result(timeout=min(0.2, max(0, deadline - time.monotonic())))
                except TimeoutError:
                    if time.monotonic() >= deadline:
                        raise
        except BaseException:
            future.cancel()
            raise

    def stop(self) -> None:
        self.loop.call_soon_threadsafe(self.loop.stop)


def _tool_result_text(result) -> str:
    """langchain 工具返回 → 文本 (content 可能是 str 或块列表)。"""
    if isinstance(result, str):
        return result
    if isinstance(result, dict):
        return json.dumps(result, ensure_ascii=False, sort_keys=True)
    blocks = result if isinstance(result, list) else getattr(result, "content", None)
    if isinstance(blocks, str):
        return blocks
    if isinstance(blocks, list):
        parts = []
        for b in blocks:
            text = b.get("text") if isinstance(b, dict) else getattr(b, "text", None)
            parts.append(text if isinstance(text, str) else str(b))
        return "\n".join(parts)
    return str(result)


class BrowserMcpAdapter:
    """最小工具集契约 (D11): navigate/snapshot/click/type/network_requests。

    默认 Playwright MCP 工具名;换其他 server 只改 [browser_mcp.tools] 映射。
    URL 导航过 ScopeGuard;不可用即抛 BrowserMcpUnavailable,调用方降级。
    """

    def __init__(self, cfg: RangersConfig):
        self.cfg = cfg
        self._tools: dict | None = None
        self._loop: _LoopThread | None = None
        self._client = None

    def available(self) -> bool:
        bm = self.cfg.browser_mcp
        if not bm.enabled or not (bm.command or bm.url):
            return False
        return importlib.util.find_spec("langchain_mcp_adapters") is not None

    def _server_spec(self) -> dict:
        bm = self.cfg.browser_mcp
        if bm.command:
            argv = split_command(bm.command)
            return {"transport": "stdio", "command": argv[0], "args": argv[1:]}
        url = bm.url
        transport = "sse" if url.rstrip("/").endswith("/sse") else "streamable_http"
        return {"transport": transport, "url": url}

    def _ensure_session(self) -> dict:
        if self._tools is not None:
            return self._tools
        if not self.available():
            bm = self.cfg.browser_mcp
            if not bm.enabled or not (bm.command or bm.url):
                raise BrowserMcpUnavailable("[browser_mcp] 未配置 (rangers.toml)")
            raise BrowserMcpUnavailable(
                "langchain-mcp-adapters 未安装 — pip install langchain-mcp-adapters")
        from langchain_mcp_adapters.client import MultiServerMCPClient

        self._loop = _LoopThread()

        async def _connect() -> dict:
            self._client = MultiServerMCPClient({"browser": self._server_spec()})
            tools = await self._client.get_tools()
            return {t.name: t for t in tools}

        self._tools = self._loop.run(_connect(), timeout=90)
        return self._tools

    def call(self, action: str, args: dict, *, timeout: float = 120) -> str:
        from rangers.core.runtime import check_cancelled
        check_cancelled()
        tools = self._ensure_session()
        name = self.cfg.browser_mcp.tools.get(action) or action
        tool = tools.get(name)
        if tool is None:
            raise BrowserMcpUnavailable(
                f"浏览器 server 缺少工具 '{name}' (action={action}) — 检查 [browser_mcp.tools] 映射")
        return _tool_result_text(self._loop.run(tool.ainvoke(args), timeout=timeout))

    def close(self) -> None:
        if self._loop is not None:
            self._loop.stop()
            self._loop = None
        self._tools = None


def extract_links(snapshot_text: str) -> list[str]:
    """从快照文本提取 URL (容忍各家 server 的可访问性树格式)。"""
    seen: list[str] = []
    for m in URL_IN_TEXT.finditer(snapshot_text or ""):
        url = m.group(0).rstrip(".,;")
        if url not in seen:
            seen.append(url)
    return seen[:MAX_LINKS]


def parse_network_log(text: str) -> list[dict]:
    """网络请求清单 → [{method,url,status}];容忍逐行文本与 JSON 数组两种形态。"""
    out: list[dict] = []
    stripped = (text or "").strip()
    if stripped.startswith("["):
        try:
            for row in json.loads(stripped):
                if isinstance(row, dict) and row.get("url"):
                    out.append({"method": (row.get("method") or "GET").upper(),
                                "url": row["url"],
                                "status": row.get("status")})
            return out[:200]
        except json.JSONDecodeError:
            pass
    for line in stripped.splitlines():
        m = NETLOG_LINE.match(line)
        if m:
            out.append({"method": m.group(1).upper(), "url": m.group(2),
                        "status": int(m.group(3)) if m.group(3) else None})
    return out[:200]


def record_limitation(repo: StateRepo, reason: str) -> None:
    """诚实纪律: 未配置浏览器 MCP → 记录限制,recon-summary 标注 JS 渲染面未验证。"""
    repo.add_event("browser.mcp-unavailable", {"reason": reason[:300]})


def collect(repo: StateRepo, ws: Path, cfg: RangersConfig, target_url: str, *,
            guard: ScopeGuard | None = None, adapter: BrowserMcpAdapter | None = None,
            max_interactions: int = MAX_INTERACTIONS) -> dict:
    """浏览器补充采集: navigate → snapshot 抽链 → 有界交互 → 网络清单回灌可重放流量。

    URL 导航与重探都过 ScopeGuard;网络请求由我们自己的 HTTP 客户端重放,
    证据与 traffic 与常规探测完全同构。
    """
    adapter = adapter or BrowserMcpAdapter(cfg)
    guard = guard or ScopeGuard(repo, cfg.runtime.dangerous_path_regex,
                                          enforce=cfg.runtime.scope_enforce)
    if not adapter.available():
        record_limitation(repo, "browser MCP 未配置或依赖缺失")
        return {"ok": False, "reason": "unavailable"}

    stats = {"navigated": 0, "links": 0, "new_nodes": 0, "reprobed": 0,
             "interactions": 0, "blocked": 0}
    try:
        decision = guard.check("GET", target_url, purpose="browser mcp collect")
        if not decision.allowed:
            return {"ok": False, "blocked": True, "reason": decision.reason}
        nav = adapter.call("navigate", {"url": target_url}, timeout=60)
        stats["navigated"] = 1
        snapshot = adapter.call("snapshot", {}, timeout=60)
        links = [u for u in extract_links(snapshot)
                 if urlparse(u).scheme in ("http", "https")]

        # 有界交互: 逐个点击快照里的链接 (页面内导航),再次快照收集新面
        for url in links[:max_interactions]:
            if stats["interactions"] >= max_interactions:
                break
            try:
                decision = guard.check("GET", url, purpose="browser mcp collect")
                if not decision.allowed:
                    stats["blocked"] += 1
                    continue
                adapter.call("navigate", {"url": url}, timeout=60)
                stats["interactions"] += 1
                snapshot2 = adapter.call("snapshot", {}, timeout=60)
                links += [u for u in extract_links(snapshot2) if u not in links]
            except Exception:
                continue

        net = parse_network_log(adapter.call("network_requests", {}, timeout=60))
        stats["links"] = len(links)

        client = build_client(cfg)
        try:
            seen_paths: set[str] = set()
            candidates = [n["url"] for n in net if n["method"] in ("GET", "HEAD")]
            candidates += [u for u in links]
            for url in candidates[:120]:
                parsed = urlparse(url)
                path = parsed.path or "/"
                if path in seen_paths:
                    continue
                seen_paths.add(path)
                probe = send(repo, ws, cfg, "GET", url, purpose="browser mcp collect",
                             guard=guard, client=client)
                if probe.get("blocked"):
                    stats["blocked"] += 1
                    continue
                if probe.get("error"):
                    continue
                stats["reprobed"] += 1
                host = (parsed.hostname or "").lower()
                node_id = f"route:{host}:GET:{path}"
                if repo.add_surface_node(node_id, "route", method="GET", url=url,
                                         attrs={"path": path,
                                                "discovered_by": "browser"}):
                    if repo.get_coverage(node_id) is None:
                        repo.set_coverage(node_id, "untested")
                    stats["new_nodes"] += 1
        finally:
            client.close()
        repo.add_event("browser.mcp.collect", {**stats, "nav": nav[:200] if isinstance(nav, str) else ""})
        return {"ok": True, **stats}
    except BrowserMcpUnavailable as exc:
        record_limitation(repo, str(exc))
        return {"ok": False, "reason": str(exc)}
    finally:
        adapter.close()
