from __future__ import annotations

from urllib.parse import urlparse

from rangers.config import RangersConfig
from rangers.core.state import StateRepo
from rangers.tools import mcp_adapter


class FakeBrowserAdapter:
    """最小契约的假浏览器: navigate→snapshot→network_requests 全链路可回放。"""

    def __init__(self, cfg, links=None, netlog=""):
        self.cfg = cfg
        self.calls: list[tuple[str, dict]] = []
        self._links = links or []
        self._netlog = netlog

    def available(self) -> bool:
        return True

    def call(self, action: str, args: dict, *, timeout: float = 120) -> str:
        self.calls.append((action, dict(args)))
        if action == "navigate":
            return f"navigated to {args.get('url')}"
        if action == "snapshot":
            return "\n".join(f"link {u}" for u in self._links) or "- button 'empty'"
        if action == "network_requests":
            return self._netlog
        return ""

    def close(self) -> None:
        pass


def test_adapter_unavailable_without_config(tmp_path):
    repo = StateRepo(tmp_path / "s.sqlite")
    cfg = RangersConfig()  # browser_mcp.enabled 默认 False
    adapter = mcp_adapter.BrowserMcpAdapter(cfg)
    assert not adapter.available()
    result = mcp_adapter.collect(repo, tmp_path, cfg, "http://x/")
    assert result["ok"] is False
    # 诚实纪律: 限制被记录,recon-summary 可据此标注未验证
    kinds = [e[0] for e in [("browser.mcp-unavailable", None)]]
    rows = repo.db.execute("SELECT kind FROM event").fetchall()
    assert kinds[0] in {r["kind"] for r in rows}
    repo.close()


def test_extract_links_and_parse_network_log():
    snap = ("page: home\n"
            "link http://a.com/x?y=1\n"
            "link https://b.com/z\n"
            "textbox 'q'")
    assert mcp_adapter.extract_links(snap) == ["http://a.com/x?y=1", "https://b.com/z"]
    text_log = "GET http://a.com/x 200\nPOST http://a.com/login 302\njunk line"
    assert mcp_adapter.parse_network_log(text_log) == [
        {"method": "GET", "url": "http://a.com/x", "status": 200},
        {"method": "POST", "url": "http://a.com/login", "status": 302},
    ]
    json_log = '[{"method": "get", "url": "http://a.com/api"}, {"url": "http://a.com/b"}]'
    assert mcp_adapter.parse_network_log(json_log) == [
        {"method": "GET", "url": "http://a.com/api", "status": None},
        {"method": "GET", "url": "http://a.com/b", "status": None},
    ]
    assert mcp_adapter.parse_network_log("") == []


def test_collect_records_nodes_and_replayable_traffic(tmp_path, target_server):
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.create_run(target_server)
    parsed = urlparse(target_server)
    repo.add_scope_origin(parsed.scheme, parsed.hostname, parsed.port)
    cfg = RangersConfig()

    netlog = (f"GET {target_server}/admin 200\n"
              f"GET {target_server}/search?q=1 200\n"
              f"GET http://evil.example.com/steal 200\n")  # 出 scope → 重探被拦
    fake = FakeBrowserAdapter(
        cfg,
        links=[f"{target_server}/about", f"{target_server}/user?id=1",
               "javascript:void(0)"],
        netlog=netlog,
    )
    result = mcp_adapter.collect(repo, tmp_path, cfg, target_server, adapter=fake)

    assert result["ok"] is True
    assert result["navigated"] == 1
    assert result["reprobed"] >= 3  # /admin /search /about /user 至少回灌
    # 浏览器发现的 route 节点已登记
    for path in ("/admin", "/about"):
        node = repo.get_surface_node(f"route:{parsed.hostname}:GET:{path}")
        assert node is not None, path
        assert "browser" in (node["attrs_json"] or "")
    # 出 scope 的请求被拦,不落流量
    assert not [t for t in repo.db.execute("SELECT url FROM traffic").fetchall()
                if "evil.example.com" in t["url"]]
    # 交互导航过 ScopeGuard 的目标 URL + 快照/网络清单调用链完整
    actions = [a for a, _ in fake.calls]
    assert actions[0] == "navigate"
    assert "snapshot" in actions and "network_requests" in actions
    repo.close()


def test_collect_degrades_when_adapter_raises(tmp_path, target_server):
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.create_run(target_server)
    parsed = urlparse(target_server)
    repo.add_scope_origin(parsed.scheme, parsed.hostname, parsed.port)
    cfg = RangersConfig()

    class ExplodingAdapter(FakeBrowserAdapter):
        def call(self, action, args, *, timeout=120):
            raise mcp_adapter.BrowserMcpUnavailable("server 缺少工具")

    result = mcp_adapter.collect(repo, tmp_path, cfg, target_server,
                                 adapter=ExplodingAdapter(cfg))
    assert result["ok"] is False
    assert "缺少工具" in result["reason"]
    rows = repo.db.execute("SELECT kind FROM event").fetchall()
    assert "browser.mcp-unavailable" in {r["kind"] for r in rows}
    repo.close()
