"""explore 模块: 探测层 + 优先级评分 + 编排产物 + CLI。"""
import json
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from rangers.modules.explore import probe, service
from rangers.modules.explore.cli import app as explore_cli
from rangers.tools import subdomains
from rangers.tools.fingerprint import FingerprintEngine

# ---- probe 层 (MockTransport, 无真实网络) ----


def _client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler), verify=False)


def test_probe_origin_and_title():
    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://a.example.com/":
            return httpx.Response(200, headers={"server": "nginx/1.20"},
                                  text="<html><title>Portal 登录</title></html>")
        raise httpx.ConnectError("dead")

    with _client(handler) as c:
        o = probe.probe_origin(c, "https", "a.example.com")
        assert o and o["status"] == 200
        assert o["title"] == "Portal 登录"
        assert o["server"] == "nginx/1.20"
        assert probe.probe_origin(c, "http", "a.example.com") is None


def test_extract_scripts_same_origin_only():
    body = ('<script src="/static/app.js"></script>'
            '<script src="https://cdn.other.com/lib.js"></script>'
            '<script src="//a.example.com/b.js"></script>'
            '<script src="rel.js"></script>')
    srcs = probe.extract_scripts(body, "https://a.example.com/index")
    assert "https://a.example.com/static/app.js" in srcs
    assert "https://a.example.com/b.js" in srcs        # // 协议相对
    assert "https://a.example.com/rel.js" in srcs      # 相对路径
    assert not any("other.com" in s for s in srcs)     # 跨域被滤


def test_probe_sensitive_hits_and_misses():
    def handler(request: httpx.Request) -> httpx.Response:
        p = request.url.path
        if p == "/.git/HEAD":
            return httpx.Response(200, text="ref: refs/heads/main\n")
        if p == "/.env":
            return httpx.Response(200, text="APP_KEY=base64abc\nDB_PASSWORD=p@ss\n")
        if p == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nDisallow: /admin\n")
        return httpx.Response(404)

    with _client(handler) as c:
        found = probe.probe_sensitive(c, "https://a.example.com")
    labels = {f["label"]: f for f in found}
    assert "git 仓库泄露" in labels and labels["git 仓库泄露"]["dangerous"]
    assert "env 配置泄露" in labels
    assert "robots (信息收集)" in labels and not labels["robots (信息收集)"]["dangerous"]

    def handler2(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.git/HEAD":
            return httpx.Response(200, text="<html>404 page</html>")  # 非 git 内容
        return httpx.Response(404)

    with _client(handler2) as c:
        assert probe.probe_sensitive(c, "https://a.example.com") == []


# ---- 优先级评分 ----

def test_score_candidate():
    assert service._score_candidate({"secrets": [{"kind": "x"}]})[0] == "high"
    assert service._score_candidate(
        {"sensitive_paths": [{"label": "git 仓库泄露", "dangerous": True}]})[0] == "high"
    p, r = service._score_candidate({"techs": ["ThinkPHP"],
                                     "origins": [{"title": "管理后台"}]})
    assert p == "medium" and any("技术栈" in x for x in r)
    p, r = service._score_candidate({"origins": [{"title": "Blog"}]})
    assert p == "low" and r == ["存活"]


# ---- 编排 (monkeypatch 收集/解析 + MockTransport) ----

SUBS = ["api.example.com", "www.example.com", "mail.example.com", "dead.example.com"]
IPS = {"api.example.com": "1.2.3.4", "www.example.com": "1.2.3.5",
       "mail.example.com": "1.2.3.6"}

HOME_API = ('<html><head><title>API 服务</title>'
            '<script src="/static/app.js"></script></head></html>')


def _handler(request: httpx.Request) -> httpx.Response:
    url = str(request.url)
    if url == "https://api.example.com/":
        return httpx.Response(200, text=HOME_API)
    if url == "https://api.example.com/static/app.js":
        return httpx.Response(200, text='var cfg={accessKeyId:"LTAI5tGAbCdEfGhIjKlMnO"};')
    if url == "https://api.example.com/.git/HEAD":
        return httpx.Response(200, text="ref: refs/heads/main")
    if url == "https://www.example.com/":
        return httpx.Response(200, text="<html><title>管理后台</title>thinkphp</html>")
    if url == "https://mail.example.com/":
        return httpx.Response(200, text="<html><title>Mail</title></html>")
    raise httpx.ConnectError("dead")


def _tiny_engine(tmp_path: Path) -> FingerprintEngine:
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "apps.json").write_text(json.dumps(
        {"apps": {"ThinkPHP": {"html": ["thinkphp"]}}}), encoding="utf-8")
    return FingerprintEngine(rules)


@pytest.fixture()
def mocked(monkeypatch):
    monkeypatch.setattr(subdomains, "collect",
                        lambda domain, **kw: [
                            subdomains.Subdomain(name=s, sources=["crt.sh"])
                            for s in SUBS if s != domain])
    monkeypatch.setattr(subdomains, "resolve", lambda h: IPS.get(h))
    monkeypatch.setattr(subdomains, "brute", lambda domain, wl, **kw: [])


def test_run_explore_full_flow(mocked, tmp_path):
    with _client(_handler) as c:
        summaries = service.run_explore(
            ["https://Example.com/x"], tmp_path / "explore",
            client=c, engine=_tiny_engine(tmp_path))

    assert len(summaries) == 1
    s = summaries[0]
    assert s["domain"] == "example.com"  # scheme/path 被清洗
    assert s["subdomains"] == 5          # 根域 + 4 子域
    assert s["resolved"] == 3
    assert s["alive"] == 3
    assert s["counts"] == {"high": 1, "medium": 1, "low": 1}

    out = tmp_path / "explore" / "example.com"
    cands = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
    by_host = {c["host"]: c for c in cands["candidates"]}
    api = by_host["api.example.com"]
    assert api["priority"] == "high"
    assert any("密钥" in r for r in api["reasons"])
    assert any("git" in r for r in api["reasons"])
    assert api["secrets"] >= 1
    assert "git 仓库泄露" in api["sensitive_paths"]
    assert by_host["www.example.com"]["priority"] == "medium"
    assert by_host["mail.example.com"]["priority"] == "low"
    assert "dead.example.com" not in by_host

    assets = json.loads((out / "assets.json").read_text(encoding="utf-8"))
    api_asset = next(h for h in assets["alive_hosts"] if h["host"] == "api.example.com")
    assert api_asset["secrets"][0]["value"].startswith("LTAI5t")  # 已脱敏
    assert "..." in api_asset["secrets"][0]["value"]
    assert api_asset["techs"] == []  # 该引擎只认识 thinkphp
    www_asset = next(h for h in assets["alive_hosts"] if h["host"] == "www.example.com")
    assert www_asset["techs"] == ["ThinkPHP"]
    sub_names = {x["host"]: x for x in assets["subdomains"]}
    assert sub_names["dead.example.com"]["ip"] is None
    assert sub_names["api.example.com"]["sources"] == ["crt.sh"]

    report = (out / "report.md").read_text(encoding="utf-8")
    assert "api.example.com" in report and "后续动作" in report
    assert "LTAI5tGAbCdEfGhIjKlMnO" not in report  # 报告里只有脱敏值


def test_run_explore_max_hosts_and_no_sensitive(mocked, tmp_path):
    with _client(_handler) as c:
        s = service.run_explore(["example.com"], tmp_path / "e2", client=c,
                                engine=_tiny_engine(tmp_path),
                                max_hosts=2, skip_sensitive=True)[0]
    assert s["subdomains"] == 2  # 截断
    assets = json.loads((Path(s["out_dir"]) / "assets.json").read_text(encoding="utf-8"))
    for h in assets["alive_hosts"]:
        assert h["sensitive_paths"] == []


# ---- CLI ----

def test_cli_run(mocked, tmp_path, monkeypatch):
    runner = CliRunner()

    def fake_run(domains, out_base, **kw):
        out = Path(out_base) / "example.com"
        out.mkdir(parents=True, exist_ok=True)
        (out / "candidates.json").write_text(json.dumps({
            "domain": "example.com", "counts": {"high": 1, "medium": 0, "low": 0},
            "candidates": [{"host": "api.example.com", "priority": "high",
                            "reasons": ["硬编码密钥 x1"], "techs": []}],
        }), encoding="utf-8")
        return [{"domain": "example.com", "out_dir": str(out),
                 "report": str(out / "report.md"), "subdomains": 5,
                 "resolved": 3, "alive": 3,
                 "counts": {"high": 1, "medium": 0, "low": 2}}]

    monkeypatch.setattr(service, "run_explore", fake_run)
    r = runner.invoke(explore_cli,
                      ["run", "example.com", "--out", str(tmp_path / "ex")])
    assert r.exit_code == 0, r.output
    assert "api.example.com" in r.output and "high" in r.output


def test_module_mounted_on_main_cli():
    from rangers.modules import get, load_cli_groups

    spec = get("explore")
    assert spec is not None and spec.installed is True
    groups = {s.name for s, _ in load_cli_groups()}
    assert "explore" in groups

    import rangers.cli as cli_mod

    mounted = {g.name for g in cli_mod.app.registered_groups}
    assert "explore" in mounted
