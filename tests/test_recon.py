"""recon 模块: 外部源解析 (mock) + 资产测绘编排 (mock 源/探活) + CLI + 配置。

真实联网验证见 tmp 探针与 docs/DESIGN.md 记录; 这里的用例全程离线。
"""
from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from rangers.config import RangersConfig, SourcesConfig, SourceConfig
from rangers.modules.recon import service
from rangers.modules.recon.cli import app as recon_cli
from rangers.tools import sources
from rangers.tools.sources import aizhan, chinaz, riskbird
from rangers.tools.sources.base import SourceClient, SourceResult, html_text

# ---------------- 源解析 (纯函数, 用真实页面片段) ----------------

AIZHAN_CHA = """
<html><head><title>网站的综合查询_示例_爱站网</title></head><body>
<div>1709808613@qq.com 普通会员 退出</div>
<div>预估日均IP≈ 35280000 预估日均PV≈ 102664800</div>
<div>备案信息 备案号： 粤B2-20090059-5 性质： 企业 名称： 深圳市腾讯计算机系统有限公司
审核时间： 2026-01-15 域名信息 年龄： 31年4月8日 （创建于1995年05月04日）</div>
</body></html>
"""

AIZHAN_DNS = """
<table><tr><td>序号</td><td>域名</td><td>标题</td><td>BR</td><td>PR</td></tr>
<tr><td>1</td><td>www.qq.com</td><td>腾讯网</td><td></td><td></td></tr>
<tr><td>2</td><td>www.ssdvd.net</td><td>狮碟论坛</td><td></td><td></td></tr>
<tr><td>3</td><td>-</td><td>-</td><td></td><td></td></tr></table>
"""

CHINAZ_WHOIS = """
<html><body><div>反查 注册人反查 立即查询</div>
<div>注册商: MarkMonitor 注册时间 1995年05月04日 过期时间 2034年07月27日 更新时间 2026年05月22日
域名年龄 32年 ns1.qq.com ns2.qq.com abusecomplaints@markmonitor.com</div></body></html>
"""

RISKBIRD_BASIC = {
    "state": 2,
    "orderNo": "WEB123",
    "basicResult": {"apiData": {
        "list": {"jbxxInfo": {"entName": "示例科技有限公司", "entid": "ABC123",
                              "uniscid": "91330100MA2XXXXX1A", "personName": "张三",
                              "regConcat": "1000万元人民币", "esDate": "2015-06-01",
                              "entStatus": "在营", "dom": "杭州市西湖区某路 1 号"}},
        "count": {"companyBranchCount": 2, "propertyIcpCount": 1, "zeroCount": 0},
    }},
}

RISKBIRD_DIMS = {
    "companyBranch": {"name": "companyBranch", "total": 2, "rows": [
        {"brName": "示例科技有限公司北京分公司", "brStatus": "在营", "entid": "BR1"}]},
    "companyInvestDirect": {"name": "companyInvestDirect", "total": 1, "rows": [
        {"entName": "示例投资有限公司", "entStatus": "在营"}]},
    "propertyIcp": {"name": "propertyIcp", "total": 1, "rows": [
        {"hostname": "example.com", "icpnum": "浙ICP备15000000号-1", "webname": "示例官网"}]},
    "propertyMiniprogram": {"name": "propertyMiniprogram", "total": 1, "rows": [
        {"name": "示例小程序", "cate": "工具"}]},
    "propertyApp": {"name": "propertyApp", "total": 1, "rows": [
        {"appname": "示例APP", "downloadCountLevel": "百万级"}]},
}


def test_aizhan_parsers():
    beian = aizhan.parse_beian(AIZHAN_CHA)
    assert beian["icp"] == "粤B2-20090059-5"          # 备案号前缀是汉字, 不能漏
    assert beian["nature"] == "企业"
    assert beian["name"] == "深圳市腾讯计算机系统有限公司"
    assert beian["audit_date"] == "2026-01-15"
    seo = aizhan.parse_seo(AIZHAN_CHA)
    assert seo["estimated_ip"] == "35280000"
    assert seo["domain_age"].startswith("31年")
    sites = aizhan.parse_same_ip(AIZHAN_DNS)
    assert [s["domain"] for s in sites] == ["www.qq.com", "www.ssdvd.net"]   # '-' 行被丢弃
    assert sites[0]["title"] == "腾讯网"


def test_chinaz_whois_parser_skips_nav_noise():
    info = chinaz.parse_whois(CHINAZ_WHOIS)
    assert info["registrar"] == "MarkMonitor"          # 不是导航里的"立即查询"
    assert info["registered"] == "1995年05月04日"
    assert "ns1.qq.com" in info["ns"]
    assert info["email"] == "abusecomplaints@markmonitor.com"


def test_chinaz_subdomain_and_icp_parsers():
    html = "<div>www.example.com mail.example.com example.com other.org</div>"
    subs = chinaz.parse_subdomains(html, "example.com")
    assert set(subs) == {"www.example.com", "mail.example.com"}
    icp = chinaz.parse_icp("<div>备案号 浙ICP备15000000号-1 暂无数据</div>")
    assert "浙ICP备15000000号-1" in icp["icp"] and icp["empty"] is True


def test_riskbird_profile_parses_basic_and_dimensions():
    """风鸟: fast-search → /api/ent/query → dimension/list 三个接口串起来。"""
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        calls.append(url)
        if "fast-search" in url:
            return httpx.Response(200, json={"code": 20000, "data": [
                {"entName": "示例科技有限公司", "entid": "ABC123", "entStatus": "在营"}]})
        if "/api/ent/query" in url:
            return httpx.Response(200, json=RISKBIRD_BASIC)
        if "dimension/list/" in url:
            dim = url.rsplit("/", 1)[-1]
            return httpx.Response(200, json={"code": 20000, "data": {
                "totalCount": RISKBIRD_DIMS[dim]["total"], "apiData": RISKBIRD_DIMS[dim]["rows"]}})
        return httpx.Response(404, json={"code": 404})

    with SourceClient("riskbird", "token=abc") as c:
        c._client = httpx.Client(transport=httpx.MockTransport(handler), verify=False,
                                 headers={"app-device": "WEB"})
        got = riskbird.search_company(c, "示例科技")
        assert got and got[0]["entid"] == "ABC123"
        q = riskbird.query_company(c, "示例科技有限公司")
        assert q["basic"]["uniscid"] == "91330100MA2XXXXX1A"
        assert q["counts"]["companyBranchCount"] == 2
        row = riskbird.dimension(c, q["order_no"], "propertyIcp")
        assert row["rows"][0]["hostname"] == "example.com"
    assert any("dimension/list/propertyIcp" in u for u in calls)


def test_source_client_reports_failure_without_raising():
    """源失败要如实记录 error, 不抛异常也不假装"无数据"。"""
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("dns fail")

    with SourceClient("chinaz", "a=b") as c:
        c._client = httpx.Client(transport=httpx.MockTransport(boom), verify=False)
        assert c.get("https://whois.chinaz.com/example.com") is None
        assert c.result.ok is False and "dns fail" in (c.result.error or "")


def test_source_client_retries_on_5xx():
    state = {"n": 0}

    def flaky(request: httpx.Request) -> httpx.Response:
        state["n"] += 1
        if state["n"] == 1:
            return httpx.Response(503, text="busy")
        return httpx.Response(200, text="ok")

    with SourceClient("chinaz", "a=b", delay=0) as c:
        c._client = httpx.Client(transport=httpx.MockTransport(flaky), verify=False)
        resp = c.get("https://whois.chinaz.com/example.com")
    assert resp is not None and resp.text == "ok" and state["n"] == 2


def test_html_text_strips_scripts():
    assert html_text("<div>a<script>x=1</script><b>b</b></div>") == "a b"


# ---------------- cookie 配置 ----------------

def test_source_cookie_from_config_and_env(monkeypatch):
    cfg = RangersConfig(sources=SourcesConfig(
        aizhan=SourceConfig(cookie=" PHPSESSID=x "), chinaz=SourceConfig(cookie="")))
    assert cfg.source_cookie("aizhan") == "PHPSESSID=x"
    monkeypatch.setenv("RANGERS_CHINAZ_COOKIE", "cz=1")
    assert cfg.source_cookie("chinaz") == "cz=1"
    monkeypatch.delenv("RANGERS_CHINAZ_COOKIE")
    assert cfg.source_cookie("chinaz") == ""


def test_available_sources_reports_configuration():
    cfg = RangersConfig(sources=SourcesConfig(riskbird=SourceConfig(cookie="token=1")))
    info = sources.available_sources(cfg)
    assert info["riskbird"]["configured"] is True and info["riskbird"]["cookie_len"] == 7
    assert info["aizhan"]["configured"] is False and info["aizhan"]["enabled"] is True


def test_example_config_documents_sources_section():
    root = Path(__file__).resolve().parent.parent
    text = (root / "rangers.example.toml").read_text(encoding="utf-8")
    assert "[sources.aizhan]" in text and "[sources.chinaz]" in text and "[sources.riskbird]" in text
    assert 'cookie = ""' in text          # 模板不留真 cookie


# ---------------- 编排 (全 mock, 无网络) ----------------

def _fake_cfg() -> RangersConfig:
    return RangersConfig(sources=SourcesConfig(
        aizhan=SourceConfig(cookie="az=1"), chinaz=SourceConfig(cookie="cz=1"),
        riskbird=SourceConfig(cookie="rb=1")))


@pytest.fixture()
def mock_sources(monkeypatch):
    """把三个源与 DNS/HTTP 探测全部替换成离线假实现。"""
    calls: dict = {"riskbird": 0, "aizhan": 0, "same_ip": 0, "probe": []}

    def fake_profile(cookie, company, **kw):
        calls["riskbird"] += 1
        return SourceResult(source="riskbird", data={
            "query": company,
            "matched": {"entName": company, "entid": "ABC123", "entStatus": "在营"},
            "basic": {"entName": company, "uniscid": "91330100MA2XXXXX1A", "personName": "张三",
                      "entStatus": "在营"},
            "counts": {"companyBranchCount": 1, "propertyIcpCount": 1},
            "dimensions": {k: RISKBIRD_DIMS[k] for k in RISKBIRD_DIMS},
        })

    def fake_domain_profile(cookie, domain, **kw):
        calls["aizhan"] += 1
        return SourceResult(source="aizhan", data={
            "domain": domain, "logged_in": True,
            "beian": {"icp": "浙ICP备15000000号-1", "nature": "企业", "name": "示例科技有限公司",
                      "audit_date": "2020-01-01"},
            "seo": {"estimated_ip": "1000"}})

    def fake_same_ip(cookie, target, **kw):
        calls["same_ip"] += 1
        return SourceResult(source="aizhan", data={"target": target, "total": 1, "sites": [
            {"domain": "neighbor.example.net", "title": "邻居站点", "br": "", "pr": ""}]})

    def fake_whois(cookie, domain, **kw):
        return SourceResult(source="chinaz", data={"domain": domain, "whois": {
            "registrar": "示例注册商", "registered": "2015年01月01日"}})

    def fake_collect(domain, **kw):
        from rangers.tools.subdomains import Subdomain

        return [Subdomain(name=f"www.{domain}", sources=["crt.sh"]),
                Subdomain(name=f"*.{domain}", sources=["certspotter"])]

    def fake_resolve(name):
        return {"example.com": "1.2.3.4", "www.example.com": "1.2.3.5",
                "neighbor.example.net": "1.2.3.6"}.get(name)

    def fake_analyze(client, host, engine, **kw):
        calls["probe"].append(host)
        return {"host": host, "alive": True,
                "origins": [{"scheme": "https", "status": 200, "title": f"{host} 登录",
                             "server": "nginx", "url": f"https://{host}/"}],
                "techs": ["nginx"], "secrets": [], "sensitive_paths":
                    [{"path": "/.git/HEAD", "label": "git 仓库泄露", "dangerous": True,
                      "evidence": "ref:"}]}

    monkeypatch.setattr(sources.riskbird, "profile", fake_profile)
    monkeypatch.setattr(sources.aizhan, "domain_profile", fake_domain_profile)
    monkeypatch.setattr(sources.aizhan, "same_ip", fake_same_ip)
    monkeypatch.setattr(sources.chinaz, "whois", fake_whois)
    monkeypatch.setattr(service.subdomains, "collect", fake_collect)
    monkeypatch.setattr(service.subdomains, "resolve", fake_resolve)
    monkeypatch.setattr(service, "_analyze_host", fake_analyze)
    monkeypatch.setattr(service, "load_config", _fake_cfg)
    return calls


def test_classify_inputs():
    assert service.classify("示例科技有限公司") == "company"
    assert service.classify("example.com") == "domain"
    assert service.classify("https://example.com/a/b") == "domain"
    assert service.classify("203.0.113.10") == "ip"


def test_run_recon_company_end_to_end(tmp_path, mock_sources):
    summary = service.run_recon(["示例科技有限公司"], tmp_path, depth=0, same_ip_limit=1,
                                delay=0)
    assert len(summary) == 1
    s = summary[0]
    assert s["kind"] == "company"
    out = Path(s["out_dir"])
    for name in ("report.md", "assets.csv", "assets.json", "candidates.json",
                 "company.json", "sources.json"):
        assert (out / name).is_file(), name

    company = json.loads((out / "company.json").read_text(encoding="utf-8"))
    assert company["basic"]["uniscid"] == "91330100MA2XXXXX1A"
    assert company["dimensions"]["propertyIcp"]["rows"][0]["hostname"] == "example.com"

    assets = json.loads((out / "assets.json").read_text(encoding="utf-8"))
    hosts = {a["host"] for a in assets["assets"]}
    assert "example.com" in hosts and "www.example.com" in hosts
    assert not any(h.startswith("*.") for h in hosts)        # 通配前缀已清理
    assert assets["assets"][0]["domain"] == "example.com"    # domain 列已填
    # 摸到 /证据: git 泄露 → high
    assert assets["counts"]["high"] >= 1

    report = (out / "report.md").read_text(encoding="utf-8")
    assert "统一社会信用代码" in report and "浙ICP备15000000号-1" in report
    assert "示例科技有限公司北京分公司" in report
    assert mock_sources["probe"], "应执行 HTTP 探活"

    csv_text = (out / "assets.csv").read_text(encoding="utf-8-sig")
    assert csv_text.splitlines()[0].startswith("host,domain,ip,sources")
    cands = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
    assert cands["candidates"] and cands["candidates"][0]["source"] == "recon"
    assert cands["candidates"][0]["target"] in hosts


def test_run_recon_reports_pipeline_progress(tmp_path, mock_sources):
    """progress 回调按流水线阶段回报 (桌面端总览据此点亮测绘流程)。"""
    seen: list[str] = []
    summary = service.run_recon(["example.com"], tmp_path, depth=0, same_ip_limit=1,
                                delay=0, progress=seen.append)
    assert summary[0]["counts"]["hosts"] >= 1
    order = [s for i, s in enumerate(seen) if s not in seen[:i]]
    assert order == ["intel", "icp", "subdomain", "sameip", "probe", "candidates"]


def test_run_recon_progress_callback_error_ignored(tmp_path, mock_sources):
    """进度回调抛异常不能中断测绘 (进度只是显示)。"""
    def boom(_stage):
        raise RuntimeError("回调炸了")

    summary = service.run_recon(["example.com"], tmp_path, depth=0, same_ip_limit=1,
                                delay=0, progress=boom)
    assert summary[0]["kind"] == "domain"


def test_run_recon_forwards_progress_to_single_target(tmp_path, mock_sources, monkeypatch):
    """run_recon 必须把 progress 透传进 _recon_one (多目标循环里也要带上)。"""
    captured: list = []
    real = service._recon_one

    def spy(*args, **kwargs):
        captured.append(kwargs.get("progress"))
        return real(*args, **kwargs)

    monkeypatch.setattr(service, "_recon_one", spy)
    seen: list[str] = []
    service.run_recon(["example.com", "1.2.3.4"], tmp_path, depth=0, same_ip_limit=1,
                      delay=0, progress=seen.append)
    assert captured == [seen.append, seen.append]


def test_run_recon_same_ip_expands_pool(tmp_path, mock_sources):
    """同 IP 反查发现的新域名会进池并探活 (可信公网 IP 才发起)。"""
    summary = service.run_recon(["example.com"], tmp_path, depth=0, same_ip_limit=1, delay=0)
    assets = json.loads((Path(summary[0]["out_dir"]) / "assets.json").read_text(encoding="utf-8"))
    hosts = {a["host"] for a in assets["assets"]}
    assert "neighbor.example.net" in hosts
    assert assets["same_ip"].get("1.2.3.4")


def test_run_recon_skips_fake_ip_for_same_ip(tmp_path, mock_sources, monkeypatch):
    """代理 fake-ip (198.18.0.0/15) 不做同 IP 反查, 并在报告里如实说明。"""
    monkeypatch.setattr(service.subdomains, "resolve", lambda name: "198.18.0.180")
    summary = service.run_recon(["example.com"], tmp_path, depth=0, same_ip_limit=3, delay=0)
    assert mock_sources["same_ip"] == 0
    assert any("fake-ip" in e for e in summary[0]["source_errors"])
    report = Path(summary[0]["out_dir"], "report.md").read_text(encoding="utf-8")
    assert "fake-ip" in report


def test_run_recon_records_source_errors(tmp_path, mock_sources, monkeypatch):
    """源不可用要写进 sources.json 与报告 (不静默降级)。"""
    monkeypatch.setattr(sources.riskbird, "profile", lambda *a, **kw: SourceResult(
        source="riskbird", ok=False, error="cookie 失效"))
    summary = service.run_recon(["示例科技有限公司"], tmp_path, depth=0, same_ip_limit=0, delay=0)
    assert any("cookie 失效" in e for e in summary[0]["source_errors"])
    sources_doc = json.loads(Path(summary[0]["out_dir"], "sources.json").read_text(encoding="utf-8"))
    assert sources_doc["errors"]
    report = Path(summary[0]["out_dir"], "report.md").read_text(encoding="utf-8")
    assert "cookie 失效" in report


def test_recon_cli_run_and_sources(tmp_path, mock_sources):
    runner = CliRunner()
    result = runner.invoke(recon_cli, ["run", "example.com", "--out", str(tmp_path),
                                       "--max-hosts", "10", "--same-ip", "0", "--delay", "0"])
    assert result.exit_code == 0, result.output
    assert "example.com" in result.output
    assert "报告:" in result.output

    listing = runner.invoke(recon_cli, ["sources"])
    assert listing.exit_code == 0
    assert "riskbird" in listing.output and "aizhan" in listing.output


def test_recon_module_registered():
    from rangers.modules import get

    spec = get("recon")
    assert spec is not None and spec.installed and spec.cli_group == "recon"
    assert "company-intel" in spec.capabilities


# ---------------- 子域多源收集 (真实 bug 的回归锁) ----------------

def test_subdomains_collect_multi_source_and_crtsh_encoding(monkeypatch):
    """crt.sh 的 `%.domain` 必须交给 httpx 编码 (裸 % 会让它匹配不到任何证书 → 永远 0 条)。"""
    import httpx

    from rangers.tools import subdomains

    urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        urls.append(url)
        if "crt.sh" in url:
            return httpx.Response(200, json=[{"name_value": "a.example.com\n*.b.example.com"}])
        if "certspotter" in url:
            return httpx.Response(200, json=[{"dns_names": ["c.example.com"]}])
        if "rapiddns" in url:
            return httpx.Response(200, text="<table>"
                                           "<tr><td>d.example.com</td><td>1.2.3.4</td></tr>"
                                           "<tr><td>other.org</td><td>9.9.9.9</td></tr></table>")
        if "hackertarget" in url:
            return httpx.Response(200, text="e.example.com,5.6.7.8\ngarbage-line\n")
        return httpx.Response(404)

    monkeypatch.setattr(subdomains, "_client", lambda proxy, timeout: httpx.Client(
        transport=httpx.MockTransport(handler), verify=False))

    report: dict = {}
    subs = subdomains.collect("example.com", report=report)
    names = {s.name for s in subs}
    assert names == {"a.example.com", "b.example.com", "c.example.com",
                     "d.example.com", "e.example.com"}     # other.org 被域过滤掉
    assert next(s for s in subs if s.name == "d.example.com").ip == "1.2.3.4"

    crtsh_url = next(u for u in urls if "crt.sh" in u)
    assert "q=%25.example.com" in crtsh_url, f"crt.sh 查询未编码: {crtsh_url}"
    assert report["crt.sh"].startswith("200") and report["_total"].endswith("个子域")


def test_subdomains_collect_survives_single_source_failure(monkeypatch):
    """单源挂掉/限速不影响其它源, 且失败原因如实记录。"""
    import httpx

    from rangers.tools import subdomains

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "crt.sh" in url:
            return httpx.Response(502, text="bad gateway")
        if "certspotter" in url:
            return httpx.Response(429, json={"code": "rate_limited"})
        if "rapiddns" in url:
            return httpx.Response(200, text="<tr><td>ok.example.com</td><td>1.1.1.1</td></tr>")
        raise httpx.ConnectError("boom")

    monkeypatch.setattr(subdomains, "_client", lambda proxy, timeout: httpx.Client(
        transport=httpx.MockTransport(handler), verify=False))
    report: dict = {}
    subs = subdomains.collect("example.com", report=report)
    assert [s.name for s in subs] == ["ok.example.com"]
    assert report["crt.sh"] == "HTTP 502"
    assert "429" in report["certspotter"] and "rate_limited" in report["certspotter"]
    assert "ConnectError" in report["hackertarget"]


def test_registrable_domain():
    assert service.registrable_domain("www.example.com") == "example.com"
    assert service.registrable_domain("a.b.example.com") == "example.com"
    assert service.registrable_domain("example.com") == "example.com"
    assert service.registrable_domain("*.x.example.com.cn") == "example.com.cn"
    assert service.registrable_domain("mail.gov.cn") == "mail.gov.cn"


# ---------------- 爱站反查 (公司名/备案号 → 名下域名) ----------------

# 真实抓下来的行: 数据列数与表头不一致 (缺"网站名称"), 按位置取会把公司名当域名
ICP_HTML = """
<table>
<tr><th>网站备案/许可证号</th><th>网站名称</th><th>网站域名</th><th>主办单位名称</th>
    <th>网站类型</th><th>审核时间</th><th>更新时间</th></tr>
<tr><td>粤B2-20090059-5 67</td><td>tcdnos.net</td><td>深圳市腾讯计算机系统有限公司</td>
    <td>企业</td><td>2020-08-02</td><td>2026-05-19</td></tr>
<tr><td>粤B2-20090059-5 43</td><td>brawlstars.cn</td><td>深圳市腾讯计算机系统有限公司</td>
    <td>企业</td><td>2020-05-25</td><td>2026-07-23</td></tr>
<tr><td>粤B2-20090059-5 99</td><td>other.cn</td><td>别的科技有限公司</td>
    <td>企业</td><td>2021-01-01</td><td>2021-01-02</td></tr>
<tr><td>广告位</td><td>sponsor.example</td></tr>
</table>
<div>推荐: 027dir.com leidou.com</div>
"""


def test_aizhan_parse_icp_rows_handles_column_shift():
    rows = aizhan.parse_icp_rows(ICP_HTML)
    domains = [r["domain"] for r in rows]
    assert "tcdnos.net" in domains and "brawlstars.cn" in domains
    assert all("公司" not in d for d in domains)          # 公司名不能当域名
    assert "027dir.com" not in domains                    # 表格外的推荐域名不算
    first = rows[0]
    assert first["unit"] == "深圳市腾讯计算机系统有限公司"
    assert first["icpno"] == "粤B2-20090059-5 67"

    filtered = aizhan.parse_icp_rows(ICP_HTML, unit_keyword="深圳市腾讯计算机系统有限公司")
    assert [r["domain"] for r in filtered] == ["tcdnos.net", "brawlstars.cn"]


def test_aizhan_icp_reverse_endpoint(monkeypatch):
    """反查: 备案号 → 名下域名 (mock 页面, 不联网)。"""
    import httpx

    from rangers.tools.sources import aizhan as az

    def handler(request: httpx.Request) -> httpx.Response:
        assert "reverse-icp" in str(request.url)
        return httpx.Response(200, text=ICP_HTML, headers={"content-type": "text/html"})

    fake = SourceClient("aizhan", "PHPSESSID=x", delay=0)
    fake._client = httpx.Client(transport=httpx.MockTransport(handler), verify=False)
    monkeypatch.setattr(az, "client", lambda cookie, **kw: fake)
    res = az.icp_reverse("PHPSESSID=x", "粤B2-20090059-5", by="icp",
                         unit_keyword="深圳市腾讯计算机系统有限公司")
    assert res.ok and res.data["domains"] == ["brawlstars.cn", "tcdnos.net"]
    fake.close()


def test_source_client_rate_limit_circuit_breaker():
    """连续空响应 (200 但 body 空 = 站点限流) → 熔断, 后续请求不再白打。"""
    import httpx

    from rangers.tools.sources.base import SourceClient

    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200, text="", headers={"content-type": "text/html"})

    with SourceClient("aizhan", "PHPSESSID=x", delay=0) as c:
        c._client = httpx.Client(transport=httpx.MockTransport(handler), verify=False)
        for _ in range(3):
            assert c.get("https://icp.aizhan.com/reverse-icp/?q=x") is None
        assert c.rate_limited is True
        before = len(calls)
        assert c.get("https://icp.aizhan.com/reverse-icp/?q=y") is None
        assert len(calls) == before, "熔断后不应再发请求"
    assert "限流" in (c.result.error or "")


def test_source_note_lists_all_three_sources():
    from rangers.modules.recon import ui_data

    note = ui_data._source_note({"contrib": {
        "riskbird": {"domains": 2, "dimensions": 8},
        "aizhan": {"domains": 5, "beian": 2, "same_ip_sites": 3, "reverse": ["粤B2-1(icp)→5"]},
        "chinaz": {"whois": 2},
        "subdomain_sources": {"example.com": {"rapiddns": "200 100 行"}},
    }})
    assert "风鸟" in note and "爱站" in note and "站长之家" in note and "rapiddns" in note
    assert ui_data._source_note({}) == ""


def test_recon_uses_aizhan_reverse(tmp_path, mock_sources, monkeypatch):
    """反查来的域名会进池, 并写进 coverage.contrib。"""
    from rangers.tools.sources.base import SourceResult as SR

    def fake_beian(cookie, domain, **kw):
        return SR(source="aizhan", data={"domain": domain, "logged_in": True,
                                         "beian": {"icp": "粤ICP备15000000号-1", "nature": "企业",
                                                   "name": "示例科技有限公司"},
                                         "seo": {}})

    def fake_reverse(cookie, query, **kw):
        assert query in ("粤ICP备15000000号-1", "示例科技有限公司")
        return SR(source="aizhan", data={"query": query, "by": kw.get("by", "icp"),
                                         "total": 2, "domains": ["extra1.com", "extra2.com"],
                                         "rows": [{"domain": "extra1.com", "unit": "示例科技有限公司"},
                                                  {"domain": "extra2.com", "unit": "示例科技有限公司"}]})

    monkeypatch.setattr(sources.aizhan, "domain_profile", fake_beian)
    monkeypatch.setattr(sources.aizhan, "icp_reverse", fake_reverse)
    summary = service.run_recon(["example.com"], tmp_path, depth=0, same_ip_limit=0, delay=0)
    assets = json.loads((Path(summary[0]["out_dir"]) / "assets.json").read_text(encoding="utf-8"))
    domains = {d["domain"] for d in assets["domains"]}
    assert {"example.com", "extra1.com", "extra2.com"} <= domains
    contrib = assets["coverage"]["contrib"]
    assert contrib["aizhan"]["reverse"] and contrib["aizhan"]["beian"] >= 1
    assert contrib["chinaz"]["whois"] >= 1


# ---------------- Cookie 有效性检测 (「配置 Cookie」弹窗的检测按钮) ----------------

def _mock_source(monkeypatch, module, handler):
    import httpx

    from rangers.tools.sources.base import SourceClient

    def factory(cookie, **kw):
        c = SourceClient(module.__name__.rsplit(".", 1)[-1], cookie, delay=0)
        c._client = httpx.Client(transport=httpx.MockTransport(handler), verify=False)
        return c

    monkeypatch.setattr(module, "client", factory)


def test_aizhan_check_valid_and_invalid(monkeypatch):
    import httpx

    from rangers.tools.sources import aizhan as az

    good = ("<html><body>1709808613@qq.com 普通会员 退出 备案信息 备案号： 粤B2-20090059-5 "
            "性质： 企业 名称： 深圳市腾讯计算机系统有限公司</body></html>")
    _mock_source(monkeypatch, az,
                 lambda req: httpx.Response(200, text=good, headers={"content-type": "text/html"}))
    res = az.check("PHPSESSID=x")
    assert res["ok"] and res["logged_in"] and "登录有效" in res["detail"]

    _mock_source(monkeypatch, az, lambda req: httpx.Response(
        200, text="<html>用户登录 快速注册</html>", headers={"content-type": "text/html"}))
    bad = az.check("PHPSESSID=expired")
    assert bad["ok"] is False and bad["logged_in"] is False and "未登录" in bad["detail"]


def test_aizhan_check_detects_rate_limit(monkeypatch):
    """200 + 空 body = 限流, 检测要能说出来 (而不是笼统失败)。"""
    import httpx

    from rangers.tools.sources import aizhan as az

    _mock_source(monkeypatch, az,
                 lambda req: httpx.Response(200, text="", headers={"content-type": "text/html"}))
    res = az.check("PHPSESSID=x")
    assert res["ok"] is False and "空响应" in res["detail"]


def test_chinaz_check_splits_login_state_and_whois(monkeypatch):
    """站长之家: 登录态与免登录 whois 能力分别报告。"""
    import httpx

    from rangers.tools.sources import chinaz as cz

    whois_html = ("<html><body>注册商: MarkMonitor 注册时间 1995年05月04日 "
                  "ns1.qq.com ns2.qq.com</body></html>")

    def handler(req: httpx.Request) -> httpx.Response:
        if "checklogin" in str(req.url):
            return httpx.Response(200, json={"code": 1, "data": None, "msg": "未登录"})
        return httpx.Response(200, text=whois_html, headers={"content-type": "text/html"})

    _mock_source(monkeypatch, cz, handler)
    res = cz.check("auth-token=undefined")
    assert res["ok"] is True and res["logged_in"] is False and res["whois_ok"] is True
    assert "未登录" in res["detail"] and "whois 可用" in res["detail"]

    def logged_in_handler(req: httpx.Request) -> httpx.Response:
        if "checklogin" in str(req.url):
            return httpx.Response(200, json={"code": 0, "data": {"uid": 1}, "msg": "ok"})
        return httpx.Response(200, text=whois_html, headers={"content-type": "text/html"})

    _mock_source(monkeypatch, cz, logged_in_handler)
    good = cz.check("auth-token=real")
    assert good["logged_in"] is True and "登录有效" in good["detail"]


def test_riskbird_check_uses_fast_search(monkeypatch):
    """口语名先经 fast-search 补全, 再查 /api/ent/query 判定登录+VIP。"""
    import httpx

    from rangers.tools.sources import riskbird as rb

    def handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "fast-search" in url:
            return httpx.Response(200, json={"code": 20000, "data": [
                {"entName": "腾讯科技（深圳）有限公司", "entid": "E2F", "entStatus": "在营"}]})
        if "/api/ent/query" in url:
            return httpx.Response(200, json={
                "state": 2, "orderNo": "WEB1",
                "vipInfo": {"status": "vip", "isVip": True, "vipEndTime": "2031-08-16"},
                "basicResult": {"apiData": {"list": {"jbxxInfo": {"entName": "腾讯科技（深圳）有限公司",
                                                                 "uniscid": "9144"}}}}})
        return httpx.Response(404)

    _mock_source(monkeypatch, rb, handler)
    res = rb.check("token=abc; userinfo=x")
    assert res["ok"] and res["logged_in"] and res["vip"] == "vip"
    assert "VIP 至 2031-08-16" in res["detail"]

    _mock_source(monkeypatch, rb, lambda req: httpx.Response(500, text="bad token"))
    bad = rb.check("token=expired")
    assert bad["ok"] is False and "无效或已过期" in bad["detail"]


# ---------------- 关联主体扩展 / 预算控制 ----------------

def test_recon_expands_related_subjects_with_group(tmp_path, mock_sources, monkeypatch):
    """关联主体扩展: 分支/对外投资/集团成员各查备案域名, 域名并进池。"""
    from rangers.tools.subdomains import Subdomain

    extended: list[str] = []

    def fake_profile(cookie, company, **kw):
        extended.append(company)
        dims = {}
        if company == "示例科技有限公司":
            dims = {"companyBranch": {"rows": [{"brName": "示例北京分公司"}]},
                    "companyInvestDirect": {"rows": [{"entName": "示例投资有限公司"}]},
                    "companyGroup": {"rows": [{"groupName": "示例集团",
                                               "parentName": "示例控股有限公司"}]},
                    "propertyIcp": {"rows": [{"hostname": "example.com"}]}}
        elif company == "示例北京分公司":
            dims = {"propertyIcp": {"rows": [{"hostname": "bj-example.com"}]}}
        elif company == "示例投资有限公司":
            dims = {"propertyIcp": {"rows": [{"hostname": "invest-example.com"}]}}
        elif company == "示例控股有限公司":
            dims = {"propertyIcp": {"rows": [{"hostname": "hold-example.com"}]}}
        return SourceResult(source="riskbird", data={
            "query": company, "matched": {"entName": company, "entid": "X"},
            "basic": {"entName": company, "uniscid": "91"}, "counts": {},
            "dimensions": dims})

    monkeypatch.setattr(sources.riskbird, "profile", fake_profile)
    monkeypatch.setattr(service.subdomains, "collect",
                        lambda domain, **kw: [Subdomain(name=f"www.{domain}", sources=["crt.sh"])])
    summary = service.run_recon(["示例科技有限公司"], tmp_path, depth=1, same_ip_limit=0, delay=0)
    assert set(extended) >= {"示例科技有限公司", "示例北京分公司", "示例投资有限公司",
                             "示例控股有限公司"}
    assets = json.loads((Path(summary[0]["out_dir"]) / "assets.json").read_text(encoding="utf-8"))
    domains = {d["domain"] for d in assets["domains"]}
    assert {"example.com", "bj-example.com", "invest-example.com",
            "hold-example.com"} <= domains
    assert assets["coverage"]["group"] == "示例集团"
    assert summary[0]["counts"]["related_subjects"] == 3


def test_recon_depth_zero_reports_unexpanded_subjects(tmp_path, mock_sources):
    """depth=0 时不静默: 明确提示还有多少关联主体没展开 (界面/报告能看到)。"""
    summary = service.run_recon(["示例科技有限公司"], tmp_path, depth=0, same_ip_limit=0, delay=0)
    assert any("未展开关联主体" in e for e in summary[0]["source_errors"])


def test_recon_respects_intel_budget(tmp_path, mock_sources, monkeypatch):
    """第三方源预算: 域名/根域超出上限时只采集前 N 个, 并如实说明。"""
    from rangers.tools.subdomains import Subdomain

    def fake_profile(cookie, company, **kw):
        rows = [{"hostname": "a.example.com"}, {"hostname": "b.example.com"},
                {"hostname": "www.example.net"}, {"hostname": "www.example.org"},
                {"hostname": "sub.example.io"}]
        return SourceResult(source="riskbird", data={
            "query": company, "matched": {"entName": company},
            "basic": {"entName": company, "uniscid": "91"}, "counts": {},
            "dimensions": {"propertyIcp": {"rows": rows}}})

    monkeypatch.setattr(sources.riskbird, "profile", fake_profile)
    seen_roots: list[str] = []

    def fake_collect(domain, **kw):
        seen_roots.append(domain)
        return [Subdomain(name=f"x.{domain}", sources=["crt.sh"])]

    monkeypatch.setattr(service.subdomains, "collect", fake_collect)
    summary = service.run_recon(["示例科技有限公司"], tmp_path, depth=0, same_ip_limit=0,
                                delay=0, domain_intel_limit=2, subdomain_root_limit=1)
    errs = " ".join(summary[0]["source_errors"])
    assert "只对前 2 个查了备案/whois" in errs
    assert "只对前 1 个做了子域收集" in errs          # 4 个根域只查了 1 个
    assert seen_roots == ["example.com"]
