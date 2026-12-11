from rangers.tools import websearch
from rangers.tools.payloadgen import DEPTH_CORE, LADDERS, depth_core, generate


def test_depth_core_covered_by_ladders():
    for vuln_class, core in DEPTH_CORE.items():
        techniques = {t for t, _ in LADDERS[vuln_class]}
        missing = set(core) - techniques
        assert not missing, f"{vuln_class} ladder missing core techniques: {missing}"


def test_generate_substitutes_param():
    payloads = generate("sqli", param_value="5")
    assert any(p.payload == "5 AND 1=1" for p in payloads)
    assert any(p.technique == "error" for p in payloads)
    assert any(p.technique == "time" for p in payloads)
    assert any(p.technique == "waf-bypass" for p in payloads)


def test_idor_ladder_bumps_ids():
    payloads = generate("idor", param_value="10")
    assert any(p.payload == "11" for p in payloads)
    assert any(p.payload == "9" for p in payloads)


BING_HTML = """
<html><body><ol>
<li class="b_algo"><h2><a href="https://github.com/user/cve-poc">CVE PoC repo</a></h2>
<p class="b_lineclamp">A great poc for the vulnerability</p></li>
<li class="b_algo"><h2><a href="https://example.com/blog">Analysis blog</a></h2>
<p>Deep dive analysis</p></li>
<li class="b_other"><h2><a href="https://junk">junk</a></h2></li>
</ol></body></html>
"""


def test_bing_parser():
    parser = websearch._BingParser()
    parser.feed(BING_HTML)
    assert len(parser.results) == 2
    assert parser.results[0]["url"] == "https://github.com/user/cve-poc"
    assert parser.results[0]["title"] == "CVE PoC repo"
    assert "great poc" in parser.results[0]["snippet"]


BAIDU_HTML = """
<html><body><div class="result c-container">
<h3 class="t"><a href="https://www.baidu.com/link?url=abc">CVE-2024 分析</a></h3>
</div></body></html>
"""


def test_baidu_parser():
    parser = websearch._BaiduParser()
    parser.feed(BAIDU_HTML)
    assert len(parser.results) == 1
    assert parser.results[0]["title"] == "CVE-2024 分析"


def test_provider_chain_fallback(monkeypatch):
    calls = []

    def failing(query, client):
        calls.append("bing")
        raise RuntimeError("network down")

    def working(query, client):
        calls.append("baidu")
        return [websearch.SearchResult("baidu", "t", "https://x/", "s")]

    monkeypatch.setitem(websearch.PROVIDERS, "bing", failing)
    monkeypatch.setitem(websearch.PROVIDERS, "baidu", working)
    provider, results = websearch.search("q")
    assert provider == "baidu"
    assert len(results) == 1
    assert calls == ["bing", "baidu"]


def test_all_providers_fail(monkeypatch):
    def failing(query, client):
        raise RuntimeError("down")

    monkeypatch.setitem(websearch.PROVIDERS, "bing", failing)
    monkeypatch.setitem(websearch.PROVIDERS, "baidu", failing)
    provider, results = websearch.search("q", providers=["bing", "baidu"])
    assert provider == "none"
    assert results == []
