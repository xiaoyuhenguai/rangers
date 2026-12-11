from __future__ import annotations

import json
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import quote_plus

import httpx

DEFAULT_PROVIDERS = ["bing", "baidu", "github"]


@dataclass
class SearchResult:
    provider: str
    title: str
    url: str
    snippet: str


class _BingParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.results: list[dict] = []
        self._in_algo = 0
        self._cur: dict | None = None
        self._capture = None
        self._buf: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        cls = a.get("class") or ""
        if tag == "li" and "b_algo" in cls:
            self._in_algo += 1
            self._cur = {}
        elif self._in_algo and tag == "h2":
            self._capture = "title"
            self._buf = []
        elif self._in_algo and self._capture == "title" and tag == "a" and a.get("href"):
            self._cur = self._cur or {}
            self._cur["url"] = a["href"]
        elif self._in_algo and tag == "p" and not self._cur.get("snippet"):
            self._capture = "snippet"
            self._buf = []

    def handle_data(self, data):
        if self._capture:
            self._buf.append(data)

    def handle_endtag(self, tag):
        if tag == "h2" and self._capture == "title":
            self._cur["title"] = "".join(self._buf).strip()
            self._capture = None
        elif tag == "p" and self._capture == "snippet":
            if self._cur is not None and not self._cur.get("snippet"):
                self._cur["snippet"] = "".join(self._buf).strip()[:300]
            self._capture = None
        elif tag == "li" and self._in_algo:
            self._in_algo -= 1
            if self._cur and self._cur.get("url"):
                self.results.append(self._cur)
            self._cur = None


class _BaiduParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.results: list[dict] = []
        self._in_h3 = False
        self._buf: list[str] = []
        self._pending_url: str | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "h3":
            self._in_h3 = True
            self._buf = []
        elif self._in_h3 and tag == "a" and a.get("href", "").startswith("http"):
            self._pending_url = a["href"]

    def handle_data(self, data):
        if self._in_h3:
            self._buf.append(data)

    def handle_endtag(self, tag):
        if tag == "h3":
            self._in_h3 = False
            title = "".join(self._buf).strip()
            if title and self._pending_url:
                self.results.append({"title": title, "url": self._pending_url, "snippet": ""})
            self._pending_url = None


def _search_bing(query: str, client: httpx.Client) -> list[SearchResult]:
    resp = client.get(f"https://www.bing.com/search?q={quote_plus(query)}&count=20")
    resp.raise_for_status()
    parser = _BingParser()
    parser.feed(resp.text)
    return [SearchResult("bing", r.get("title", ""), r["url"], r.get("snippet", ""))
            for r in parser.results]


def _search_baidu(query: str, client: httpx.Client) -> list[SearchResult]:
    resp = client.get(f"https://www.baidu.com/s?wd={quote_plus(query)}")
    resp.raise_for_status()
    parser = _BaiduParser()
    parser.feed(resp.text)
    return [SearchResult("baidu", r["title"], r["url"], r.get("snippet", ""))
            for r in parser.results]


def _search_github(query: str, client: httpx.Client) -> list[SearchResult]:
    resp = client.get(
        "https://api.github.com/search/repositories",
        params={"q": query, "per_page": 10, "sort": "stars"},
    )
    resp.raise_for_status()
    items = resp.json().get("items", [])
    return [SearchResult("github", it.get("full_name", ""), it.get("html_url", ""),
                         (it.get("description") or "")[:200] + f" [stars:{it.get('stargazers_count', 0)}]")
            for it in items]


PROVIDERS = {"bing": _search_bing, "baidu": _search_baidu, "github": _search_github}


def search(query: str, *, providers: list[str] | None = None, proxy: str | None = None,
           timeout: float = 15.0) -> tuple[str, list[SearchResult]]:
    """Run provider chain; return (provider_used, results). Single source failure falls through."""
    errors: list[str] = []
    for name in providers or DEFAULT_PROVIDERS:
        fn = PROVIDERS.get(name)
        if fn is None:
            continue
        try:
            with httpx.Client(proxy=proxy, verify=False, timeout=timeout,
                              headers={"user-agent": "Mozilla/5.0 rangers/0.1",
                                       "accept-language": "zh-CN,zh;q=0.9,en;q=0.8"},
                              follow_redirects=True) as client:
                results = fn(query, client)
            if results:
                return name, results
            errors.append(f"{name}: 0 results")
        except Exception as exc:
            errors.append(f"{name}: {type(exc).__name__}: {str(exc)[:100]}")
    return "none", []


def record_search(ws: Path, query: str, provider: str, results: list[SearchResult]) -> Path:
    out_dir = ws / "evidence" / "websearch"
    out_dir.mkdir(parents=True, exist_ok=True)
    import time as _time
    path = out_dir / f"{int(_time.time())}-{provider}.json"
    path.write_text(json.dumps({
        "query": query, "provider": provider,
        "results": [r.__dict__ for r in results],
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def search_poc(cve_id: str, *, proxy: str | None = None) -> tuple[str, list[SearchResult]]:
    queries = [
        f"{cve_id} poc site:github.com",
        f"{cve_id} 漏洞利用",
    ]
    for q in queries:
        provider, results = search(q, providers=["bing", "baidu"], proxy=proxy)
        if results:
            return provider, results
    return "none", []
