"""CVE 联网后端 (CIRCL + NVD) + 本地缓存: 解析、版本过滤、缓存命中、失败降级。

vulnify 本地快照 (1.96GB) 已改为可选: 缺失时 CveDb 自动走联网后端。
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from rangers.tools import cve as cve_mod
from rangers.tools.cve import (CveDb, _OnlineBackend, _match_version_online, _has_poc_hint,
                               _cpe_product_candidates, _parse_affected_versions)


class _FakeResponse:
    def __init__(self, payload, status=200):
        self._payload = payload
        self.status_code = status

    def json(self):
        return self._payload


class _FakeClient:
    """上下文管理器式假 httpx client: 记录请求, 按 url 返回预置响应。"""

    def __init__(self, handler):
        self.handler = handler
        self.calls: list[str] = []
        self.params_seen: list[dict | None] = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get(self, url, params=None):
        self.calls.append(url)
        self.params_seen.append(params)
        return self.handler(url, params)


def _patch_client(backend: _OnlineBackend, handler) -> _FakeClient:
    fake = _FakeClient(handler)
    backend._client = lambda: fake   # type: ignore[method-assign]
    return fake


NVD_PAYLOAD = {
    "vulnerabilities": [
        {"cve": {
            "id": "CVE-2020-1111",
            "descriptions": [{"lang": "en", "value": "nginx resolver off-by-one heap overflow"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
            "references": [{"url": "https://www.exploit-db.com/exploits/12345"}],
            "configurations": [{"nodes": [{"cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
                 "versionStartIncluding": "0.1.0", "versionEndExcluding": "1.20.0"}]}]}],
        }},
        {"cve": {
            "id": "CVE-2021-2222",
            "descriptions": [{"lang": "en", "value": "unrelated vendored lib issue"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 5.3}}]},
            "references": [],
            "configurations": [],
        }},
    ]
}

CIRCL_PAYLOAD = [
    {"id": "CVE-2019-3333", "summary": "chanzhi cms directory traversal",
     "cvss": 7.5, "references": ["https://github.com/xx/chanzhi-poc"]},
]


def _cve5_doc(cve_id: str, summary: str, refs: tuple = (), versions: tuple = (),
              score: float | None = None) -> dict:
    """CIRCL 新格式里的 CVE5 文档 (cvelistv5 body) 构造器。"""
    adp = ([{"metrics": [{"cvssV3_1": {"baseScore": score, "baseSeverity": "HIGH"}}]}]
           if score is not None else [])
    return {
        "cveMetadata": {"cveId": cve_id},
        "containers": {
            "cna": {
                "descriptions": [{"lang": "en", "value": summary}],
                "references": [{"url": u} for u in refs],
                "affected": [{"versions": [{"status": "affected", "version": v}
                                           for v in versions]}],
            },
            "adp": adp,
        },
    }


def _nvd_only(url, params=None):
    """CIRCL 空命中 (真实场景之一) → 流程落到 NVD。"""
    if "circl.lu" in url:
        return _FakeResponse([])
    return _FakeResponse(NVD_PAYLOAD)


def test_online_backend_parses_nvd_with_version_filter(tmp_path):
    backend = _OnlineBackend(cache_path=tmp_path / "cache.sqlite")
    fake = _patch_client(backend, _nvd_only)

    # nginx 1.18.0 落在受影响区间 → 两个 CVE 都返回 (第二个无版本约束视为命中)
    hits = backend.analyze_product("nginx", "1.18.0", limit=10)
    ids = {h.cve_id for h in hits}
    assert "CVE-2020-1111" in ids
    first = next(h for h in hits if h.cve_id == "CVE-2020-1111")
    assert first.score == 9.8 and first.severity == "CRITICAL"
    assert first.public_poc is True            # exploit-db 引用
    assert first.summary.startswith("nginx resolver")
    # 排序: 高分在前
    assert hits[0].cve_id == "CVE-2020-1111"
    assert any("services.nvd.nist.gov" in u for u in fake.calls)


def test_online_backend_version_out_of_range_excluded(tmp_path):
    backend = _OnlineBackend(cache_path=tmp_path / "cache.sqlite")
    _patch_client(backend, _nvd_only)
    hits = backend.analyze_product("nginx", "1.25.0", limit=10)
    ids = {h.cve_id for h in hits}
    assert "CVE-2020-1111" not in ids            # 1.25.0 ≥ 1.20.0 不受影响


def test_online_backend_caches_and_reuses(tmp_path):
    backend = _OnlineBackend(cache_path=tmp_path / "cache.sqlite")
    fake = _patch_client(backend, _nvd_only)
    backend.analyze_product("nginx", "1.18.0", limit=10)
    calls_after_first = len(fake.calls)
    assert calls_after_first >= 1

    # 第二个实例读同一个缓存 → 不再发请求
    backend2 = _OnlineBackend(cache_path=tmp_path / "cache.sqlite")
    fake2 = _patch_client(backend2, lambda url, params: _FakeResponse({}))
    hits = backend2.analyze_product("nginx", "1.18.0", limit=10)
    assert fake2.calls == []                     # 纯缓存命中
    assert any(h.cve_id == "CVE-2020-1111" for h in hits)


def test_online_backend_network_failure_degrades(tmp_path):
    """网络不可达 → 返回空而不是抛异常 (CVE 阶段降级, 不阻塞流程)。"""
    backend = _OnlineBackend(cache_path=tmp_path / "cache.sqlite")

    def boom(url, params=None):
        raise ConnectionError("no route to host")

    _patch_client(backend, boom)
    assert backend.analyze_product("nginx", "1.18.0") == []
    assert backend.search_text("nginx resolver") == []


def test_circl_fallback_used_when_nvd_empty(tmp_path):
    """NVD 无结果 (如限速/无命中) → 回落 CIRCL 产品检索。"""
    backend = _OnlineBackend(cache_path=tmp_path / "cache.sqlite")

    def handler(url, params=None):
        if "circl.lu" in url:
            return _FakeResponse(CIRCL_PAYLOAD)
        return _FakeResponse({"vulnerabilities": []})

    fake = _patch_client(backend, handler)
    hits = backend.analyze_product("chanzhi", None, limit=5)
    assert [h.cve_id for h in hits] == ["CVE-2019-3333"]
    assert hits[0].score == 7.5
    assert hits[0].public_poc is True            # github poc 引用
    assert any("circl.lu" in u for u in fake.calls)


def test_cvedb_routes_to_online_when_no_local_snapshot(tmp_path, monkeypatch):
    """无本地快照时 CveDb 自动走联网后端 (旧行为是抛 FileNotFoundError)。"""
    monkeypatch.setattr(cve_mod, "find_vulnify_db", lambda *a, **kw: None)
    db = CveDb(cache_path=tmp_path / "cache.sqlite")
    assert db.mode == "online"
    _patch_client(db.backend, lambda url, params: _FakeResponse(NVD_PAYLOAD))
    hits = db.analyze_product("nginx", "1.18.0")
    assert any(h.cve_id == "CVE-2020-1111" for h in hits)
    db.close()


def test_poc_hint_requires_exploit_semantics():
    assert _has_poc_hint("https://www.exploit-db.com/exploits/1") is True
    assert _has_poc_hint("https://github.com/a/b-poc") is True
    assert _has_poc_hint("https://github.com/a/b") is False      # 仓库本身不算
    assert _has_poc_hint("https://example.com/advisory") is False


def test_match_version_online_boundaries():
    m = [{"vulnerable": True, "versionStartIncluding": "1.0",
          "versionEndExcluding": "2.0"}]
    assert _match_version_online("1.5", m) is True
    assert _match_version_online("2.0", m) is False
    assert _match_version_online(None, m) is True      # 版本未知不排除
    assert _match_version_online("1.5", []) is True


# ---------------------------------------------------------------- 真实联网修复的回归

def test_match_version_online_exact_version_criteria():
    """无区间的精确版本 CPE 必须精确比较 (旧实现直接判 True, 是 nginx 1.18.0 误报源)。"""
    exact = [{"vulnerable": True, "criteria": "cpe:2.3:a:nginx:nginx:0.7.64:*:*:*:*:*:*:*"}]
    assert _match_version_online("0.7.64", exact) is True
    assert _match_version_online("1.18.0", exact) is False
    # criteria 版本通配 ('*') 且无区间 → 全版本命中
    wild = [{"vulnerable": True, "criteria": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*"}]
    assert _match_version_online("1.18.0", wild) is True


def test_match_version_online_product_filter():
    """同一 CVE 的 cpeMatch 常混多个组件; 指定 product 时不能被别的组件区间带偏。"""
    mixed = [
        {"vulnerable": True, "criteria": "cpe:2.3:a:other:lib:*:*:*:*:*:*:*:*",
         "versionStartIncluding": "1.0", "versionEndIncluding": "9.9"},
        {"vulnerable": True, "criteria": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
         "versionStartIncluding": "1.0", "versionEndExcluding": "1.2"},
    ]
    assert _match_version_online("5.0", mixed) is True
    assert _match_version_online("5.0", mixed, product="nginx") is False


def test_cpe_product_candidates_maps_display_names():
    """展示名 → CPE product token (NVD virtualMatchString 需要单 token)。"""
    assert _cpe_product_candidates("nginx") == ["nginx"]
    assert _cpe_product_candidates("Apache HTTP Server")[0] == "http_server"
    assert _cpe_product_candidates("Microsoft IIS")[0] == "internet_information_services"


def test_affected_versions_text_parsing():
    """CVE5 affected.version 文本 (through/before/区间/精确/n-a) → 判定。"""
    assert _parse_affected_versions(["through 1.6.2"], "1.18.0") is False
    assert _parse_affected_versions(["through 1.6.2"], "1.5.0") is True
    assert _parse_affected_versions(["0.5.6 - 1.13.2"], "1.18.0") is False
    assert _parse_affected_versions(["0.5.6 - 1.13.2"], "1.0.0") is True
    assert _parse_affected_versions(["before 1.20.0"], "1.18.0") is True
    assert _parse_affected_versions(["before 1.20.0"], "1.20.0") is False
    assert _parse_affected_versions(["n/a"], "1.18.0") is None      # 无版本证据
    assert _parse_affected_versions([], "1.18.0") is None


def test_nvd_structured_cpe_query_used_for_product(tmp_path):
    """有版本的产品查询走 NVD virtualMatchString (服务端按 cpeMatch 区间过滤)。"""
    backend = _OnlineBackend(cache_path=tmp_path / "cache.sqlite")
    fake = _patch_client(backend, _nvd_only)
    backend.analyze_product("nginx", "1.18.0", limit=10)
    nvd_params = [p for u, p in zip(fake.calls, fake.params_seen)
                  if "services.nvd.nist.gov" in u]
    assert nvd_params, "应至少发一次 NVD 请求"
    assert nvd_params[0].get("virtualMatchString") == "cpe:2.3:a:*:nginx:1.18.0"
    assert "keywordSearch" not in nvd_params[0]      # 不再把版本拼进关键词 (会 0 命中)


CIRCL_V5_PAYLOAD = {
    "results": {
        "cvelistv5": [
            ["cve-2011-4968", _cve5_doc("CVE-2011-4968", "nginx http proxy module MITM",
                                        versions=["through 1.6.2"])],
            ["cve-2021-1111", _cve5_doc("CVE-2021-1111", "nginx resolver off-by-one",
                                        refs=["https://github.com/x/y-poc"],
                                        versions=["before 1.20.0"], score=8.1)],
        ],
        # nvd bucket 与 cvelistv5 重复 (真实响应就是这样) → 必须去重
        "nvd": [["cve-2021-1111", _cve5_doc("CVE-2021-1111", "nginx resolver off-by-one",
                                            refs=["https://github.com/x/y-poc"],
                                            versions=["before 1.20.0"], score=8.1)]],
    },
    "total_count": 2, "page_size": 10, "page": 1,
}


def test_circl_new_nested_payload_parsed_and_version_filtered(tmp_path):
    """CIRCL 2024 起返回 {results:{cvelistv5,nvd}} 嵌套格式 (旧代码只认扁平 list → 永远空)。"""
    backend = _OnlineBackend(cache_path=tmp_path / "cache.sqlite")

    def handler(url, params=None):
        if "circl.lu" in url:
            return _FakeResponse(CIRCL_V5_PAYLOAD)
        return _FakeResponse({"vulnerabilities": []})

    _patch_client(backend, handler)
    hits = backend.analyze_product("nginx", "1.18.0", limit=10)
    assert [h.cve_id for h in hits] == ["CVE-2021-1111"]     # 1.6.2 那条被版本证据排除
    assert hits[0].score == 8.1 and hits[0].severity == "HIGH"
    assert hits[0].public_poc is True


def test_circl_new_payload_without_version_keeps_all(tmp_path):
    backend = _OnlineBackend(cache_path=tmp_path / "cache.sqlite")

    def handler(url, params=None):
        if "circl.lu" in url:
            return _FakeResponse(CIRCL_V5_PAYLOAD)
        return _FakeResponse({"vulnerabilities": []})

    _patch_client(backend, handler)
    ids = {h.cve_id for h in backend.analyze_product("nginx", None, limit=10)}
    assert ids == {"CVE-2011-4968", "CVE-2021-1111"}          # 去重后两条都在


def test_offline_empty_result_not_cached(tmp_path):
    """断网/异常的空结果不得写缓存 (否则 7 天 TTL 内一直是空)。"""
    backend = _OnlineBackend(cache_path=tmp_path / "cache.sqlite")

    def boom(url, params=None):
        raise ConnectionError("no route to host")

    _patch_client(backend, boom)
    assert backend.analyze_product("nginx", "1.18.0") == []

    backend2 = _OnlineBackend(cache_path=tmp_path / "cache.sqlite")
    fake2 = _patch_client(backend2, _nvd_only)
    hits = backend2.analyze_product("nginx", "1.18.0")
    assert fake2.calls, "空结果被缓存了 → 第二次不再发请求"
    assert any(h.cve_id == "CVE-2020-1111" for h in hits)


def test_answered_empty_result_is_cached(tmp_path):
    """服务端明确应答"无命中"时照常缓存 (与断网区分), 第二次不再请求。"""
    backend = _OnlineBackend(cache_path=tmp_path / "cache.sqlite")

    def empty(url, params=None):
        return _FakeResponse({"vulnerabilities": []})

    _patch_client(backend, empty)
    assert backend.analyze_product("nown-product", "1.0") == []

    backend2 = _OnlineBackend(cache_path=tmp_path / "cache.sqlite")
    fake2 = _patch_client(backend2, empty)
    assert backend2.analyze_product("nown-product", "1.0") == []
    assert fake2.calls == []


def test_transient_timeout_retries_once_and_does_not_cache(tmp_path, monkeypatch):
    """NVD 超时重试一次 (否则一次抖动 = 假"无 CVE"); 仍失败则空结果不落缓存。"""
    monkeypatch.setattr(cve_mod, "NVD_RETRY_DELAY", 0)
    backend = _OnlineBackend(cache_path=tmp_path / "cache.sqlite")

    def boom(url, params=None):
        raise TimeoutError("read timeout")

    fake = _patch_client(backend, boom)
    assert backend.analyze_product("nginx", "1.18.0") == []
    nvd_calls = [u for u in fake.calls if "services.nvd.nist.gov" in u]
    assert len(nvd_calls) >= 2, "超时后应重试一次"

    backend2 = _OnlineBackend(cache_path=tmp_path / "cache.sqlite")
    fake2 = _patch_client(backend2, _nvd_only)
    assert backend2.analyze_product("nginx", "1.18.0"), "失败的空结果被缓存了"
    assert fake2.calls


def test_nvd_rate_limited_falls_back_to_circl(tmp_path):
    """NVD 429 (无名额限速) → CIRCL 接管, 不抛异常。"""
    backend = _OnlineBackend(cache_path=tmp_path / "cache.sqlite")

    def handler(url, params=None):
        if "circl.lu" in url:
            return _FakeResponse(CIRCL_V5_PAYLOAD)
        return _FakeResponse({}, status=429)

    _patch_client(backend, handler)
    hits = backend.analyze_product("nginx", None, limit=10)
    assert {h.cve_id for h in hits} == {"CVE-2011-4968", "CVE-2021-1111"}


def test_rate_limited_empty_result_is_not_cached(tmp_path):
    """限速导致的空结果不得写缓存 (冷却期内第二次仍需真去查)。"""
    backend = _OnlineBackend(cache_path=tmp_path / "cache.sqlite")
    _patch_client(backend, lambda url, params=None: _FakeResponse({}, status=429))
    assert backend.analyze_product("nginx", None) == []

    backend2 = _OnlineBackend(cache_path=tmp_path / "cache.sqlite")
    fake2 = _patch_client(backend2, _nvd_only)
    assert backend2.analyze_product("nginx", "1.18.0")
    assert fake2.calls

