from __future__ import annotations

import time
from pathlib import Path
from urllib.parse import urlparse

import httpx

from rangers.config import RangersConfig
from rangers.core.scope import ScopeGuard
from rangers.core.state import StateRepo, new_id
from rangers.core.requests import Request
from rangers.core.traffic import persist_exchange

BODY_CAP = 2_000_000
IDEMPOTENT = ("GET", "HEAD")
_HTTP_CACHES: dict[str, object] = {}


def _http_cache(repo: StateRepo, cfg: RangersConfig):
    """幂等请求缓存 (跨运行复用)。ttl<=0 时不启用。"""
    ttl = cfg.runtime.http_cache_ttl_seconds
    if ttl <= 0:
        return None, 0
    from rangers.core.cache import SqliteCache, cache_path
    key = str(cache_path(repo.db_path))
    cache = _HTTP_CACHES.get(key)
    if cache is None:
        cache = SqliteCache(key, namespace="http")
        _HTTP_CACHES[key] = cache
    return cache, ttl


def _request_key(method: str, url: str, headers, session: str, cookies) -> str:
    from rangers.core.cache import digest
    if isinstance(headers, dict):
        norm = sorted((str(k).lower(), str(v)) for k, v in headers.items())
    else:
        norm = sorted((str(k).lower(), str(v)) for k, v in (headers or []))
    try:
        cookie_jar = sorted((c.name, c.value) for c in (cookies or []))
    except AttributeError:
        cookie_jar = []
    return digest({"method": method.upper(), "url": url, "headers": norm,
                   "session": session, "cookies": cookie_jar})


def build_client(cfg: RangersConfig, *, proxy: str | None = None) -> httpx.Client:
    return httpx.Client(
        proxy=proxy or cfg.proxy.target,
        verify=cfg.runtime.verify_ssl,
        timeout=15.0,
        follow_redirects=False,
        headers={"user-agent": "rangers/0.1"},
    )


def send(
    repo: StateRepo,
    ws: Path,
    cfg: RangersConfig,
    method: str,
    url: str,
    *,
    purpose: str = "http probe",
    guard: ScopeGuard | None = None,
    client: httpx.Client | None = None,
    consume: bool = True,
    source: str = "http",
    trusted: int = 1,
    body: str | bytes | None = None,
    headers: dict[str, str] | list[tuple[str, str]] | None = None,
    session: str = "anonymous",
) -> dict:
    """Guarded HTTP request: scope check -> approval -> send -> evidence + traffic."""
    from rangers.core.runtime import check_cancelled
    check_cancelled()
    method = method.upper()
    # 幂等 GET/HEAD 命中缓存直接返回 (缓存条目只可能来自本工作区此前已过门禁的请求)
    cache, cache_ttl = _http_cache(repo, cfg)
    cache_key = None
    if cache is not None and method in IDEMPOTENT and not body:
        from rangers.tools.sessions import restore_cookies
        try:
            cached_cookies, _ = restore_cookies(repo, session)
        except ValueError:
            cached_cookies = None
        cache_key = _request_key(method, url, headers, session, cached_cookies)
        hit = cache.get(cache_key)
        if isinstance(hit, dict) and "status" in hit:
            repo.add_event("http.cache_hit", {"method": method, "url": url, "purpose": purpose,
                                              "traffic": hit.get("traffic_id")})
            return {**hit, "cache_hit": True}
    guard = guard or ScopeGuard(repo, cfg.runtime.dangerous_path_regex,
                                          enforce=cfg.runtime.scope_enforce)
    decision = guard.check(method, url, purpose=purpose, consume=consume)
    if not decision.allowed:
        return {"blocked": True, "reason": decision.reason, "risk": decision.risk}

    own_client = client is None
    client = client or build_client(cfg)
    from rangers.tools.sessions import restore_cookies, save_cookies
    try:
        cookies, identity = restore_cookies(repo, session)
    except ValueError as exc:
        if own_client:
            client.close()
        return {"blocked": True, "reason": str(exc)}
    client.cookies = cookies
    parsed = urlparse(url)
    started = time.monotonic()
    try:
        built = client.build_request(
            method.upper(), url,
            content=body.encode("utf-8") if isinstance(body, str) else body,
            headers=headers,
        )
        captured = Request(method.upper(), str(built.url), tuple(built.headers.multi_items()), built.content, session, identity)
        resp = client.send(built, stream=True)
        if resp.is_stream_consumed:
            wire_body = resp.content
        else:
            wire_body = b"".join(resp.iter_raw())
            decoded = httpx.Response(resp.status_code, headers=resp.headers.multi_items(), content=wire_body,
                                      request=resp.request, extensions=resp.extensions)
            resp.close()
            resp = decoded
        save_cookies(repo, session, client.cookies)
        elapsed_ms = int((time.monotonic() - started) * 1000)
    except httpx.HTTPError as exc:
        if own_client:
            client.close()
        captured = locals().get("captured") or Request(method.upper(), url,
            tuple(headers.items() if isinstance(headers, dict) else headers or []),
            body.encode("utf-8") if isinstance(body, str) else body or b"")
        tid = persist_exchange(repo, ws, captured, status=None, source=source, trusted=trusted)
        return {"blocked": False, "error": str(exc) or type(exc).__name__,
                "url": url, "traffic_id": tid}

    resp_text = resp.text[:BODY_CAP] if resp.text else ""
    tid = persist_exchange(repo, ws, captured, status=resp.status_code,
                           response_headers=resp.headers.multi_items(), response_body=resp.content,
                           elapsed_ms=elapsed_ms, source=source, trusted=trusted,
                           raw_response=(f"{resp.http_version} {resp.status_code} {resp.reason_phrase}\r\n" +
                               "\r\n".join(f"{k}: {v}" for k, v in resp.headers.multi_items()) + "\r\n\r\n").encode("latin-1") + wire_body)
    check_cancelled()
    evidence_dir = repo.db.execute("SELECT evidence_dir FROM traffic WHERE id=?", (tid,)).fetchone()["evidence_dir"]
    repo.add_event("http.probe", {"traffic": tid, "method": method.upper(), "url": url,
                                  "status": resp.status_code, "purpose": purpose})
    if own_client:
        client.close()
    result = {
        "blocked": False,
        "status": resp.status_code,
        "reason": resp.reason_phrase,
        "url": str(resp.url),
        "headers": dict(resp.headers),
        "text": resp_text,
        "elapsed_ms": elapsed_ms,
        "traffic_id": tid,
        "evidence_dir": evidence_dir,
    }
    if cache is not None and cache_key is not None:
        cache.put(cache_key, result, ttl=cache_ttl)
    return result


def _render_request(method: str, url: str, headers: dict | None, body: str | None) -> str:
    lines = [f"{method.upper()} {url}"]
    for k, v in (headers or {}).items():
        lines.append(f"{k}: {v}")
    return "\n".join(lines) + "\n\n" + (body or "")


def _render_response(resp: httpx.Response, text: str) -> str:
    lines = [f"{resp.http_version} {resp.status_code} {resp.reason_phrase}"]
    for k, v in resp.headers.items():
        lines.append(f"{k}: {v}")
    return "\n".join(lines) + "\n\n" + text
