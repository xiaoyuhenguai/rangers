"""协议自动选择 (wire_api = "auto")：哪个能用用哪个，不需要用户点按钮，也不阻塞对话。

为什么是后台探测: 推理模型一次 1-token 的探针也可能要 10s+，放在发消息路径上会像卡死。
所以策略是 ——
1. 首次构建模型: 有结论就用结论，没有就**先按 chat 走**，同时后台各打一次
   `/chat/completions` 与 `/responses`，把能用的那个写回自定义厂商 (`llm-providers.json`)；
2. 新增/改动厂商时同样在后台探一次，多数情况下第一条消息之前结论已经就绪；
3. 判定顺序先 chat（兼容面最大）；401/402/403/429 说明端点存在、只是账号/额度/限流问题，
   保持 chat 不做无谓切换；两个都不通也保持 chat（默认协议）。

结论按 (base_url, model) 缓存在进程内，写入 store 后下次启动直接命中。
"""
from __future__ import annotations

import threading

import httpx

_CACHE: dict[tuple[str, str], str] = {}
_INFLIGHT: set[tuple[str, str]] = set()
_LOCK = threading.Lock()


def _key(provider, model: str) -> tuple[str, str]:
    return str(provider.url or "").rstrip("/"), str(model or "")


def cached_wire_api(provider, model: str) -> str | None:
    """已知结论则返回 chat/responses，未知返回 None。"""
    return _CACHE.get(_key(provider, model))


def _probe(url: str, payload: dict, api_key: str, timeout: float) -> int | None:
    try:
        resp = httpx.post(url, json=payload, timeout=timeout, verify=False,
                          headers={"Authorization": f"Bearer {api_key}",
                                   "Content-Type": "application/json",
                                   "User-Agent": "rangers-desktop"})
        return resp.status_code
    except Exception:
        return None


def _persist(provider, choice: str) -> None:
    """自定义厂商把结论写回 store（内置厂商只做进程内缓存，不偷偷改 rangers.toml）。"""
    try:
        from rangers.llm.provider_store import list_custom, upsert

        base = str(provider.url or "").rstrip("/")
        match = next(((name, rec) for name, rec in list_custom().items()
                      if str(rec.get("url") or "").rstrip("/") == base), None)
        if match is None:
            return
        name, rec = match
        if (rec.get("wire_api") or "chat") == choice:
            return
        upsert(name, rec.get("url", ""), rec.get("api_key", ""),
               models=rec.get("models") or [], wire_api=choice,
               reasoning_effort=rec.get("reasoning_effort") or "")
    except Exception:
        pass


def resolve_wire_api(provider, model: str, api_key: str, *, timeout: float = 20.0) -> str:
    """同步探测（后台线程/测试用）；有缓存直接返回。"""
    key = _key(provider, model)
    if key in _CACHE:
        return _CACHE[key]
    base = key[0]

    chat_status = _probe(f"{base}/chat/completions",
                         {"model": model, "messages": [{"role": "user", "content": "hi"}],
                          "max_tokens": 1}, api_key, timeout)
    if chat_status is not None and chat_status < 400:
        choice = "chat"
    elif chat_status in (401, 402, 403, 429):
        # 端点存在，只是账号/额度/限流：切协议救不了，保持默认
        choice = "chat"
    else:
        responses_status = _probe(f"{base}/responses",
                                  {"model": model, "input": "hi",
                                   "max_output_tokens": 16, "store": False}, api_key, timeout)
        choice = "responses" if (responses_status is not None and responses_status < 400) else "chat"

    _CACHE[key] = choice
    _persist(provider, choice)
    return choice


def schedule(provider, model: str, api_key: str) -> None:
    """后台探一次并写回；同一 (url, model) 只跑一个线程，不阻塞调用方。"""
    key = _key(provider, model)
    if key in _CACHE or key in _INFLIGHT or not key[0] or not api_key:
        return
    with _LOCK:
        if key in _INFLIGHT:
            return
        _INFLIGHT.add(key)

    def work():
        try:
            resolve_wire_api(provider, model, api_key)
        finally:
            with _LOCK:
                _INFLIGHT.discard(key)

    threading.Thread(target=work, daemon=True, name="wire-api-probe").start()
