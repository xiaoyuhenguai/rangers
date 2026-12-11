"""外部信息源客户端 (原创实现): 复用浏览器登录态 cookie 做只读查询。

设计约定:
- 每个源一个模块 (`aizhan` / `chinaz` / `riskbird`), 暴露 `*_query()` 函数返回结构化 dict;
- cookie 由 `SourcesConfig` 提供 (rangers.toml `[sources.*]` 或 `RANGERS_<NAME>_COOKIE`);
- 源不可用/改版/被限速时**如实记录 error**, 不静默降级成"无数据";
- 全部查询只读 (GET/POST 查询接口), 调用间隔由 `delay` 控制, 避免触发风控。
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

import httpx

DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/126.0 Safari/537.36")


@dataclass
class SourceResult:
    """单次源查询结果: 数据 + 证据 URL + 失败原因 (三态可辨)。"""

    source: str
    ok: bool = True
    error: str | None = None
    urls: list[str] = field(default_factory=list)
    data: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"source": self.source, "ok": self.ok, "error": self.error,
                "urls": self.urls, "data": self.data}


class SourceClient:
    """带登录态 cookie 的低频 HTTP 客户端 (每源一个实例)。

    内建**空响应熔断**: 某些站点 (实测爱站) 被限流时仍返回 HTTP 200 但 body 为空,
    连着几次空响应后本客户端直接停用该源, 避免继续白打并让上层如实报"疑似限流"。
    """

    MAX_EMPTY_STREAK = 3

    def __init__(self, name: str, cookie: str = "", *, timeout: float = 20.0,
                 proxy: str | None = None, delay: float = 1.0,
                 headers: dict | None = None):
        self.name = name
        self.cookie = (cookie or "").strip()
        self.delay = max(0.0, delay)
        base_headers = {"user-agent": DEFAULT_UA, "accept-language": "zh-CN,zh;q=0.9"}
        if self.cookie:
            base_headers["cookie"] = self.cookie
        base_headers.update(headers or {})
        self._client = httpx.Client(proxy=proxy, trust_env=False, verify=False, timeout=timeout,
                                    follow_redirects=True, headers=base_headers)
        self.result = SourceResult(source=name)
        self._last = 0.0
        self._empty_streak = 0
        self.rate_limited = False

    # ---- 生命周期 ----
    def __enter__(self) -> SourceClient:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        try:
            self._client.close()
        except Exception:
            pass

    @property
    def configured(self) -> bool:
        return bool(self.cookie)

    def _throttle(self) -> None:
        if self.delay <= 0:
            return
        gap = time.monotonic() - self._last
        if gap < self.delay:
            time.sleep(self.delay - gap)
        self._last = time.monotonic()

    def _fail(self, where: str, detail: str) -> None:
        self.result.ok = False
        self.result.error = f"{where}: {detail}"

    # ---- 请求 ----
    def request(self, method: str, url: str, *, retries: int = 1, **kw) -> httpx.Response | None:
        """发一次请求; 网络异常/5xx 时重试一次, 仍失败返回 None 并记 error。

        第三方站点偶发 5xx/连接重置很常见 (实测站长之家 whois 会偶现), 不重试就会
        把"这次失败"误记成"没有数据"。
        """
        from rangers.core.jobs import check_job_cancelled
        check_job_cancelled()
        if self.rate_limited:
            self._fail(url, f"{self.name} 已被判定限流, 本轮跳过该源")
            return None
        last = ""
        for attempt in range(retries + 1):
            check_job_cancelled()
            self._throttle()
            if attempt == 0:
                self.result.urls.append(url)
            try:
                resp = self._client.request(method, url, **kw)
            except Exception as exc:
                last = f"{type(exc).__name__}: {exc}"
                continue
            if resp.status_code >= 500 or resp.status_code == 429:
                last = f"HTTP {resp.status_code}"
                time.sleep(self.delay or 1.0)
                continue
            if resp.status_code >= 400:
                self._fail(url, f"HTTP {resp.status_code}")
                return None
            # 200 但空 body: 站点限流的常见表现, 连续几次就熔断
            if not resp.content and "html" in (resp.headers.get("content-type") or ""):
                self._empty_streak += 1
                if self._empty_streak >= self.MAX_EMPTY_STREAK:
                    self.rate_limited = True
                    self._fail(url, f"{self.name} 连续 {self._empty_streak} 次空响应 — "
                                    "疑似被限流, 本轮停用该源 (稍后重试或降低频率)")
                else:
                    self._fail(url, f"{self.name} 返回空响应 (疑似限流 {self._empty_streak}/"
                                    f"{self.MAX_EMPTY_STREAK})")
                return None
            self._empty_streak = 0
            return resp
        self._fail(url, f"重试{retries}次仍失败 ({last})" if last else "请求失败")
        return None

    def get(self, url: str, **kw) -> httpx.Response | None:
        return self.request("GET", url, **kw)

    def post(self, url: str, **kw) -> httpx.Response | None:
        return self.request("POST", url, **kw)

    def get_json(self, url: str, **kw) -> dict | list | None:
        resp = self.get(url, **kw)
        if resp is None:
            return None
        try:
            return resp.json()
        except Exception as exc:
            self._fail(url, f"非 JSON 响应: {exc}")
            return None

    def post_json(self, url: str, payload: dict, **kw) -> dict | list | None:
        resp = self.post(url, json=payload, **kw)
        if resp is None:
            return None
        try:
            return resp.json()
        except Exception as exc:
            self._fail(url, f"非 JSON 响应: {exc}")
            return None


def html_text(html: str) -> str:
    """HTML → 纯文本 (去脚本/样式/标签, 压缩空白), 供正则解析。"""
    import re

    text = re.sub(r"<script.*?</script>|<style.*?</style>", " ", html, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", text).strip()
