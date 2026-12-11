"""外部信息源 (原创实现, 复用浏览器登录态 cookie)。

当前支持:
- `riskbird`  风鸟企业查询: 公司名 → 工商信息 / 分支机构 / 对外投资 / 网站备案(域名) / 小程序 / APP / 软著
- `aizhan`    爱站: 域名备案 + SEO 指标 + 同 IP 反查
- `chinaz`    站长之家: 域名 whois + 子域名 + 备案(域名/公司名)

配置: rangers.toml

    [sources.aizhan]
    cookie = "..."

也可用环境变量 `RANGERS_AIZHAN_COOKIE` / `RANGERS_CHINAZ_COOKIE` / `RANGERS_RISKBIRD_COOKIE`。
所有查询都是**只读**公开数据查询 (登录态仅用于绕过站点自身的登录墙), 不做任何写操作。
"""
from __future__ import annotations

from .base import SourceClient, SourceResult, html_text

__all__ = ["SourceClient", "SourceResult", "html_text", "aizhan", "chinaz", "riskbird",
           "available_sources", "source_client"]


def __getattr__(name: str):
    """懒加载子模块 (避免 import 时把 httpx client 都建出来)。"""
    if name in ("aizhan", "chinaz", "riskbird"):
        import importlib

        return importlib.import_module(f"{__name__}.{name}")
    raise AttributeError(name)


def source_client(name: str, cookie: str, **kw) -> SourceClient:
    """按名字取源客户端 (统一入口)。"""
    module = __getattr__(name)
    return module.client(cookie, **kw)


def available_sources(cfg) -> dict[str, dict]:
    """各源可用性体检 (从配置读 cookie, 不发请求)。"""
    out: dict[str, dict] = {}
    for name in ("aizhan", "chinaz", "riskbird"):
        src = cfg.sources.get(name)
        cookie = cfg.source_cookie(name)
        out[name] = {"configured": bool(cookie),
                     "enabled": bool(src.enabled) if src else False,
                     "cookie_len": len(cookie)}
    return out
