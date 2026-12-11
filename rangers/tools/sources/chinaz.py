"""站长之家 (chinaz) 信息源 —— 域名信息 (whois) / 子域名 / 备案。

接口 (2026-09 实测, 需登录 cookie):
- whois:   GET https://whois.chinaz.com/<domain>      → 服务端渲染, 注册商/注册时间/过期/NS/状态
- 子域名:  GET https://tool.chinaz.com/subdomain/<domain>
- 备案:    GET https://icp.chinaz.com/<keyword>       (域名或公司名)
注意: 工具类页面的"结果表格"多为前端 JS + 一次性 token (generatetoken.js) 装载,
游客或缺少 token 时页面显示"暂无数据"。因此 whois 稳、备案/子域为 best-effort
(解析成功就取, 取不到就如实记 error, 由其他源补位)。
"""
from __future__ import annotations

import re
import time

from .base import SourceClient, SourceResult, html_text

WHOIS_BASE = "https://whois.chinaz.com"
TOOL_BASE = "https://tool.chinaz.com"
ICP_BASE = "https://icp.chinaz.com"

DOMAIN_RE = re.compile(r"\b([a-z0-9][a-z0-9\-]{0,50}\.(?:com|cn|net|org|com\.cn|net\.cn|"
                       r"org\.cn|cc|top|xyz|info|biz|vip|edu\.cn|gov\.cn))", re.I)


def client(cookie: str, *, timeout: float = 25.0, proxy: str | None = None,
           delay: float = 1.5) -> SourceClient:
    return SourceClient("chinaz", cookie, timeout=timeout, proxy=proxy, delay=delay,
                        headers={"accept": "text/html,application/xhtml+xml,*/*"})


# 页面导航/按钮文本, 解析字段时要排除 (否则 "注册商" 会匹配到 "立即查询")
_NOISE = ("立即查询", "查询", "反查", "注册人", "注册局", "注册商查询", "更多", "暂无", "加载中")


def _clean(value: str | None) -> str | None:
    if not value:
        return None
    value = value.strip()
    if not value or any(n == value or value.startswith(n) for n in _NOISE):
        return None
    return value


def parse_whois(html: str) -> dict:
    """解析 whois 页: 注册商/注册时间/过期时间/更新时间/域名年龄/NS/状态。

    页面上 "注册商" 一词在导航里也出现 (立即查询/注册人反查), 故取值后要过滤噪音词。
    """
    text = html_text(html)
    out: dict = {"registrar": None, "registered": None, "expires": None, "updated": None,
                 "age": None, "ns": [], "status": None, "email": None}
    for m in re.finditer(r"注册商[:：]?\s*([^\s]{2,40})", text):
        val = _clean(m.group(1))
        if val:
            out["registrar"] = val
            break
    for key, pattern in (
        ("registered", r"注册时间\s*([0-9]{4}年[0-9]{1,2}月[0-9]{1,2}日|[0-9]{4}-[0-9]{2}-[0-9]{2})"),
        ("expires", r"过期时间\s*([0-9]{4}年[0-9]{1,2}月[0-9]{1,2}日|[0-9]{4}-[0-9]{2}-[0-9]{2})"),
        ("updated", r"更新时间\s*([0-9]{4}年[0-9]{1,2}月[0-9]{1,2}日|[0-9]{4}-[0-9]{2}-[0-9]{2})"),
        ("age", r"域名年龄\s*([0-9]{1,3}\s*年[0-9]{0,2}\s*[天月]?)"),
        ("email", r"([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})"),
    ):
        m = re.search(pattern, text)
        if m:
            out[key] = m.group(1).strip()
    ns = re.findall(r"\b(ns\d?\.[a-z0-9\-]+\.[a-z]{2,})\b", text, re.I)
    out["ns"] = sorted(set(n.lower() for n in ns))[:8]
    return out


def parse_subdomains(html: str, domain: str) -> list[str]:
    """从子域名页提取 `<host>.<domain>` 形式的主机名 (页面内出现即为候选)。"""
    found = {h.lower() for h in re.findall(rf"([a-z0-9_\-\.]+\.{re.escape(domain)})", html, re.I)}
    return sorted(h for h in found if h != domain and not h.startswith("."))


def parse_icp(html: str) -> dict:
    """从备案页提取备案号与可能的域名列表 (best-effort)。"""
    text = html_text(html)
    icps = sorted(set(re.findall(r"([\u4e00-\u9fa5]{0,6}ICP备[0-9]{6,12}号(?:-[0-9]{1,3})?)", text)))
    domains = sorted(set(d.lower() for d in DOMAIN_RE.findall(text)
                         if "chinaz.com" not in d.lower()))
    empty = "暂无数据" in text or "立即查询" in text
    return {"icp": icps[:10], "domains": domains[:60], "empty": empty}


def whois(cookie: str, domain: str, *, timeout: float = 25.0, proxy: str | None = None,
          delay: float = 1.5) -> SourceResult:
    with client(cookie, timeout=timeout, proxy=proxy, delay=delay) as c:
        if not c.configured:
            c.result.ok = False
            c.result.error = "未配置 cookie ([sources.chinaz] 或 RANGERS_CHINAZ_COOKIE)"
            return c.result
        resp = c.get(f"{WHOIS_BASE}/{domain}")
        if resp is None:
            return c.result
        info = parse_whois(resp.text)
        c.result.data = {"domain": domain, "whois": info}
        if not info.get("registrar") and not info.get("registered"):
            c.result.ok = False
            c.result.error = "未解析到 whois 字段 (页面改版或需登录)"
        return c.result


def subdomains(cookie: str, domain: str, *, timeout: float = 25.0, proxy: str | None = None,
               delay: float = 1.5) -> SourceResult:
    with client(cookie, timeout=timeout, proxy=proxy, delay=delay) as c:
        if not c.configured:
            c.result.ok = False
            c.result.error = "未配置 cookie ([sources.chinaz] 或 RANGERS_CHINAZ_COOKIE)"
            return c.result
        resp = c.get(f"{TOOL_BASE}/subdomain/{domain}")
        if resp is None:
            return c.result
        hosts = parse_subdomains(resp.text, domain)
        c.result.data = {"domain": domain, "subdomains": hosts, "total": len(hosts)}
        if not hosts:
            c.result.ok = False
            c.result.error = "子域名表格由前端 token 装载, 未在 HTML 中发现主机名"
        return c.result


def icp(cookie: str, keyword: str, *, timeout: float = 25.0, proxy: str | None = None,
        delay: float = 1.5) -> SourceResult:
    """备案查询 (keyword 可以是域名, 也可以是公司名)。"""
    with client(cookie, timeout=timeout, proxy=proxy, delay=delay) as c:
        if not c.configured:
            c.result.ok = False
            c.result.error = "未配置 cookie ([sources.chinaz] 或 RANGERS_CHINAZ_COOKIE)"
            return c.result
        resp = c.get(f"{ICP_BASE}/{keyword}")
        if resp is None:
            return c.result
        info = parse_icp(resp.text)
        c.result.data = {"keyword": keyword, **info}
        if info["empty"]:
            c.result.ok = False
            c.result.error = "页面返回空结果 (需前端 token / 游客限制)"
        return c.result


LOGIN_CHECK_URL = "https://uc.chinaz.com/api/open/checklogin"


def check(cookie: str, *, sample: str = "qq.com", timeout: float = 25.0,
          proxy: str | None = None) -> dict:
    """检测站长之家 cookie: 用官方登录态接口 + 一次 whois 判定可用性。

    返回 {ok, logged_in, detail, latency_ms, whois_ok}。
    注意: 子域名/备案结果表格需要**登录态**, whois 免登录即可用 —— 两者分开报。
    """
    started = time.time()
    out = {"source": "chinaz", "ok": False, "logged_in": False, "whois_ok": False,
           "detail": "", "latency_ms": 0}
    with client(cookie, timeout=timeout, proxy=proxy, delay=0) as c:
        if not c.configured:
            out["detail"] = "未填写 cookie"
            return out
        data = c.get_json(LOGIN_CHECK_URL, params={"p": "pc", "f": "tools"})
        if isinstance(data, dict):
            out["logged_in"] = data.get("code") == 0 and bool(data.get("data"))
            out["detail"] = "登录有效" if out["logged_in"] else \
                f"未登录 ({data.get('msg') or 'checklogin 返回未登录'})"
        elif data is None:
            out["detail"] = c.result.error or "登录检测失败"
        # whois 免登录能力单独确认 (子域/备案表格才有登录要求)
        w = c.get(f"{WHOIS_BASE}/{sample}")
        if w is not None:
            info = parse_whois(w.text)
            out["whois_ok"] = bool(info.get("registered") or info.get("registrar"))
            out["latency_ms"] = int((time.time() - started) * 1000)
            if out["whois_ok"]:
                out["ok"] = True
                extra = f"whois 可用 ({info.get('registered') or info.get('registrar')})"
                out["detail"] = f"{out['detail']} · {extra}" if out["detail"] else extra
        if not out["whois_ok"] and not out["detail"]:
            out["detail"] = "whois 与登录检测都失败 (cookie 可能失效或站点异常)"
    return out
