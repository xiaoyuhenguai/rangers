"""爱站 (aizhan) 信息源 —— 域名备案 / SEO 指标 / 同 IP 反查。

接口 (2026-09 实测, 需登录 cookie; 普通会员即可):
- 域名综合:  GET https://www.aizhan.com/cha/<domain>/     → 备案号/性质/名称 + SEO 指标
- 同 IP 反查: GET https://dns.aizhan.com/<domain|ip>/     → 该 IP 上的站点表 (序号/域名/标题/BR/PR)
提示: 爱站多数工具页需登录, 未登录会返回登录页 (cookie 失效时 `ok=False` + error)。

注: 爱站的 ICP 专用子域 (icp.aizhan.com) 当前返回空体, 故备案信息从 /cha/ 页面解析。
"""
from __future__ import annotations

import re
import time

from .base import SourceClient, SourceResult, html_text

BASE = "https://www.aizhan.com"
DNS_BASE = "https://dns.aizhan.com"
ICP_BASE = "https://icp.aizhan.com"


def client(cookie: str, *, timeout: float = 20.0, proxy: str | None = None,
           delay: float = 1.5) -> SourceClient:
    # referer 必须有: 爱站 ICP/反查 页缺 referer 会返回空体 (踩过)
    return SourceClient("aizhan", cookie, timeout=timeout, proxy=proxy, delay=delay,
                        headers={"accept": "text/html,application/xhtml+xml,*/*",
                                 "referer": BASE + "/"})


def _logged_in(html: str) -> bool:
    """登录态判断: 出现用户名/退出 或 会员字样 → 已登录。"""
    text = html_text(html)
    return "退出" in text or "普通会员" in text or "会员中心" in text


def parse_beian(html: str) -> dict:
    """解析 /cha/ 页面里的备案信息块。

    实测原文形如: `备案信息 备案号： 粤B2-20090059-5 性质： 企业 名称： 深圳市腾讯计算机系统有限公司
    审核时间： 2026-01-15` (备案号前缀是省级简称汉字, 字符类必须放行中文)。
    """
    text = html_text(html)
    out: dict = {"icp": None, "nature": None, "name": None, "audit_date": None}
    m = re.search(r"备案号[:：]\s*([\u4e00-\u9fa5A-Za-z0-9\-]{4,30})", text)
    if m:
        out["icp"] = m.group(1)
    m = re.search(r"性质[:：]\s*([^\s]{1,10})", text)
    if m:
        out["nature"] = m.group(1)
    m = re.search(r"名称[:：]\s*([^\s]{2,40})", text)
    if m:
        out["name"] = m.group(1)
    m = re.search(r"审核时间[:：]\s*([0-9]{4}[-/年][0-9]{1,2}[-/月][0-9]{1,2})", text)
    if m:
        out["audit_date"] = m.group(1)
    return out


def parse_seo(html: str) -> dict:
    """解析 SEO 基础指标与域名年龄 (取不到留 None, 不猜)。"""
    text = html_text(html)
    out: dict = {"baidu_weight": None, "sogou_weight": None, "indexed": None,
                 "estimated_ip": None, "estimated_pv": None, "domain_age": None,
                 "created": None, "title": None}
    m = re.search(r"<title>(.*?)</title>", html, re.S | re.I)
    if m:
        out["title"] = re.sub(r"\s+", " ", m.group(1)).strip()[:80]
    for key, pattern in (
        ("baidu_weight", r"百度权重[:：]?\s*([0-9]{1,2})"),
        ("sogou_weight", r"(?:360权重|搜狗权重)[:：]?\s*([0-9]{1,2})"),
        ("indexed", r"百度收录[:：]?\s*([0-9,]{1,12})"),
        ("estimated_ip", r"预估日均IP[≈=]?\s*([0-9,]{1,12})"),
        ("estimated_pv", r"预估日均PV[≈=]?\s*([0-9,]{1,12})"),
        ("domain_age", r"年龄[:：]\s*([0-9]{1,3}\s*年[0-9]{0,2}\s*月?[0-9]{0,2}\s*日?)"),
        ("created", r"创建于([0-9]{4}年[0-9]{2}月[0-9]{2}日)"),
    ):
        m = re.search(pattern, text)
        if m:
            out[key] = m.group(1).replace(",", "").strip()
    return out


def parse_same_ip(html: str) -> list[dict]:
    """解析 dns.aizhan.com 的站点表 → [{domain, title, br, pr}]。"""
    rows = []
    for row in re.findall(r"<tr[^>]*>(.*?)</tr>", html, re.S | re.I):
        cells = [re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", c)).strip()
                 for c in re.findall(r"<td[^>]*>(.*?)</td>", row, re.S | re.I)]
        if len(cells) < 3 or not cells[0].isdigit():
            continue
        domain = cells[1].strip()
        if not domain or domain == "-":
            continue
        rows.append({"domain": domain.lower(), "title": cells[2] if len(cells) > 2 else "",
                     "br": cells[3] if len(cells) > 3 else "",
                     "pr": cells[4] if len(cells) > 4 else ""})
    return rows


# 反查结果表格语义 (官网表头): 网站备案/许可证号 | 网站名称 | 网站域名 | 主办单位名称 | 网站类型 | 审核时间 | 更新时间
# ⚠️ 实测数据行可能比表头少列 (缺"网站名称"), 所以**不能按位置取值** —— 见 parse_icp_rows。
ICP_COLUMNS = ("icpno", "webname", "domain", "unit", "enttype", "shdate", "upddate")

_DOMAIN_CELL_RE = re.compile(r"^[a-z0-9][a-z0-9\-\.]{0,80}\.(?:com|cn|net|org|cc|top|xyz|vip|biz|info|"
                             r"com\.cn|net\.cn|org\.cn|gov\.cn|edu\.cn|me|io|ai|co)$", re.I)
_UNIT_HINTS = ("公司", "中心", "集团", "工作室", "协会", "协会", "研究院", "医院", "大学",
               "学校", "银行", "店", "厂", "部", "局", "厅", "委员会", "事务所", "合作社")
_ICPNO_RE = re.compile(r"[\u4e00-\u9fa5A-Za-z]{0,4}(?:ICP|B2|备)[备料]?[- ]?[0-9]{4,12}号?(?:[- ][0-9]{1,4})?")


def parse_icp_rows(html: str, *, unit_keyword: str | None = None) -> list[dict]:
    """解析 icp.aizhan.com/reverse-icp 的结果表。

    页面里还有广告/推荐域名 (全局正则会混入无关域名), 所以只认表格行;
    且**按内容识别列**: 域名列取"看起来是域名"的单元格, 主办单位列取含单位特征词的单元格
    (实测数据行的列数与表头不一致, 按位置取会把公司名当域名)。
    """
    rows: list[dict] = []
    for row in re.findall(r"<tr[^>]*>(.*?)</tr>", html, re.S | re.I):
        cells = [re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", c)).strip()
                 for c in re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", row, re.S | re.I)]
        cells = [c for c in cells if c and c != "-"]
        if len(cells) < 2:
            continue
        domain = ""
        for cell in cells:
            candidate = cell.split()[0].lower() if " " in cell else cell.lower()
            if _DOMAIN_CELL_RE.match(candidate) and "aizhan.com" not in candidate:
                domain = candidate
                break
        if not domain:
            continue
        unit = next((c for c in cells if any(h in c for h in _UNIT_HINTS)), "")
        icpno = next((c for c in cells if _ICPNO_RE.search(c)), "")
        if unit_keyword:
            # 行内任一单元格与关键词互相包含即认为同主体 (单元格偶尔截断)
            hay = " ".join(cells)
            if unit_keyword not in hay and unit not in unit_keyword:
                continue
        dates = [c for c in cells if re.match(r"^[0-9]{4}[-/年][0-9]{1,2}", c)]
        rows.append({"domain": domain, "unit": unit, "icpno": icpno,
                     "webname": "", "enttype": next((c for c in cells if c in ("企业", "个人",
                                                                               "政府", "事业单位")), ""),
                     "shdate": dates[0] if dates else "", "upddate": dates[-1] if dates else ""})
    return rows


def domain_profile(cookie: str, domain: str, *, timeout: float = 20.0,
                   proxy: str | None = None, delay: float = 1.5) -> SourceResult:
    """域名 → 备案 + SEO (不查同IP, 需要时单独调 same_ip)。"""
    with client(cookie, timeout=timeout, proxy=proxy, delay=delay) as c:
        if not c.configured:
            c.result.ok = False
            c.result.error = "未配置 cookie ([sources.aizhan] 或 RANGERS_AIZHAN_COOKIE)"
            return c.result
        resp = c.get(f"{BASE}/cha/{domain}/")
        if resp is None:
            return c.result
        html = resp.text
        c.result.data = {"domain": domain, "beian": parse_beian(html), "seo": parse_seo(html),
                         "logged_in": _logged_in(html)}
        if not c.result.data["beian"]["icp"] and not c.result.data["logged_in"]:
            c.result.ok = False
            c.result.error = "未登录 (cookie 失效): 爱站工具页需登录态"
        return c.result


def same_ip(cookie: str, target: str, *, timeout: float = 20.0, proxy: str | None = None,
            delay: float = 1.5, limit: int = 50) -> SourceResult:
    """IP 反查 (也接受域名): 同 IP 上的站点列表。"""
    with client(cookie, timeout=timeout, proxy=proxy, delay=delay) as c:
        if not c.configured:
            c.result.ok = False
            c.result.error = "未配置 cookie ([sources.aizhan] 或 RANGERS_AIZHAN_COOKIE)"
            return c.result
        resp = c.get(f"{DNS_BASE}/{target}/")
        if resp is None:
            return c.result
        sites = parse_same_ip(resp.text)
        c.result.data = {"target": target, "sites": sites[:limit], "total": len(sites)}
        if not sites:
            c.result.ok = False
            c.result.error = "未解析到同 IP 站点 (可能无数据或页面改版)"
        return c.result


def icp_lookup(cookie: str, domain: str, *, timeout: float = 25.0, proxy: str | None = None,
               delay: float = 1.5) -> SourceResult:
    """域名 → 备案详情 + 该备案号的历史记录域名 (爱站 ICP 页)。

    注意: 必须带 `referer: https://www.aizhan.com/`, 否则页面返回空体 (早期误判为"接口无效")。
    """
    with client(cookie, timeout=timeout, proxy=proxy, delay=delay) as c:
        if not c.configured:
            c.result.ok = False
            c.result.error = "未配置 cookie ([sources.aizhan] 或 RANGERS_AIZHAN_COOKIE)"
            return c.result
        resp = c.get(f"{ICP_BASE}/{domain}/")
        if resp is None:
            return c.result
        beian = parse_beian(resp.text)
        rows = parse_icp_rows(resp.text)
        domains = sorted({r["domain"] for r in rows})
        c.result.data = {"domain": domain, "beian": beian, "history": rows[:100],
                         "domains": domains, "total": len(domains)}
        if not beian.get("icp") and not domains:
            c.result.ok = False
            c.result.error = "未解析到备案信息 (页面结构变化或需登录)"
        return c.result


def icp_reverse(cookie: str, query: str, *, by: str = "icp", unit_keyword: str | None = None,
                timeout: float = 30.0, proxy: str | None = None, delay: float = 1.5,
                limit: int = 200) -> SourceResult:
    """反查: 按备案号(by='icp') 或 按主办单位名(by='unit') → 该主体名下备案域名列表。

    `q=粤B2-20090059-5&t=icp&o=domain` 这种反查是"公司名/备案号 → 名下全部域名"的关键通道。
    按单位名反查匹配可能不精确, 传 unit_keyword 时按主办单位列过滤。
    """
    with client(cookie, timeout=timeout, proxy=proxy, delay=delay) as c:
        if not c.configured:
            c.result.ok = False
            c.result.error = "未配置 cookie ([sources.aizhan] 或 RANGERS_AIZHAN_COOKIE)"
            return c.result
        t = "icp" if by == "icp" else "unit"
        resp = c.get(f"{ICP_BASE}/reverse-icp/", params={"q": query, "t": t, "o": "domain"})
        if resp is None:
            return c.result
        rows = parse_icp_rows(resp.text, unit_keyword=unit_keyword)
        domains = sorted({r["domain"] for r in rows})
        c.result.data = {"query": query, "by": by, "rows": rows[:limit],
                         "domains": domains[:limit], "total": len(domains)}
        if not domains:
            c.result.ok = False
            c.result.error = "反查无结果 (无该备案号/单位数据, 或需登录)"
        return c.result


def check(cookie: str, *, sample: str = "qq.com", timeout: float = 25.0,
          proxy: str | None = None) -> dict:
    """检测爱站 cookie 是否有效: 打一次 /cha/ 判定登录态 + 能否解析出备案信息。

    返回 {ok, logged_in, rate_limited, detail, latency_ms} —— 供桌面「配置 Cookie」弹窗的检测按钮用。
    """
    started = time.time()
    out = {"source": "aizhan", "ok": False, "logged_in": False, "rate_limited": False,
           "detail": "", "latency_ms": 0}
    with client(cookie, timeout=timeout, proxy=proxy, delay=0) as c:
        if not c.configured:
            out["detail"] = "未填写 cookie"
            return out
        resp = c.get(f"{BASE}/cha/{sample}/")
        out["latency_ms"] = int((time.time() - started) * 1000)
        if resp is None:
            out["rate_limited"] = c.rate_limited
            out["detail"] = c.result.error or "请求失败"
            return out
        html = resp.text
        out["logged_in"] = _logged_in(html)
        beian = parse_beian(html)
        out["ok"] = bool(out["logged_in"] and (beian.get("icp") or beian.get("name")))
        if out["ok"]:
            member = "会员" if "会员" in html_text(html)[:4000] else "账号"
            out["detail"] = (f"登录有效 ({member}) · 示例查询 {sample} 备案 "
                             f"{beian.get('icp') or beian.get('name') or '-'}")
        elif out["logged_in"]:
            out["detail"] = "已登录但未解析到备案数据 (可能是示例域名无备案或页面改版)"
        else:
            out["detail"] = "未登录 (爱站工具页需登录态; 请重新登录后复制整段 Cookie)"
    return out
