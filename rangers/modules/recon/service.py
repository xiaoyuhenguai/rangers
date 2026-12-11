"""recon 编排层: 公司名/域名 → 资产测绘 (多源情报 + 存活探测) → 资产清单/报告/候选。

与 `explore` 的区别: explore 的入口是**域名**(crt.sh 系被动子域), recon 的入口是
**公司名或域名/IP**, 先用企业情报源 (风鸟) 把公司展开成关联资产:

    公司名 ──风鸟──▶ 工商信息 + 分支机构 + 对外投资 + 备案域名(propertyIcp) + 小程序/APP/软著
        │
        └─▶ 域名池 ──爱站──▶ 备案主体/SEO       ──站长之家──▶ whois
                │        ──crt.sh/certspotter──▶ 子域名
                └──解析 IP──爱站 dns.aizhan──▶ 同 IP 站点 (再入池, 受 depth/same_ip 限制)
                        │
                        └─▶ HTTP 探活 + 指纹 + JS 密钥 + 敏感路径 ──▶ 优先级候选

产物 (recon/<目标>/): report.md / assets.csv / assets.json / candidates.json /
company.json / sources.json。**源失败一律如实写进报告与 sources.json, 不静默降级成"无数据"**。
"""
from __future__ import annotations

import csv
import ipaddress
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from rangers.config import load_config
from rangers.modules.explore import probe
from rangers.modules.explore.service import _analyze_host, _score_candidate
from rangers.tools import sources, subdomains
from rangers.tools.fingerprint import FingerprintEngine
from rangers.core.jobs import check_job_cancelled, submit_job_work
from rangers.core.stage_cache import StageCache

DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?)+$",
                       re.I)
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

# 多段后缀 (取注册根域时要多留一段); 不引入第三方依赖, 只列常见几类
_MULTI_SUFFIX = ("com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "com.hk", "com.tw",
                 "co.jp", "com.au")


def registrable_domain(host: str) -> str:
    """取注册根域: www.a.example.com → example.com; 带 www/m/api 的备案域名归一到根域收集子域。"""
    h = (host or "").strip().lower().lstrip("*.").strip(".")
    parts = [p for p in h.split(".") if p]
    if len(parts) <= 2:
        return h
    if any(h.endswith("." + s) for s in _MULTI_SUFFIX):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])

BUILTIN_SUB_WORDS = ["www", "mail", "web", "api", "app", "m", "h5", "admin", "manage",
                     "portal", "login", "sso", "oa", "vpn", "dev", "test", "uat", "git",
                     "jenkins", "docs", "wiki", "monitor", "static", "cdn", "img", "pay"]


@dataclass
class Asset:
    """一条资产 (host 级)。"""

    host: str
    domain: str = ""
    ip: str | None = None
    origins: list = field(default_factory=list)      # 来源: 备案域名/子域/同IP/手输
    http: list = field(default_factory=list)         # 探活结果
    techs: list = field(default_factory=list)
    secrets: list = field(default_factory=list)
    sensitive_paths: list = field(default_factory=list)
    priority: str = "low"
    reasons: list = field(default_factory=list)
    note: str = ""

    def to_row(self) -> dict:
        first = self.http[0] if self.http else {}
        return {
            "host": self.host, "domain": self.domain, "ip": self.ip or "",
            "sources": ";".join(sorted(set(self.origins))),
            "status": first.get("status", ""), "title": first.get("title", ""),
            "server": first.get("server", ""),
            "techs": ";".join(self.techs[:8]),
            "priority": self.priority, "reasons": ";".join(self.reasons),
            "secrets": len(self.secrets), "sensitive_paths": len(self.sensitive_paths),
            "web_root": first.get("url", ""),
        }


def classify(target: str) -> str:
    """输入归一: company | domain | ip。"""
    t = (target or "").strip()
    if t.startswith(("http://", "https://")):
        t = re.sub(r"^https?://", "", t).split("/")[0]
    if IP_RE.match(t):
        return "ip"
    if "." in t and " " not in t and DOMAIN_RE.match(t) and not t.endswith(".cn ") and \
            re.search(r"\.[a-z]{2,}$", t, re.I):
        return "company" if False else "domain"
    return "company"


def _norm_domain(value: str) -> str:
    d = (value or "").strip().lower()
    d = re.sub(r"^https?://", "", d).split("/")[0].split(":")[0]
    return d.removeprefix("*.").strip(".")


def _is_domain(value: str) -> bool:
    d = _norm_domain(value)
    return bool(DOMAIN_RE.match(d)) and "." in d


def run_recon(targets: list[str], out_base: Path | str = "recon", *, depth: int = 1,
              max_hosts: int = 200, threads: int = 8, brute: bool = False,
              proxy: str | None = None, probe_http: bool = True, use_proxy: bool = True,
              port_scan: bool = False, port_timeout: float = 1.2,
              domain_intel_limit: int = 12, subdomain_root_limit: int = 10,
              icp_reverse_limit: int = 3, progress=None,
              client: httpx.Client | None = None, engine: FingerprintEngine | None = None,
              delay: float = 0.6, same_ip_limit: int = 3, resume: bool = False) -> list[dict]:
    """对一个或多个目标 (公司名/域名/IP) 做资产测绘, 返回每个目标的摘要。

    预算控制 (第三方站点不能狂打, 否则又慢又容易被风控):
    - `domain_intel_limit`: 只对前 N 个域名查爱站备案/SEO + 站长之家 whois;
    - `subdomain_root_limit`: 只对前 N 个根域做 crt.sh/certspotter 子域收集;
    - 其余域名仍会进资产池并做 DNS/探活, 未采集到情报的会在报告里如实说明。

    port_scan=True 时对已解析 IP 追加 TCP connect 端口探测 (只读, 落 ports.json);
    这属于主动行为, 调用方需已确认目标授权 (desktop 面板开关/CLI 显式参数)。
    """
    out_base = Path(out_base)
    engine = engine or FingerprintEngine()
    try:
        cfg = load_config()
    except Exception:
        cfg = None
    if not use_proxy:
        proxy = None
    elif proxy is None and cfg is not None:
        proxy = cfg.proxy.outbound or cfg.proxy.target or None

    own_client = client is None
    http_client = client or httpx.Client(proxy=proxy, trust_env=False, verify=False, timeout=10.0,
                                        follow_redirects=True,
                                        headers={"user-agent": "rangers/0.1"})
    summaries = []
    try:
        for target in targets:
            summaries.append(_recon_one(target, cfg, out_base, http_client, engine,
                                        depth=depth, max_hosts=max_hosts, threads=threads,
                                        brute=brute, probe_http=probe_http, proxy=proxy,
                                        delay=delay, same_ip_limit=same_ip_limit,
                                        port_scan=port_scan, port_timeout=port_timeout,
                                        domain_intel_limit=domain_intel_limit,
                                        subdomain_root_limit=subdomain_root_limit,
                                        icp_reverse_limit=icp_reverse_limit,
                                        progress=progress, resume=resume))
    finally:
        if own_client:
            http_client.close()
    return summaries


def _src_status(results: list) -> list[dict]:
    return [r.to_dict() if hasattr(r, "to_dict") else r for r in results]


def _recon_one(target: str, cfg, out_base: Path, http_client: httpx.Client,
               engine: FingerprintEngine, *, depth: int, max_hosts: int, threads: int,
               brute: bool, probe_http: bool, proxy: str | None, delay: float,
               same_ip_limit: int, port_scan: bool = False,
               port_timeout: float = 1.2, domain_intel_limit: int = 12,
               subdomain_root_limit: int = 10, icp_reverse_limit: int = 3,
               progress=None, resume=False) -> dict:
    started = time.strftime("%Y-%m-%d %H:%M:%S")

    def step(name: str) -> None:
        """进度回调 (桌面端把它写成 recon.stage 事件 → 总览流水线实时可见)。"""
        from rangers.core.jobs import check_job_cancelled
        check_job_cancelled()
        if progress is not None:
            try:
                progress(name)
            except Exception:
                pass

    kind = classify(target)
    slug = re.sub(r"[^\w\u4e00-\u9fa5.\-]+", "_", target.strip())[:60] or "target"
    out_dir = out_base / slug
    out_dir.mkdir(parents=True, exist_ok=True)
    cache = StageCache(out_dir / "stage-cache.sqlite", {
        "version": 1, "target": target, "depth": depth, "max_hosts": max_hosts,
        "brute": brute, "proxy": proxy, "probe_http": probe_http, "port_scan": port_scan,
        "port_timeout": port_timeout, "domain_intel_limit": domain_intel_limit,
        "subdomain_root_limit": subdomain_root_limit, "icp_reverse_limit": icp_reverse_limit,
        "same_ip_limit": same_ip_limit,
        "fingerprints": {key: getattr(engine, key, []) for key in ("apps", "app_names", "hub_rules", "categories")},
        "cookies": {name: cfg.source_cookie(name) if cfg else "" for name in ("riskbird", "aizhan", "chinaz")},
    }, resume=resume)

    def source_call(fn, *args, **kwargs):
        from rangers.tools.sources.base import SourceResult
        data = cache.call(fn.__module__ + "." + fn.__name__, [args, kwargs],
                          lambda: fn(*args, **kwargs).to_dict(), valid=lambda value: value.get("ok") is True)
        return SourceResult(**data)

    def resolve_host(host):
        return cache.call("dns", host, lambda: subdomains.resolve(host), ttl=300, valid=bool)

    def analyze_host(host):
        return cache.call("probe", [host, resolved[host]],
                          lambda: _analyze_host(http_client, host, engine), ttl=600,
                          valid=lambda value: value.get("alive") is True)

    domain_sources: dict[str, set] = {}
    source_log: list = []
    company: dict = {}
    companies: list[dict] = []
    source_errors: list[str] = []

    def add_domain(value: str, origin: str) -> str | None:
        d = _norm_domain(value)
        if not _is_domain(d):
            return None
        domain_sources.setdefault(d, set()).add(origin)
        return d

    # ---------- 1. 公司情报 (风鸟) ----------
    step("intel")
    if kind == "company" and cfg is not None:
        cookie = cfg.source_cookie("riskbird")
        if cookie:
            res = source_call(sources.riskbird.profile, cookie, target, size=100, proxy=proxy, delay=delay)
            source_log.append(res)
            data = res.data or {}
            if res.ok:
                company = {
                    "query": target,
                    "matched": data.get("matched") or {},
                    "basic": data.get("basic") or {},
                    "counts": data.get("counts") or {},
                    "dimensions": data.get("dimensions") or {},
                }
                dims = data.get("dimensions") or {}

                def dim_rows(name: str) -> list[dict]:
                    return (dims.get(name) or {}).get("rows") or []

                for row in dim_rows("propertyIcp"):
                    add_domain(row.get("hostname", ""), "备案域名(风鸟)")
                companies.append({"entName": target, "source": "input"})
                for row in dim_rows("companyBranch"):
                    if row.get("brName"):
                        companies.append({"entName": row["brName"], "source": "分支机构"})
                for row in dim_rows("companyInvestDirect"):
                    if row.get("entName"):
                        companies.append({"entName": row["entName"], "source": "对外投资"})
                # 集团成员 (母公司常见): 用来横向找同集团主体的备案域名
                for row in dim_rows("companyGroup"):
                    if row.get("parentName") and row["parentName"] != target:
                        companies.append({"entName": row["parentName"], "source": "集团母公司"})
                    if row.get("groupName"):
                        company["group"] = row["groupName"]
            else:
                source_errors.append(f"风鸟: {res.error}")
        else:
            source_errors.append("风鸟: 未配置 cookie (rangers.toml [sources.riskbird])")

    # ---------- 2. 关联企业展开 (depth) ----------
    related_subjects: list[dict] = []
    if kind == "company" and depth > 0 and cfg is not None and cfg.source_cookie("riskbird"):
        # 展开上限随 depth 增长: depth=1 → 最多 8 家关联主体 (分支/投资/集团母公司)
        limit = min(8 * max(1, depth), 24)
        related = [c for c in companies if c["source"] != "input"][:limit]
        for item in related:
            res = source_call(sources.riskbird.profile, cfg.source_cookie("riskbird"), item["entName"],
                                           dimensions=("propertyIcp",), size=100,
                                           proxy=proxy, delay=delay)
            source_log.append(res)
            if not res.ok:
                source_errors.append(f"风鸟({item['entName']}): {res.error}")
                continue
            rows = ((res.data or {}).get("dimensions", {}).get("propertyIcp", {}) or {}).get("rows", [])
            found = 0
            for row in rows:
                if add_domain(row.get("hostname", ""), f"备案域名({item['source']})"):
                    found += 1
            matched = ((res.data or {}).get("matched") or {})
            related_subjects.append({"entName": matched.get("entName") or item["entName"],
                                     "source": item["source"], "domains": found,
                                     "icp_total": ((res.data or {}).get("counts") or {})
                                     .get("propertyIcpCount")})
        if limit and len(companies) - 1 > limit:
            source_errors.append(
                f"关联主体较多 (共 {len(companies) - 1} 家), 本轮只展开了前 {limit} 家 — "
                "可用 `rangers recon run <公司名> --depth 3` 扩大")
    elif kind == "company" and depth <= 0:
        pending = len([c for c in companies if c["source"] != "input"])
        if pending:
            source_errors.append(
                f"未展开关联主体 ({pending} 家分支/投资可查其备案域名) — 面板打开「控股子公司」开关或 "
                "CLI 加 --depth 1 即可扩展")

    if kind in ("domain", "ip") or not domain_sources:
        add_domain(target if kind != "ip" else "", "输入")

    # ---------- 3. 域名情报 (爱站备案/SEO + 站长之家 whois; 受 domain_intel_limit 预算限制) ----------
    # 反查要趁早: 爱站会限流 (200 空体), 先反查再批量打 /cha/ 成功率更高
    step("icp")
    domain_info: dict[str, dict] = {}
    icp_reverse_used: list[str] = []
    aizhan_cookie = cfg.source_cookie("aizhan") if cfg is not None else ""

    def aizhan_beian(domain: str) -> dict:
        """单域名备案/SEO 查询 (结果既进 domain_info, 也用于后续反查)。"""
        info = domain_info.setdefault(domain, {"origins": sorted(domain_sources.get(domain, []))})
        if "aizhan" in info or not aizhan_cookie:
            return info.get("aizhan") or {}
        res = source_call(sources.aizhan.domain_profile, aizhan_cookie, domain, proxy=proxy, delay=delay)
        source_log.append(res)
        info["aizhan"] = res.data or {}
        if not res.ok and res.error:
            source_errors.append(f"爱站({domain}): {res.error}")
        return info["aizhan"]

    def do_reverse(query: str, by: str, unit_keyword: str | None = None) -> None:
        res = source_call(sources.aizhan.icp_reverse, aizhan_cookie, query, by=by,
                                         unit_keyword=unit_keyword, proxy=proxy, delay=delay)
        source_log.append(res)
        if not res.ok:
            if res.error:
                source_errors.append(f"爱站反查({query}): {res.error}")
            return
        found = 0
        for item in (res.data or {}).get("rows", []):
            if add_domain(item.get("domain", ""), f"备案反查(爱站/{by})"):
                found += 1
        icp_reverse_used.append(f"{query}({by})→{found}")

    if aizhan_cookie and icp_reverse_limit > 0:
        if kind == "company":
            unit = (company.get("basic") or {}).get("entName") or target
            do_reverse(unit, "unit", unit)
        elif kind == "domain":
            icp_no = (aizhan_beian(target) or {}).get("beian", {}).get("icp")
            if icp_no:
                do_reverse(icp_no, "icp")
    elif cfg is not None and not aizhan_cookie:
        source_errors.append("爱站反查跳过: 未配置 cookie (rangers.toml [sources.aizhan])")

    intel_domains = list(domain_sources)[: max(0, domain_intel_limit)]
    if len(domain_sources) > len(intel_domains):
        source_errors.append(
            f"域名 {len(domain_sources)} 个, 只对前 {len(intel_domains)} 个查了备案/whois "
            "(第三方源预算限制; 其余仍进资产池)")
    for domain in intel_domains:
        info = domain_info.setdefault(domain, {"origins": sorted(domain_sources.get(domain, []))})
        aizhan_beian(domain)
        if cfg is not None and cfg.source_cookie("chinaz"):
            res = source_call(sources.chinaz.whois, cfg.source_cookie("chinaz"), domain,
                                       proxy=proxy, delay=delay)
            source_log.append(res)
            info["whois"] = (res.data or {}).get("whois") or {}
            if not res.ok and res.error:
                source_errors.append(f"站长之家({domain}): {res.error}")

    # ---------- 3.5 爱站反查 (备案号/主办单位 → 名下更多域名; "公司名 → 全部域名"的关键通道) ----------
    # ---------- 3.6 已查到备案号的域名 → 按备案号反查同主体其它域名 ----------
    if aizhan_cookie and icp_reverse_limit > 0 and not icp_reverse_used:
        for domain, info in list(domain_info.items())[: max(1, icp_reverse_limit)]:
            beian = ((info.get("aizhan") or {}).get("beian") or {})
            if beian.get("icp"):
                # 带上备案主体名过滤: 按备案号反查的页面里也可能混入其它单位
                do_reverse(beian["icp"], "icp", beian.get("name"))

    # ---------- 4. 子域名扩充 (根域归一再收集: 备案常给 www.x.com, 子域要在 x.com 上找) ----------
    step("subdomain")
    hosts: dict[str, set] = {}
    for domain in domain_sources:
        hosts.setdefault(domain, set()).add("根域名")

    def add_host(value: str, origin: str) -> None:
        h = _norm_domain(value)
        if _is_domain(h):
            hosts.setdefault(h, set()).add(origin)

    sub_roots: list[str] = []
    for domain in domain_sources:
        root = registrable_domain(domain)
        if root and root not in sub_roots:
            sub_roots.append(root)
        if root != domain:
            add_host(root, "注册根域")

    sub_roots_used = sub_roots[: max(0, subdomain_root_limit)]
    if len(sub_roots) > len(sub_roots_used):
        source_errors.append(
            f"根域 {len(sub_roots)} 个, 只对前 {len(sub_roots_used)} 个做了子域收集 "
            "(crt.sh/certspotter 预算限制)")
    sub_report: dict[str, dict] = {}
    for domain in sub_roots_used:
        rep: dict = {}
        sub_report[domain] = rep
        try:
            def collect_subs():
                from dataclasses import asdict
                items = subdomains.collect(domain, proxy=proxy, report=rep)
                return {"items": [asdict(s) for s in items], "report": rep}
            collected = cache.call("subdomain", domain, collect_subs,
                valid=lambda value: bool(value["items"]) or any(str(v).startswith("200") for v in value["report"].values()))
            rep.update(collected["report"])
            for item in collected["items"]:
                sub = subdomains.Subdomain(**item)
                for src in (sub.sources or ["crt.sh"]):
                    add_host(sub.name, src)
        except Exception as exc:
            source_errors.append(f"子域名收集({domain}): {type(exc).__name__}: {exc}")
        ok_sources = [k for k, v in rep.items() if not k.startswith("_") and str(v).startswith("200")]
        if rep and not ok_sources:
            source_errors.append(
                f"子域名收集({domain}) 全部源失败: "
                + ", ".join(f"{k}={v}" for k, v in rep.items() if not k.startswith("_")))
        if brute:
            names = cache.call("brute", [domain, BUILTIN_SUB_WORDS],
                               lambda: [sub.name for sub in subdomains.brute(domain, BUILTIN_SUB_WORDS, proxy=proxy)], ttl=300, valid=bool)
            for name in names:
                add_host(name, "brute")

    # ---------- 5. DNS 解析 (先按重要性排序, 避免字母序把根域名挤出上限) ----------
    roots = sorted(domain_sources, key=len, reverse=True)

    def _root_of(h: str) -> str:
        for r in roots:
            if h == r or h.endswith("." + r):
                return r
        return roots[0] if roots else ""

    common_prefix = {"www": 1, "api": 2, "m": 3, "app": 4, "admin": 5, "manage": 6, "oa": 7,
                     "vpn": 8, "mail": 9, "sso": 10, "login": 11, "portal": 12, "pay": 13}

    def _rank(h: str) -> tuple:
        r = _root_of(h)
        if h == r:
            return (0, 0, h)
        prefix = h[: -len(r) - 1] if h.endswith("." + r) else h
        return (1, common_prefix.get(prefix, 99), h)

    ranked = sorted(hosts, key=_rank)[: max_hosts * 2]

    def _resolve(h: str) -> tuple[str, str | None]:
        return h, resolve_host(h)

    resolved: dict[str, str | None] = {}
    with ThreadPoolExecutor(max_workers=min(threads, 16)) as pool:
        futures = [submit_job_work(pool, _resolve, h) for h in ranked]
        for future in futures:
            check_job_cancelled()
            h, ip = future.result()
            resolved[h] = ip

    # 解析成功 + 重要性 双重排序后再截断: 存活资产优先进入清单
    host_list = sorted(ranked, key=lambda h: (0 if resolved.get(h) else 1, _rank(h)))[:max_hosts]

    # ---- 同 IP 反查: 只对可信公网 IP 发起 (代理 fake-ip/保留段查了也是空) ----
    step("sameip")
    FAKE_IP_NET = ipaddress.ip_network("198.18.0.0/15")   # benchmark 段, 常见于本地代理 fake-ip

    def _trusted_public_ip(ip: str | None) -> bool:
        if not ip:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
            return False
        return addr not in FAKE_IP_NET

    same_ip_sites: dict[str, list] = {}
    skipped_fake: list[str] = []
    if cfg is not None and cfg.source_cookie("aizhan") and same_ip_limit > 0:
        seen_ips: list[str] = []
        for h, ip in resolved.items():
            if not ip:
                continue
            if not _trusted_public_ip(ip):
                if ip not in skipped_fake:
                    skipped_fake.append(ip)
                continue
            if ip not in seen_ips:
                seen_ips.append(ip)
            if len(seen_ips) >= same_ip_limit:
                break
        if skipped_fake:
            source_errors.append(
                "同IP反查已跳过保留/代理段 IP " + ", ".join(skipped_fake[:3])
                + " (疑似本地代理 fake-ip; 需直连 DNS 才能用爱站同IP数据)")
        for ip in seen_ips:
            res = source_call(sources.aizhan.same_ip, cfg.source_cookie("aizhan"), ip, proxy=proxy, delay=delay)
            source_log.append(res)
            rows = (res.data or {}).get("sites") or []
            same_ip_sites[ip] = rows
            for row in rows[:30]:
                d = add_domain(row.get("domain", ""), f"同IP({ip})")
                if d is None:
                    continue
                hosts.setdefault(d, set()).add(f"同IP({ip})")
                if d not in resolved:
                    resolved[d] = resolve_host(d)
                    host_list.append(d)

    # ---------- 7. HTTP 探活 + 指纹 ----------
    step("probe")
    assets: dict[str, Asset] = {}
    alive_dns = {h: ip for h, ip in resolved.items() if ip}
    if probe_http and alive_dns:
        with ThreadPoolExecutor(max_workers=min(threads, 16)) as pool:
            futures = {submit_job_work(pool, analyze_host, h): h for h in alive_dns}
            for fut in as_completed(futures):
                check_job_cancelled()
                h = futures[fut]
                try:
                    data = fut.result()
                except Exception as exc:
                    source_errors.append(f"探测({h}): {type(exc).__name__}: {exc}")
                    continue
                if not data.get("alive"):
                    continue
                root = _root_of(h)
                assets[h] = Asset(host=h, ip=alive_dns.get(h), domain=root,
                                  origins=sorted(hosts.get(h, [])),
                                  http=[{k: o[k] for k in ("scheme", "status", "title", "server", "url")}
                                        for o in data["origins"]],
                                  techs=data.get("techs", []),
                                  secrets=data.get("secrets", []),
                                  sensitive_paths=data.get("sensitive_paths", []))
                assets[h].priority, assets[h].reasons = _score_candidate(data)
    # 未探活的主机也登记 (供人工/后续使用)
    for h in host_list:
        if h not in assets:
            assets[h] = Asset(host=h, ip=resolved.get(h), domain=_root_of(h),
                              origins=sorted(hosts.get(h, [])),
                              priority="low", reasons=["未存活/未探测"])

    ordered = sorted(assets.values(), key=lambda a: ({"high": 0, "medium": 1, "low": 2}[a.priority],
                                                     a.host))

    # ---------- 7.4 数据源贡献统计 (让"哪个源干了什么"可核对, 而不是只看到风鸟) ----------
    def origins_with(prefix: str) -> int:
        return sum(1 for d, origins in domain_sources.items()
                   if any(o.startswith(prefix) for o in origins))

    beian_hits = sum(1 for info in domain_info.values() if (info.get("aizhan") or {}).get("beian"))
    whois_hits = sum(1 for info in domain_info.values() if info.get("whois"))
    contrib = {
        "riskbird": {"domains": origins_with("备案域名(风鸟)"),
                     "dimensions": len(company.get("dimensions") or {})},
        "aizhan": {"domains": origins_with("备案反查(爱站"),
                   "beian": beian_hits,
                   "same_ip_sites": sum(len(v) for v in same_ip_sites.values()),
                   "reverse": icp_reverse_used},
        "chinaz": {"whois": whois_hits},
        "subdomain_sources": {root: {k: v for k, v in rep.items() if not k.startswith("_")}
                              for root, rep in sub_report.items()},
    }

    # ---------- 7.5 端口探测 (开关开启时; 只对已解析 IP, 主动但低噪音) ----------
    port_doc: dict = {}
    if port_scan:
        pairs = [(h, ip) for h, ip in resolved.items() if ip][:60]
        try:
            from rangers.tools import ports as ports_tool

            port_doc = cache.call("ports", pairs,
                lambda: ports_tool.scan_workspace_hosts(pairs, out_dir, timeout=port_timeout), ttl=300)
            (out_dir / "ports.json").write_text(json.dumps(port_doc, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception as exc:
            source_errors.append(f"端口探测: {type(exc).__name__}: {exc}")

    # ---------- 8. 落盘 ----------
    step("candidates")
    counts = {
        "domains": len(domain_sources), "hosts": len(host_list),
        "resolved": len(alive_dns), "alive": sum(1 for a in assets.values() if a.http),
        "high": sum(1 for a in assets.values() if a.priority == "high"),
        "medium": sum(1 for a in assets.values() if a.priority == "medium"),
        "same_ip_sites": sum(len(v) for v in same_ip_sites.values()),
        "open_ports": len(port_doc.get("ports") or []),
        "related_subjects": len(related_subjects),
    }
    assets_doc = {
        "target": target, "kind": kind, "generated_at": started, "counts": counts,
        "domains": [{"domain": d, **domain_info.get(d, {})} for d in domain_sources],
        "assets": [a.to_row() for a in ordered],
        "secrets": [{"host": a.host, **s} for a in ordered for s in a.secrets],
        "same_ip": same_ip_sites,
        # 覆盖度 (界面用来说明"为什么结果少": 该主体备案数 / 是否展开了关联主体)
        "coverage": {
            "icp_total": (company.get("counts") or {}).get("propertyIcpCount"),
            "icp_listed": len(domain_sources),
            "light_apps": (company.get("counts") or {}).get("propertyIcpLittleCount"),
            "group": company.get("group"),
            "related_subjects": related_subjects,
            "related_total": len([c for c in companies if c["source"] != "input"]),
            "expanded": depth > 0,
            "sub_roots": len(sub_roots),
            "sub_report": sub_report,
            "icp_reverse": icp_reverse_used,
            "contrib": contrib,
        },
    }
    (out_dir / "assets.json").write_text(json.dumps(assets_doc, ensure_ascii=False, indent=2),
                                         encoding="utf-8")
    if company:
        (out_dir / "company.json").write_text(json.dumps(company, ensure_ascii=False, indent=2),
                                             encoding="utf-8")
    (out_dir / "sources.json").write_text(
        json.dumps({"results": _src_status(source_log), "errors": source_errors},
                   ensure_ascii=False, indent=2), encoding="utf-8")

    # IP 历史快照 (每次测绘追加; 同 host+ip 只记一次, 供面板"历史IP"对比变更)
    history_path = out_dir / "ip-history.jsonl"
    seen_history: set[tuple[str, str]] = set()
    if history_path.is_file():
        for line in history_path.read_text(encoding="utf-8").splitlines():
            try:
                row = json.loads(line)
                seen_history.add((row.get("host", ""), row.get("ip", "")))
            except json.JSONDecodeError:
                continue
    with history_path.open("a", encoding="utf-8") as fh:
        for host_name, ip in sorted(resolved.items()):
            if not ip or (host_name, ip) in seen_history:
                continue
            fh.write(json.dumps({"host": host_name, "ip": ip, "seen_at": started,
                                 "source": ", ".join(sorted(hosts.get(host_name, [])))},
                                ensure_ascii=False) + "\n")
            seen_history.add((host_name, ip))

    with (out_dir / "assets.csv").open("w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(Asset("x").to_row()))
        writer.writeheader()
        for a in ordered:
            writer.writerow(a.to_row())

    candidates = {
        "target": target, "generated_at": started, "counts": counts,
        "candidates": [{
            "target": a.host, "url": (a.http[0]["url"] if a.http else f"https://{a.host}"),
            "priority": a.priority, "reasons": a.reasons, "source": "recon",
            "domain": a.domain, "ip": a.ip, "origins": a.origins,
            "techs": a.techs, "secrets": len(a.secrets),
            "sensitive_paths": [p["label"] for p in a.sensitive_paths],
        } for a in ordered if a.http],
    }
    (out_dir / "candidates.json").write_text(json.dumps(candidates, ensure_ascii=False, indent=2),
                                             encoding="utf-8")

    report = _write_report(out_dir / "report.md", target, kind, company, domain_info,
                           assets_doc, ordered, source_errors, same_ip_sites, started)

    return {"target": target, "kind": kind, "out_dir": str(out_dir), "report": str(report), "reused_steps": cache.reused,
            "counts": counts, "source_errors": source_errors}


def _write_report(path: Path, target: str, kind: str, company: dict, domain_info: dict,
                  assets_doc: dict, assets: list[Asset], source_errors: list[str],
                  same_ip_sites: dict, started: str) -> Path:
    c = assets_doc["counts"]
    lines = [
        f"# 资产测绘报告 — {target}",
        "",
        f"- 输入类型: {kind} | 生成时间: {started}",
        f"- 域名 {c['domains']} · 主机 {c['hosts']} (解析 {c['resolved']} / HTTP 存活 {c['alive']})",
        f"- 高价值 **{c['high']}** / 中 {c['medium']} · 同 IP 关联站点 {c['same_ip_sites']}",
        "",
    ]
    if company:
        basic = company.get("basic") or {}
        lines += ["## 企业信息 (风鸟)", "",
                  f"- 名称: **{basic.get('entName') or company.get('query')}**"
                  f"  (状态 {basic.get('entStatus') or '-'})",
                  f"- 统一社会信用代码: {basic.get('uniscid') or '-'} | 法定代表人: {basic.get('personName') or '-'}",
                  f"- 注册资本: {basic.get('regConcat') or '-'} | 成立: {basic.get('esDate') or '-'}",
                  f"- 地址: {basic.get('dom') or '-'}",
                  ""]
        counts = company.get("counts") or {}
        if counts:
            keys = ("companyBranchCount", "companyInvestDirectCount", "propertyIcpCount",
                    "propertyMiniprogramCount", "propertyAppCount", "propertyCopyrightSoftwareCount",
                    "propertyPatentCount")
            labels = {"companyBranchCount": "分支机构", "companyInvestDirectCount": "对外投资",
                      "propertyIcpCount": "备案网站", "propertyMiniprogramCount": "小程序",
                      "propertyAppCount": "APP", "propertyCopyrightSoftwareCount": "软著",
                      "propertyPatentCount": "专利"}
            stat = " · ".join(f"{labels[k]} {counts[k]}" for k in keys if counts.get(k))
            if stat:
                lines += [f"- 关联维度: {stat}", ""]
        dims = company.get("dimensions") or {}
        for name, label in (("propertyIcp", "备案域名"), ("propertyMiniprogram", "小程序"),
                            ("propertyApp", "APP"), ("companyBranch", "分支机构"),
                            ("companyInvestDirect", "对外投资")):
            rows = (dims.get(name) or {}).get("rows") or []
            if not rows:
                continue
            lines += [f"### {label} ({(dims.get(name) or {}).get('total')} 条, 列前 {len(rows)})", ""]
            for row in rows[:25]:
                if name == "propertyIcp":
                    lines.append(f"- `{row.get('hostname')}` — {row.get('icpnum') or ''} "
                                 f"{row.get('webname') or ''}")
                elif name == "propertyMiniprogram":
                    lines.append(f"- {row.get('name')} ({row.get('cate') or '-'})")
                elif name == "propertyApp":
                    lines.append(f"- {row.get('appname')} "
                                 f"(下载量级 {row.get('downloadCountLevel') or '-'})")
                else:
                    name_v = row.get("brName") or row.get("entName")
                    lines.append(f"- {name_v} ({row.get('entStatus') or row.get('brStatus') or '-'})")
            lines.append("")

    lines += ["## 域名情报", "", "| 域名 | 来源 | 备案号 | 备案主体 | 注册商 | 注册时间 |",
              "|---|---|---|---|---|---|"]
    for d, info in domain_info.items():
        beian = (info.get("aizhan") or {}).get("beian") or {}
        whois = info.get("whois") or {}
        lines.append(f"| {d} | {', '.join(info.get('origins', []))} | {beian.get('icp') or '-'} "
                     f"| {beian.get('name') or '-'} | {whois.get('registrar') or '-'} "
                     f"| {whois.get('registered') or '-'} |")

    lines += ["", "## 高价值候选 (建议优先测试)", ""]
    high = [a for a in assets if a.priority in ("high", "medium") and a.http]
    if high:
        lines += ["| 主机 | 优先级 | 原因 | 技术 |", "|---|---|---|---|"]
        for a in high[:40]:
            lines.append(f"| {a.host} | {a.priority} | {'; '.join(a.reasons)} "
                         f"| {', '.join(a.techs[:4]) or '-'} |")
    else:
        lines.append("(无高/中价值候选)")

    lines += ["", "## 存活资产", "", "| 主机 | IP | 来源 | 状态 | 标题 | server |",
              "|---|---|---|---|---|---|"]
    for a in assets:
        if not a.http:
            continue
        o = a.http[0]
        lines.append(f"| {a.host} | {a.ip or '-'} | {', '.join(a.origins)[:40]} | {o.get('status')} "
                     f"| {(o.get('title') or '-')[:30]} | {o.get('server') or '-'} |")

    if same_ip_sites:
        lines += ["", "## 同 IP 关联站点 (爱站反查)", ""]
        for ip, rows in same_ip_sites.items():
            lines.append(f"- **{ip}** — {len(rows)} 个站点: "
                         + ", ".join(r.get("domain", "") for r in rows[:12]))

    secrets = [(a.host, s) for a in assets for s in a.secrets]
    lines += ["", "## 硬编码密钥 / 凭证", ""]
    if secrets:
        lines += ["| 主机 | 类型 | 值 (脱敏) | 出处 |", "|---|---|---|---|"]
        for host, s in secrets[:30]:
            lines.append(f"| {host} | {s.get('kind')} | {s.get('value')} | {s.get('source')} |")
    else:
        lines.append("(未发现)")

    lines += ["", "## 数据源状态 (失败如实列出)", ""]
    if source_errors:
        for err in source_errors[:40]:
            lines.append(f"- ⚠️ {err}")
    else:
        lines.append("- 全部数据源正常返回")

    lines += ["", "## 后续动作", "",
              "- 高价值候选确认授权后: `rangers init https://<host>` 开工作区测试。",
              "- 批量联动: `rangers sweep <out_dir>/candidates.json`。",
              "- 未解析/未存活主机可人工核对 (可能仅内网可达或已下线)。"]
    path.write_text("\n".join(lines), encoding="utf-8")
    return path
