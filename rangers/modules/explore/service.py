"""explore 编排层: 域名 → 子域名 → 存活 → 指纹/JS/敏感路径 → 优先级候选 + 报告。

流程 (被动为主, 只读 GET 探测):
    collect (crt.sh/certspotter) [+ brute 可选] → DNS 解析 → http/https 双探活
    → 指纹 (FingerprintEngine) + JS 密钥/接口 (analyze_js) + 敏感路径
    → 高/中/低 优先级 → explore/<域名>/{report.md, assets.json, candidates.json}

candidates.json 是 sweep 联动 (批量开 workspace) 的机器可读输入。
"""
from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import httpx

from rangers.modules.explore import probe
from rangers.tools import subdomains
from rangers.tools.fingerprint import FingerprintEngine
from rangers.tools.jsanalyze import analyze_js
from rangers.tools.secrets import mask_value

# 内置子域名字典 (--brute 时启用, 主动 DNS 解析, 低噪音)
BUILTIN_SUB_WORDS = [
    "www", "mail", "web", "api", "app", "m", "h5", "wap", "admin", "manage",
    "portal", "login", "sso", "auth", "oauth", "oa", "vpn", "exmail",
    "dev", "test", "stag", "staging", "uat", "pre", "demo", "sandbox",
    "git", "gitlab", "svn", "jenkins", "ci", "cd", "nexus", "harbor",
    "docs", "doc", "wiki", "confluence", "swagger", "graph", "graphql",
    "monitor", "zabbix", "grafana", "kibana", "prometheus", "nacos",
    "consul", "eureka", "config", "mq", "rabbitmq", "kafka", "zookeeper",
    "db", "mysql", "redis", "mongo", "es", "elastic", "search",
    "static", "cdn", "img", "images", "assets", "res", "file", "download",
    "upload", "pay", "payment", "order", "trade", "crm", "erp", "hr",
    "bi", "report", "log", "logs", "backup", "bak", "old", "new",
    "internal", "intra", "intranet", "proxy", "gateway", "gw",
]

# 命中即中危优先级的技术 (存在已知利用面/历史 RCE)
RISKY_TECH = {
    "thinkphp", "apache shiro", "struts", "weblogic", "jenkins", "confluence",
    "drupal", "spring", "fastjson", "log4j", "nacos", "swagger",
    "elasticsearch", "kibana", "gitlab", "php", "tomcat", "jboss",
    "weblogic", "iot", "activemq", "solr", "ofbiz", "seeyon", "landray",
    "weaver", "ecology", "ruoyi", "jeecg", "jeesite",
}
ADMIN_TITLE_HINTS = ("login", "登录", "登陆", "admin", "管理", "后台", "console", "控制台")


def _score_candidate(host_data: dict) -> tuple[str, list[str]]:
    """host 级优先级: (priority, reasons)。"""
    reasons: list[str] = []
    high = False

    if host_data.get("secrets"):
        high = True
        reasons.append(f"硬编码密钥 x{len(host_data['secrets'])}")

    dangerous = [p for p in host_data.get("sensitive_paths", []) if p["dangerous"]]
    if dangerous:
        high = True
        reasons.append("敏感路径: " + ", ".join(sorted({p["label"] for p in dangerous})))

    techs = [t.lower() for t in host_data.get("techs", [])]
    if any(any(r in t for r in RISKY_TECH) for t in techs):
        reasons.append("高危技术栈: " + ", ".join(
            t for t in host_data["techs"][:5]
            if any(r in t.lower() for r in RISKY_TECH)))

    titles = " ".join(o.get("title", "").lower() for o in host_data.get("origins", []))
    if any(h in titles for h in ADMIN_TITLE_HINTS):
        reasons.append("管理/登录入口")

    info_paths = [p for p in host_data.get("sensitive_paths", []) if not p["dangerous"]]
    if info_paths:
        reasons.append("信息路径: " + ", ".join(sorted({p["label"] for p in info_paths})))

    if not reasons:
        reasons.append("存活")
    return ("high" if high else "medium" if len(reasons) > 1 else "low", reasons)


def _analyze_host(client: httpx.Client, host: str, engine: FingerprintEngine,
                  *, js_files: int = 6, skip_sensitive: bool = False) -> dict:
    """单 host: 双 scheme 探活 + 指纹 + JS + 敏感路径。"""
    origins = []
    for scheme in ("https", "http"):
        o = probe.probe_origin(client, scheme, host)
        if o is not None and o["status"] < 500:
            origins.append(o)
    if not origins:
        return {"host": host, "alive": False}

    techs: list[str] = []
    seen_tech: set[str] = set()
    secrets: list[dict] = []
    js_urls: list[str] = []
    sensitive: list[dict] = []
    primary = origins[0]

    for o in origins:
        srcs = probe.extract_scripts(o["body"], o["url"])
        o["script_srcs"] = srcs
        for m in engine.match_response(resp_headers=o["headers"], body=o["body"],
                                       url=o["url"], script_srcs=srcs):
            if m.name not in seen_tech:
                seen_tech.add(m.name)
                techs.append(f"{m.name}" + (f"@{m.version}" if m.version else ""))
        o.pop("body")
        o.pop("headers")

    # JS 分析 (首页 + 同源 JS 文件): 密钥 + 接口
    if js_files:
        for o in origins:
            for u, content in probe.fetch_js(client, o["script_srcs"][:js_files]).items():
                js_urls.append(u)
                result = analyze_js(content, u)
                for s in result["secrets"]:
                    secrets.append({"kind": s["kind"], "value": mask_value(s["value"]),
                                    "source": u})
                for api in result["api_paths"][:20]:
                    js_urls.append(f"{o['url'].rstrip('/')}{api}")

    if not skip_sensitive:
        sensitive = probe.probe_sensitive(client, primary["url"])

    return {
        "host": host, "alive": True, "origins": origins, "techs": techs,
        "secrets": secrets, "js_findings": sorted(set(js_urls))[:60],
        "sensitive_paths": sensitive,
    }


def run_explore(domains: list[str], out_base: Path | str = "explore", *,
                brute: bool = False, max_hosts: int = 200, threads: int = 8,
                proxy: str | None = None, client: httpx.Client | None = None,
                engine: FingerprintEngine | None = None,
                skip_sensitive: bool = False) -> list[dict]:
    """对每个根域名执行资产探测, 产物落 out_base/<域名>/; 返回每域名摘要。"""
    out_base = Path(out_base)
    engine = engine or FingerprintEngine()
    own_client = client is None
    client = client or httpx.Client(proxy=proxy, verify=False, timeout=10.0,
                                    follow_redirects=True,
                                    headers={"user-agent": "rangers/0.1"})
    summaries = []
    try:
        for domain in domains:
            domain = domain.strip().lower().removeprefix("http://").removeprefix("https://").split("/")[0]
            summaries.append(_explore_one(client, engine, domain, out_base,
                                          brute=brute, max_hosts=max_hosts,
                                          threads=threads,
                                          skip_sensitive=skip_sensitive))
    finally:
        if own_client:
            client.close()
    return summaries


def _explore_one(client: httpx.Client, engine: FingerprintEngine, domain: str,
                 out_base: Path, *, brute: bool, max_hosts: int, threads: int,
                 skip_sensitive: bool) -> dict:
    # ---- 1. 子域名收集 (被动, 多源) + 可选爆破 ----
    sub_report: dict = {}
    subs = subdomains.collect(domain, report=sub_report)
    sub_sources = {s.name: s.sources for s in subs}
    if not subs and sub_report:
        failed = [f"{k}={v}" for k, v in sub_report.items()
                  if not k.startswith("_") and not str(v).startswith("200")]
        if failed:
            print(f"[dim]子域名源全部失败: {', '.join(failed)}[/dim]")
    if brute:
        for s in subdomains.brute(domain, BUILTIN_SUB_WORDS):
            sub_sources.setdefault(s.name, s.sources)

    hosts = sorted(sub_sources)
    if domain not in hosts:
        hosts = [domain] + hosts
    hosts = hosts[:max_hosts]

    # ---- 2. DNS 解析 (并发) ----
    def _resolve(h: str) -> tuple[str, str | None]:
        return h, subdomains.resolve(h)

    resolved: dict[str, str | None] = {}
    with ThreadPoolExecutor(max_workers=min(threads, 16)) as pool:
        for h, ip in pool.map(_resolve, hosts):
            resolved[h] = ip
    alive_dns = {h: ip for h, ip in resolved.items() if ip}

    # ---- 3. HTTP 探测 + 深化 (并发) ----
    alive_hosts: list[dict] = []
    if alive_dns:
        with ThreadPoolExecutor(max_workers=min(threads, 16)) as pool:
            futures = {pool.submit(_analyze_host, client, h, engine,
                                   skip_sensitive=skip_sensitive): h
                       for h in alive_dns}
            for fut in as_completed(futures):
                data = fut.result()
                if data.get("alive"):
                    alive_hosts.append(data)
    alive_hosts.sort(key=lambda h: h["host"])

    # ---- 4. 优先级 ----
    for h in alive_hosts:
        h["priority"], h["reasons"] = _score_candidate(h)

    counts = {p: sum(1 for h in alive_hosts if h["priority"] == p)
              for p in ("high", "medium", "low")}

    # ---- 5. 产物落盘 ----
    out_dir = out_base / domain
    out_dir.mkdir(parents=True, exist_ok=True)
    assets = {
        "domain": domain, "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "subdomains": [{"host": h, "sources": sub_sources.get(h, []),
                        "ip": alive_dns.get(h)}
                       for h in hosts],
        "alive_hosts": alive_hosts,
        "counts": {"subdomains": len(hosts), "resolved": len(alive_dns),
                   "alive": len(alive_hosts), **counts},
    }
    (out_dir / "assets.json").write_text(
        json.dumps(assets, ensure_ascii=False, indent=2), encoding="utf-8")

    candidates = {
        "domain": domain, "generated_at": assets["generated_at"], "counts": counts,
        "candidates": [{
            "host": h["host"],
            "origins": [{"scheme": o["scheme"], "status": o["status"],
                         "title": o["title"], "url": o["url"]} for o in h["origins"]],
            "priority": h["priority"], "reasons": h["reasons"],
            "techs": h["techs"],
            "secrets": len(h["secrets"]),
            "sensitive_paths": [p["label"] for p in h["sensitive_paths"]],
        } for h in alive_hosts],
    }
    (out_dir / "candidates.json").write_text(
        json.dumps(candidates, ensure_ascii=False, indent=2), encoding="utf-8")

    report = _write_report(out_dir / "report.md", domain, assets, alive_hosts, counts)
    return {"domain": domain, "out_dir": str(out_dir), "report": str(report),
            "subdomains": len(hosts), "resolved": len(alive_dns),
            "alive": len(alive_hosts), "counts": counts}


def _write_report(path: Path, domain: str, assets: dict, alive_hosts: list[dict],
                  counts: dict) -> Path:
    lines = [
        f"# 资产探测报告 — {domain}",
        "",
        f"- 生成时间: {assets['generated_at']}",
        f"- 子域名: {assets['counts']['subdomains']} (DNS 解析 {assets['counts']['resolved']})",
        f"- HTTP 存活: {len(alive_hosts)} — "
        f"高价值 **{counts['high']}** / 中 {counts['medium']} / 低 {counts['low']}",
        "",
        "## 高价值候选 (建议优先测试)",
        "",
    ]
    ranked = sorted(alive_hosts, key=lambda h: ("high", "medium", "low").index(h["priority"]))
    high_value = [h for h in ranked if h["priority"] in ("high", "medium")]
    if high_value:
        lines += ["| 主机 | 优先级 | 原因 | 技术 |", "|---|---|---|---|"]
        for h in high_value[:40]:
            lines.append(f"| {h['host']} | {h['priority']} | {'; '.join(h['reasons'])} "
                         f"| {', '.join(h['techs'][:4]) or '-'} |")
    else:
        lines.append("(无高/中价值候选)")

    lines += ["", "## 存活资产", ""]
    if alive_hosts:
        lines += ["| 主机 | scheme | 状态 | 标题 | server |", "|---|---|---|---|---|"]
        for h in alive_hosts[:60]:
            for o in h["origins"]:
                lines.append(f"| {h['host']} | {o['scheme']} | {o['status']} "
                             f"| {o['title'] or '-'} | {o['server'] or '-'} |")
    else:
        lines.append("(无存活资产)")

    all_secrets = [(h, s) for h in alive_hosts for s in h["secrets"]]
    lines += ["", "## 硬编码密钥 / 凭证", ""]
    if all_secrets:
        lines += ["| 主机 | 类型 | 值 (脱敏) | 出处 |", "|---|---|---|---|"]
        for h, s in all_secrets[:30]:
            lines.append(f"| {h['host']} | {s['kind']} | {s['value']} | {s['source']} |")
    else:
        lines.append("(未发现)")

    all_paths = [(h, p) for h in alive_hosts for p in h["sensitive_paths"]]
    lines += ["", "## 敏感路径", ""]
    if all_paths:
        lines += ["| 主机 | 路径 | 类型 | 证据 |", "|---|---|---|---|"]
        for h, p in all_paths[:30]:
            lines.append(f"| {h['host']} | {p['path']} | {p['label']} | {p['evidence'][:60]} |")
    else:
        lines.append("(未发现)")

    tech_stat: dict[str, int] = {}
    for h in alive_hosts:
        for t in h["techs"]:
            tech_stat[t] = tech_stat.get(t, 0) + 1
    lines += ["", "## 技术指纹汇总", ""]
    if tech_stat:
        lines += ["| 技术 | 资产数 |", "|---|---|"]
        for t, n in sorted(tech_stat.items(), key=lambda kv: -kv[1])[:25]:
            lines.append(f"| {t} | {n} |")
    else:
        lines.append("(未识别)")

    lines += ["", "## 后续动作", "",
              "- 高价值候选逐个确认授权后: `rangers init https://<host>` 开工作区测试。",
              "- 或用联动模式批量评估: `rangers sweep explore/<域名>/candidates.json`。",
              "- 端口扫描在工作区内执行: `rangers nmap <workspace> <host>` (需 P4 审批)。",
              "- 密钥需先验证实际可用性再采信 (演示环境常含占位 key)。"]
    path.write_text("\n".join(lines), encoding="utf-8")
    return path
