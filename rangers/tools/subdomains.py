from __future__ import annotations

import json
import re
import socket
from dataclasses import dataclass, field

import httpx

# 证书透明日志 / 被动 DNS 公开源 (全部免 key; 多源互补, 单源挂掉不影响整体)
CRTSH_URL = "https://crt.sh/"
CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"
RAPIDDNS_URL = "https://rapiddns.io/subdomain/{domain}"
HACKERTARGET_URL = "https://api.hackertarget.com/hostsearch/"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) rangers/0.1"


@dataclass
class Subdomain:
    name: str
    sources: list = field(default_factory=list)
    ip: str | None = None


def _client(proxy: str | None, timeout: float) -> httpx.Client:
    return httpx.Client(proxy=proxy, trust_env=False, verify=False, timeout=timeout,
                        follow_redirects=True, headers={"user-agent": UA})


def _keep(name: str, domain: str) -> str | None:
    n = (name or "").strip().lower().lstrip("*.").rstrip(".")
    if not n or n == domain or not n.endswith("." + domain):
        return None
    return n


def collect(domain: str, *, proxy: str | None = None, timeout: float = 25.0,
            crtsh: bool = True, certspotter: bool = True, rapiddns: bool = True,
            hackertarget: bool = True, report: dict | None = None) -> list[Subdomain]:
    """多源被动子域收集。

    `report` (可选 dict) 会写入每个源的可用性/失败原因, 供上层如实展示
    (例: {"crt.sh": "200 1234 条", "certspotter": "429 rate_limited"}).
    """
    domain = (domain or "").strip().lower().lstrip("*.").rstrip(".")
    results: dict[str, set] = {}
    ips: dict[str, str] = {}
    report = report if report is not None else {}

    def add(name: str, source: str, ip: str | None = None) -> None:
        kept = _keep(name, domain)
        if not kept:
            return
        results.setdefault(kept, set()).add(source)
        if ip and ip not in ("0.0.0.0", "-", "") and kept not in ips:
            ips[kept] = ip

    with _client(proxy, timeout) as client:
        if crtsh:
            try:
                # 关键: `%.domain` 必须由 httpx 编码 (裸 `%` 会让 crt.sh 匹配不到任何证书 → 永远 0 条)
                resp = client.get(CRTSH_URL, params={"q": f"%.{domain}", "output": "json"})
                if resp.status_code == 200:
                    entries = resp.json()
                    n = 0
                    for entry in entries if isinstance(entries, list) else []:
                        for name in str(entry.get("name_value", "")).splitlines():
                            add(name, "crt.sh")
                            n += 1
                    report["crt.sh"] = f"200 {len(entries)} 条记录 / {n} 个名称"
                else:
                    report["crt.sh"] = f"HTTP {resp.status_code}"
            except Exception as exc:
                report["crt.sh"] = f"{type(exc).__name__}: {str(exc)[:80]}"
        if certspotter:
            try:
                resp = client.get(CERTSPOTTER_URL, params={
                    "domain": domain, "include_subdomains": "true", "expand": "dns_names"})
                if resp.status_code == 200:
                    data = resp.json()
                    for entry in data if isinstance(data, list) else []:
                        for name in entry.get("dns_names", []):
                            add(name, "certspotter")
                    report["certspotter"] = f"200 {len(data)} 条签发记录"
                else:
                    detail = ""
                    try:
                        detail = str(resp.json().get("code") or "")
                    except Exception:
                        pass
                    report["certspotter"] = f"HTTP {resp.status_code} {detail}".strip()
            except Exception as exc:
                report["certspotter"] = f"{type(exc).__name__}: {str(exc)[:80]}"
        if rapiddns:
            try:
                resp = client.get(RAPIDDNS_URL.format(domain=domain), params={"full": "1"})
                if resp.status_code == 200:
                    found = 0
                    # 表格行: <tr><td>host.domain</td><td>ip</td>...
                    for row in re.findall(r"<tr[^>]*>(.*?)</tr>", resp.text, re.S | re.I):
                        cells = [re.sub(r"<[^>]+>", "", c).strip()
                                 for c in re.findall(r"<td[^>]*>(.*?)</td>", row, re.S | re.I)]
                        if not cells:
                            continue
                        add(cells[0], "rapiddns", cells[1] if len(cells) > 1 else None)
                        found += 1
                    report["rapiddns"] = f"200 {found} 行"
                else:
                    report["rapiddns"] = f"HTTP {resp.status_code}"
            except Exception as exc:
                report["rapiddns"] = f"{type(exc).__name__}: {str(exc)[:80]}"
        if hackertarget:
            try:
                resp = client.get(HACKERTARGET_URL, params={"q": domain})
                if resp.status_code == 200:
                    text = resp.text
                    if "API count exceeded" in text or "error" in text.lower()[:40]:
                        report["hackertarget"] = f"配额/错误: {text.strip()[:60]}"
                    else:
                        found = 0
                        for line in text.splitlines():
                            parts = line.strip().split(",")
                            if len(parts) >= 2:
                                add(parts[0], "hackertarget", parts[1])
                                found += 1
                        report["hackertarget"] = f"200 {found} 行"
                else:
                    report["hackertarget"] = f"HTTP {resp.status_code}"
            except Exception as exc:
                report["hackertarget"] = f"{type(exc).__name__}: {str(exc)[:80]}"

    subs = [Subdomain(name=name, sources=sorted(sources), ip=ips.get(name))
            for name, sources in results.items()]
    subs.sort(key=lambda s: s.name)
    report["_total"] = f"{len(subs)} 个子域"
    return subs


def resolve(name: str) -> str | None:
    try:
        return socket.getaddrinfo(name, None, socket.AF_INET)[0][4][0]
    except (socket.gaierror, OSError, IndexError):
        return None


def resolve_all(name: str) -> list[str]:
    """全部 A 记录 (同 IP 反查/历史 IP 用得上)。"""
    try:
        infos = socket.getaddrinfo(name, None, socket.AF_INET)
    except (socket.gaierror, OSError):
        return []
    return sorted({i[4][0] for i in infos if i[4]})


def brute(domain: str, wordlist: list[str], *, proxy: str | None = None) -> list[Subdomain]:
    found = []
    for word in wordlist:
        word = word.strip()
        if not word or word.startswith("#"):
            continue
        candidate = f"{word}.{domain}"
        ip = resolve(candidate)
        if ip:
            found.append(Subdomain(name=candidate, sources=["brute"], ip=ip))
    return found
