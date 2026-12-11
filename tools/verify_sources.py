"""外部信息源真机体检脚本 (需先在 rangers.toml 配好 cookie)。

只读、低频: 每个源各打 1~2 次真实接口, 打印解析结果并以退出码报告是否可用。
测试套件里的源用例全是 mock, 这个脚本用于确认站点当前是否仍然可用/字段是否漂移。

用法:
  .venv\\Scripts\\python.exe tools/verify_sources.py [--company 公司名] [--domain 域名] [--ip IP]
返回码 0 = 关键项全部通过; 1 = 有失败项 (逐项打印原因)。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from rangers.config import load_config      # noqa: E402
from rangers.tools import sources           # noqa: E402

FAILURES: list[str] = []


def check(label: str, ok: bool, detail: str = "") -> None:
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}{' — ' + detail if detail else ''}")
    if not ok:
        FAILURES.append(label)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--company", default="腾讯科技（深圳）有限公司")
    ap.add_argument("--domain", default="qq.com")
    ap.add_argument("--ip", default="121.14.77.201")
    args = ap.parse_args()

    cfg = load_config()
    print("=== 源可用性 (配置层) ===")
    for name, info in sources.available_sources(cfg).items():
        print(f"  {name:9s} configured={info['configured']} cookie_len={info['cookie_len']}")

    print("\n=== 风鸟: 公司 → 企业档案 ===")
    rb = sources.riskbird.profile(cfg.source_cookie("riskbird"), args.company, size=5, delay=0.8)
    data = rb.data or {}
    basic = data.get("basic") or {}
    print(f"  ok={rb.ok} error={rb.error}")
    print(f"  匹配: {data.get('matched', {}).get('entName')} | 工商: {basic.get('uniscid')} "
          f"/ 法人 {basic.get('personName')} / {basic.get('entStatus')}")
    check("风鸟: 工商信息", bool(basic.get("uniscid")), str(basic.get("uniscid")))
    dims = data.get("dimensions") or {}
    for name in ("companyBranch", "companyInvestDirect", "propertyIcp", "propertyMiniprogram"):
        row = dims.get(name) or {}
        print(f"    {name:22s} total={row.get('total')} rows={len(row.get('rows') or [])}")
    check("风鸟: 分支机构", bool((dims.get("companyBranch") or {}).get("rows")))
    check("风鸟: 备案域名", bool((dims.get("propertyIcp") or {}).get("rows")))

    print("\n=== 爱站: 备案 + SEO ===")
    az = sources.aizhan.domain_profile(cfg.source_cookie("aizhan"), args.domain, delay=0.8)
    beian = (az.data or {}).get("beian") or {}
    print(f"  ok={az.ok} error={az.error} 备案={json.dumps(beian, ensure_ascii=False)}")
    check("爱站: 备案号", bool(beian.get("icp")), str(beian.get("icp")))

    print("\n=== 爱站: 同 IP 反查 ===")
    ip = sources.aizhan.same_ip(cfg.source_cookie("aizhan"), args.ip, delay=0.8)
    sites = (ip.data or {}).get("sites") or []
    print(f"  ok={ip.ok} error={ip.error} 站点数={len(sites)}")
    for s in sites[:3]:
        print(f"    {s['domain']:32s} {s['title'][:28]}")
    check("爱站: 同 IP 站点", bool(sites), f"{len(sites)} 个")

    print("\n=== 站长之家: whois ===")
    cz = sources.chinaz.whois(cfg.source_cookie("chinaz"), args.domain, delay=0.8)
    whois = (cz.data or {}).get("whois") or {}
    print(f"  ok={cz.ok} error={cz.error} whois={json.dumps(whois, ensure_ascii=False)[:200]}")
    check("站长之家: whois", bool(whois.get("registered") or whois.get("registrar")))

    print("\n=== 站长之家: 子域名 / 备案 (best-effort) ===")
    sub = sources.chinaz.subdomains(cfg.source_cookie("chinaz"), args.domain, delay=0.8)
    print(f"  子域名 ok={sub.ok} error={sub.error} 数量={(sub.data or {}).get('total')}")
    icp = sources.chinaz.icp(cfg.source_cookie("chinaz"), args.domain, delay=0.8)
    print(f"  备案   ok={icp.ok} error={icp.error}")

    print()
    if FAILURES:
        print(f"结果: {len(FAILURES)} 项失败 -> {FAILURES}")
        return 1
    print("结果: 关键项全部通过")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
