"""`rangers recon` 命令组: 公司名/域名/IP → 资产测绘 (多源情报 + 存活探测)。"""
from __future__ import annotations

import json
import re
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from rangers.config import load_config
from rangers.modules.recon import service
from rangers.tools import sources

app = typer.Typer(add_completion=False,
                  help="资产测绘 — 公司名/域名/IP → 关联资产(备案域名/分支/投资/小程序/APP) → 存活与候选")
console = Console()


@app.callback()
def _recon() -> None:
    """资产测绘 — 公司名/域名/IP → 关联资产 → 存活指纹 → 候选清单"""


@app.command("run")
def run_cmd(
    targets: list[str] = typer.Argument(..., help="公司名 / 域名 / IP (可多个)"),
    out: Path = typer.Option("recon", "--out", help="产物根目录"),
    depth: int = typer.Option(1, "--depth", help="关联企业展开轮数 (0=只看目标企业)"),
    max_hosts: int = typer.Option(200, "--max-hosts", help="主机上限"),
    threads: int = typer.Option(8, "--threads", help="并发线程数"),
    brute: bool = typer.Option(False, "--brute", help="追加内置字典子域名爆破"),
    no_probe: bool = typer.Option(False, "--no-probe", help="只做情报收集, 不做 HTTP 探活"),
    delay: float = typer.Option(1.0, "--delay", help="第三方源请求间隔(秒), 防风控"),
    same_ip: int = typer.Option(3, "--same-ip", help="同 IP 反查的 IP 数量上限 (0=关闭)"),
) -> None:
    """公司名/域名/IP → 资产清单 + 报告 (公司情报 + 备案 + 子域 + 同IP + 探活)"""
    cleaned = [t.strip() for t in targets if t and t.strip()]
    if not cleaned:
        console.print("[red]请提供至少一个公司名/域名/IP[/red]")
        raise typer.Exit(1)

    try:
        summaries = service.run_recon(cleaned, out, depth=depth, max_hosts=max_hosts,
                                      threads=threads, brute=brute, probe_http=not no_probe,
                                      delay=delay, same_ip_limit=same_ip)
    except (ValueError, RuntimeError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1)

    for s in summaries:
        c = s["counts"]
        console.print(f"[green]{s['target']}[/green] ({s['kind']}) — 域名 {c['domains']} / "
                      f"主机 {c['hosts']} / 存活 {c['alive']} "
                      f"(高 {c['high']} · 中 {c['medium']}) · 同IP站点 {c['same_ip_sites']}")
        console.print(f"  报告: {s['report']}")
        console.print(f"  CSV : {Path(s['out_dir']) / 'assets.csv'}")
        if s["source_errors"]:
            console.print(f"  [yellow]数据源告警 {len(s['source_errors'])} 条[/yellow] "
                          f"(详见 {Path(s['out_dir']) / 'sources.json'})")

    table = Table(title="高价值候选")
    for col in ("目标", "主机", "优先级", "原因"):
        table.add_column(col)
    for s in summaries:
        try:
            data = json.loads((Path(s["out_dir"]) / "candidates.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        for cand in data.get("candidates", [])[:40]:
            if cand["priority"] in ("high", "medium"):
                table.add_row(s["target"], cand["target"], cand["priority"],
                              "; ".join(cand["reasons"])[:70])
    if table.rows:
        console.print(table)
    console.print("[dim]后续: rangers init https://<host> 开工作区, 或 rangers sweep "
                  "<out>/candidates.json 批量联动[/dim]")


@app.command("reverse")
def reverse_cmd(
    query: str = typer.Argument(..., help="备案号 (如 粤B2-20090059-5) 或 公司名"),
    by: str = typer.Option("auto", "--by", help="icp | unit | auto (默认按输入猜)"),
    out: Path = typer.Option(None, "--out", help="把域名清单写到文件 (每行一个)"),
    delay: float = typer.Option(3.0, "--delay", help="请求间隔(秒); 爱站限流严, 建议 ≥3"),
) -> None:
    """爱站备案反查: 备案号/公司名 → 该主体名下备案域名清单 (低频用, 被限流时如实告知)

    这是"公司名/备案号 → 名下全部域名"最快的通道 (实测一次可拿到上百个域名),
    但爱站对反查限流较严 (返回 200 空体) —— 单独低频调用成功率最高。
    """
    from rangers.config import load_config
    from rangers.tools import sources

    cfg = load_config()
    cookie = cfg.source_cookie("aizhan")
    if not cookie:
        console.print("[red]未配置爱站 cookie[/red] ([sources.aizhan] 或 RANGERS_AIZHAN_COOKIE)")
        raise typer.Exit(1)
    mode = by if by in ("icp", "unit") else (
        "icp" if re.search(r"(ICP|B2|备).{0,4}[0-9]{4,}", query, re.I) else "unit")
    unit_keyword = query if mode == "unit" else None
    res = sources.aizhan.icp_reverse(cookie, query, by=mode, unit_keyword=unit_keyword,
                                     delay=delay, timeout=40)
    if not res.ok:
        console.print(f"[yellow]反查失败:[/yellow] {res.error}")
        console.print("[dim]爱站反查限流较常见: 等几分钟再试, 或调大 --delay[/dim]")
        raise typer.Exit(2)
    domains = (res.data or {}).get("domains") or []
    console.print(f"[green]{query}[/green] ({mode} 反查) → 域名 {len(domains)} 个")
    table = Table(title="名下备案域名")
    for col in ("序号", "域名", "备案号", "主办单位", "审核时间"):
        table.add_column(col)
    for i, row in enumerate((res.data or {}).get("rows", [])[:60], 1):
        table.add_row(str(i), row.get("domain", ""), row.get("icpno", "")[:22],
                      row.get("unit", "")[:26], row.get("shdate", ""))
    if table.rows:
        console.print(table)
    if out:
        out.write_text("\n".join(domains) + "\n", encoding="utf-8")
        console.print(f"[dim]已写入 {out} ({len(domains)} 个域名)[/dim]")
    console.print("[dim]这些域名可直接喂: rangers recon run <域名> --depth 0[/dim]")


@app.command("sources")
def sources_cmd() -> None:
    """数据源体检: 各源 cookie 是否配置 (不发请求)"""
    cfg = load_config()
    table = Table(title="外部信息源")
    for col in ("源", "用途", "cookie", "状态"):
        table.add_column(col)
    uses = {"aizhan": "备案/SEO/同IP反查", "chinaz": "whois/子域名/备案",
            "riskbird": "企业信息/分支/投资/备案域名/小程序/APP"}
    info = sources.available_sources(cfg)
    for name, meta in info.items():
        state = "[green]就绪[/green]" if meta["configured"] else "[yellow]未配置[/yellow]"
        table.add_row(name, uses[name], f"len={meta['cookie_len']}", state)
    console.print(table)
    console.print("[dim]配置: rangers.toml [sources.<名>] cookie = \"...\" "
                  "或环境变量 RANGERS_<名>_COOKIE[/dim]")
