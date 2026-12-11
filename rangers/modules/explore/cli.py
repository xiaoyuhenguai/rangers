"""`rangers explore` 命令组: 域名资产探测 (被动子域 + 低危 GET 探测)。"""
from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from rangers.config import load_config
from rangers.modules.explore import service

app = typer.Typer(add_completion=False,
                  help="资产探测 — 域名 → 子域名/存活/指纹/密钥/敏感路径 → 候选清单")
console = Console()


@app.callback()
def _explore() -> None:
    """资产探测 — 域名 → 子域名/存活/指纹/密钥/敏感路径 → 候选清单"""


@app.command("run")
def run_cmd(
    domains: list[str] = typer.Argument(..., help="根域名 (可多个)"),
    out: Path = typer.Option("explore", "--out", help="产物根目录"),
    brute: bool = typer.Option(False, "--brute", help="启用内置字典子域名爆破 (主动 DNS)"),
    max_hosts: int = typer.Option(200, "--max-hosts", help="每域名探测主机上限"),
    threads: int = typer.Option(8, "--threads", help="并发线程数"),
    no_sensitive: bool = typer.Option(False, "--no-sensitive", help="跳过敏感路径探测"),
) -> None:
    """域名 → 资产清单 + 薄弱点 (被动子域收集 + 只读 GET 探测)"""
    cleaned = [d for d in (d.strip() for d in domains) if d]
    if not cleaned:
        console.print("[red]请提供至少一个根域名[/red]")
        raise typer.Exit(1)

    try:
        cfg = load_config()
        proxy = cfg.proxy.target if cfg.proxy and cfg.proxy.target else None
    except Exception:
        proxy = None

    try:
        summaries = service.run_explore(cleaned, out, brute=brute,
                                        max_hosts=max_hosts, threads=threads,
                                        proxy=proxy, skip_sensitive=no_sensitive)
    except (ValueError, RuntimeError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1)

    for s in summaries:
        c = s["counts"]
        console.print(f"[green]{s['domain']}[/green] — 子域 {s['subdomains']} / "
                      f"解析 {s['resolved']} / 存活 {s['alive']} "
                      f"(高 {c['high']} · 中 {c['medium']} · 低 {c['low']})")
        console.print(f"  报告: {s['report']}")
        console.print(f"  候选: {Path(s['out_dir']) / 'candidates.json'}")

    table = Table(title="高价值候选")
    table.add_column("域名")
    table.add_column("主机")
    table.add_column("优先级")
    table.add_column("原因")
    import json

    for s in summaries:
        cands_path = Path(s["out_dir"]) / "candidates.json"
        try:
            cands = json.loads(cands_path.read_text(encoding="utf-8"))["candidates"]
        except (OSError, json.JSONDecodeError, KeyError):
            continue
        for c in cands:
            if c["priority"] in ("high", "medium"):
                table.add_row(s["domain"], c["host"], c["priority"],
                              "; ".join(c["reasons"])[:80])
    if table.rows:
        console.print(table)
    console.print("[dim]后续: rangers init https://<host> 逐个开工作区, 或 rangers sweep 联动[/dim]")
