"""`rangers mobile` 命令组: APK 静态分析。"""
from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from rangers.modules.mobile import service

app = typer.Typer(add_completion=False, help="APP 测试 — APK 静态分析 (组件/深链/API/密钥)")
console = Console()


@app.callback()
def _mobile() -> None:
    """APP 测试 — APK 静态分析 (组件/深链/API/密钥)"""


@app.command("analyze")
def analyze_cmd(
    apk: Path = typer.Argument(..., help="APK 文件路径", exists=True),
    out: Path = typer.Option("mobile", "--out", help="产物根目录"),
    name: str = typer.Option(None, "--name", help="项目名 (默认 APK 文件名)"),
) -> None:
    """APK 静态分析: 清单/导出组件/深链/dex 字符串/密钥/签名 → 报告"""
    import zipfile

    try:
        with zipfile.ZipFile(apk) as zf:
            if "AndroidManifest.xml" not in zf.namelist():
                console.print("[red]不是有效 APK (缺 AndroidManifest.xml)[/red]")
                raise typer.Exit(1)
    except zipfile.BadZipFile:
        console.print("[red]不是有效的 zip/APK 文件[/red]")
        raise typer.Exit(1)

    result = service.run_apk(apk, out, name)
    _print_result(result)


def _print_result(result: dict) -> None:
    console.print(f"[green]分析完成[/green] — 报告: {result['report']}")
    console.print(f"  包名 {result['package'] or '?'} · 组件 {len(result['components'])} "
                  f"(导出 {len(result['exported_components'])}) · 深链 {len(result['deep_links'])}")
    console.print(f"  API 域名 {len(result['api_hosts'])} · 密钥 {len(result['secrets'])} · "
                  f"敏感权限 {len(result['dangerous_permissions'])}")
    app = result["app"]
    flags = []
    if app["debuggable"]:
        flags.append("[red]debuggable[/red]")
    if app["allow_backup"]:
        flags.append("[yellow]allowBackup[/yellow]")
    if app["cleartext_traffic"]:
        flags.append("[yellow]明文流量[/yellow]")
    if result["signals"]:
        flags.append("信号: " + ", ".join(result["signals"]))
    if flags:
        console.print("  " + " · ".join(flags))

    if result["exported_components"]:
        table = Table(title="导出组件")
        table.add_column("类型")
        table.add_column("组件", max_width=60)
        for c in result["exported_components"][:15]:
            table.add_row(c["type"], c["name"])
        console.print(table)
    for d in result["deep_links"][:10]:
        console.print(f"  [cyan]深链[/cyan] {d['scheme']}://{d['host'] or '*'}  ({d['component']})")
    for a in result["api_hosts"][:10]:
        console.print(f"  [cyan]API[/cyan] {a['host']} (x{a['count']})")
    for s in result["secrets"][:10]:
        console.print(f"  [red]密钥[/red] {s['label']}: {s['value']}")
    console.print("[dim]后续: API 域名确认授权后 rangers init; 导出组件/深链做动态验证[/dim]")
