"""`rangers miniapp` 命令组: 小程序包扫描/解包/分析。"""
from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from rangers.modules.miniapp import service, wxapkg

app = typer.Typer(add_completion=False, help="小程序测试 — wxapkg 解包 + API/密钥提取")
console = Console()


@app.command()
def scan(
    cache: Path = typer.Option(None, "--cache", help="额外扫描目录 (默认自动找微信缓存)"),
) -> None:
    """扫描 PC 微信缓存中的小程序包"""
    pkgs = service.scan_cache(cache)
    if not pkgs:
        console.print("[yellow]未发现 wxapkg — 先在 PC 微信里打开目标小程序, "
                      "或用 --cache 指定目录[/yellow]")
        return
    table = Table(title=f"wxapkg x{len(pkgs)}")
    table.add_column("标题", max_width=24)
    table.add_column("AppID")
    table.add_column("大小", justify="right")
    table.add_column("路径", max_width=60)
    for p in pkgs:
        size = f"{p['size'] / 1024:.0f}K"
        table.add_row(p["title"] or "-", p["appid"] or "-", size, p["path"])
    console.print(table)
    console.print("[dim]下一步: rangers miniapp run <路径>[/dim]")


@app.command("list")
def list_pkgs(
    cache: Path = typer.Option(None, "--cache", help="额外扫描目录"),
    limit: int = typer.Option(20, "--limit", help="最多显示多少个"),
) -> None:
    """列出本机缓存包 (含入口页/tab 文案, 便于认出是哪个小程序)"""
    pkgs = [p for p in service.scan_cache(cache) if p["path"].endswith("__APP__.wxapkg")]
    if not pkgs:
        console.print("[yellow]没有缓存包 — 先在 PC 微信打开目标小程序[/yellow]")
        return
    table = Table(title=f"wxapkg x{len(pkgs)}")
    table.add_column("AppID")
    table.add_column("入口页", max_width=28)
    table.add_column("tab", max_width=20)
    table.add_column("大小", justify="right")
    for item in pkgs[:limit]:
        info = service.describe(item["path"])
        table.add_row(item.get("appid") or "?", info.get("entry") or "-",
                      "/".join(info.get("tabs") or []) or "-",
                      f"{int((item.get('size') or 0)/1024)}K")
    console.print(table)
    console.print("[dim]建任务时把 AppID 填进「小程序名称」也能直接命中[/dim]")


@app.command("roots")
def roots() -> None:
    """这个机器上会扫描哪些小程序缓存目录 (排查"找不到包"用)"""
    docs = service.documents_dirs()
    items = service.roots_report()
    console.print("[bold]文档目录:[/bold] " + " | ".join(str(d) for d in docs))
    if not items:
        console.print("[yellow]没有发现微信小程序缓存目录[/yellow] — 先在 PC 微信打开一次目标小程序")
        return
    for item in items:
        console.print(f"  · {item}")


@app.command()
def find(
    keyword: str = typer.Argument(..., help="小程序名称/关键词 (模糊匹配, 如 keep)"),
    cache: Path = typer.Option(None, "--cache", help="额外扫描目录"),
) -> None:
    """按名字找包 (模糊匹配标题/AppID/路径)"""
    out = service.resolve(keyword, extra=cache)
    if out.get("ok"):
        pkg = out.get("pkg") or {}
        console.print(f"[green]命中:[/green] {pkg.get('title') or '-'} "
                      f"{pkg.get('appid') or ''} → {out['path']}")
        return
    if out.get("reason") == "ambiguous":
        console.print("[yellow]匹配到多个包, 请换更精确的关键词或直接用路径:[/yellow]")
        for item in out.get("candidates") or []:
            console.print(f"  · {item.get('title') or '(无标题)'} {item.get('appid') or ''} "
                          f"{int((item.get('size') or 0)/1024)}K  {item.get('path')}")
        return
    console.print(f"[yellow]没找到「{keyword}」— 先在 PC 微信打开一次该小程序, "
                  f"或用 --cache 指定目录[/yellow]")


@app.command()
def unpack(
    pkg: Path = typer.Argument(..., help="wxapkg 文件路径"),
    out: Path = typer.Option(None, "--out", help="解包输出目录 (默认 miniapp/<名>/unpacked)"),
) -> None:
    """解包 wxapkg (自动识别 V1MM 加密)"""
    data, files = wxapkg.load_pkg(pkg)
    out_dir = out or Path("miniapp") / pkg.stem / "unpacked"
    out_dir.mkdir(parents=True, exist_ok=True)
    written = wxapkg.extract_files(data, files, out_dir)
    console.print(f"[green]解包完成:[/green] {len(written)} 个文件 → {out_dir}")
    console.print(f"[dim]下一步: rangers miniapp analyze {out_dir}[/dim]")


@app.command("analyze")
def analyze_cmd(
    directory: Path = typer.Argument(..., help="已解包目录"),
    name: str = typer.Option(None, "--name", help="报告名 (默认目录名)"),
    out: Path = typer.Option(None, "--out", help="报告输出目录 (默认 miniapp/<名>/)"),
) -> None:
    """对已解包目录做 API/密钥分析并出报告"""
    from rangers.modules.miniapp import analyze as analyze_mod

    result = analyze_mod.analyze_tree(directory)
    out_dir = out or Path("miniapp") / (name or directory.name)
    out_dir.mkdir(parents=True, exist_ok=True)
    report = analyze_mod.write_report(out_dir, name or directory.name, result)
    _print_result(result, report)


@app.command()
def run(
    pkg: Path = typer.Argument(..., help="wxapkg 文件路径 (rangers miniapp scan 可查)"),
    out: Path = typer.Option("miniapp", "--out", help="产物根目录"),
    name: str = typer.Option(None, "--name", help="项目名 (默认包名/上层目录)"),
) -> None:
    """一步到位: 解包 + 分析 + 报告"""
    try:
        result = service.run_package(pkg, out, name)
    except (ValueError, RuntimeError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1)
    _print_result(result, Path(result["report"]))


def _print_result(result: dict, report: Path) -> None:
    pages = (result.get("pages_info") or {}).get("pages") or []
    console.print(f"[green]分析完成[/green] — 报告: {report}")
    console.print(f"  扫描文件 {result['scanned_files']} · 页面 {len(pages)} · "
                  f"API 域名 {len(result['apis'])} · 密钥 {len(result['secrets'])}")
    for a in result["apis"][:10]:
        console.print(f"  [cyan]API[/cyan] {a['host']} (x{a['count']})")
    for s in result["secrets"][:10]:
        console.print(f"  [red]密钥[/red] {s['label']}: {s['value']}  ({s['file']})")
    if result["apis"]:
        console.print("[dim]后续: 确认授权后 rangers init https://<域名> 开工作区测试[/dim]")
