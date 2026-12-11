"""`rangers sweep` 命令组: 全资产联动 (explore → 批量 workspace → 并行评估)。"""
from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from rangers.modules.sweep import service

app = typer.Typer(add_completion=False,
                  help="全量联动 — candidates/域名 → 批量 workspace → (可选) 并行评估")
console = Console()


@app.callback()
def _sweep() -> None:
    """全量联动 — candidates/域名 → 批量 workspace → (可选) 并行评估"""


@app.command("plan")
def plan_cmd(
    inputs: list[str] = typer.Argument(..., help="explore 产出的 candidates.json 或根域名 (可多个)"),
    out: Path = typer.Option("sweep", "--out", help="产物根目录"),
    max_targets: int = typer.Option(10, "--max-targets", help="初始化 workspace 数上限"),
    priority: str = typer.Option("high,medium", "--priority", help="纳入的优先级 (逗号分隔)"),
    explore_out: Path = typer.Option("explore", "--explore-out", help="内联 explore 产物目录"),
    ws_root: Path = typer.Option(None, "--ws-root", help="workspace 根目录 (默认 ./workspace)"),
) -> None:
    """candidates → 优先级过滤 → 批量初始化 workspace → sweep-plan.json (不主动测试)"""
    priorities = tuple(p.strip() for p in priority.split(",") if p.strip())
    try:
        result = service.plan_sweep(inputs, out, priorities=priorities,
                                    max_targets=max_targets,
                                    explore_out=explore_out, ws_root=ws_root)
    except (ValueError, RuntimeError, OSError, json.JSONDecodeError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1)

    plan = result["plan"]
    console.print(f"[green]sweep 计划[/green] {plan['name']} — 候选 {plan['candidates_total']} "
                  f"→ 选中 {result['selected']} (新建 {result['created']})")
    console.print(f"  计划: {Path(result['out_dir']) / 'sweep-plan.json'}")
    console.print(f"  汇总: {result['summary']}")
    table = Table(title="目标")
    table.add_column("主机")
    table.add_column("优先级")
    table.add_column("原因")
    for e in plan["targets"]:
        table.add_row(e["host"], e["priority"], "; ".join(e["reasons"])[:70])
    if table.rows:
        console.print(table)
    console.print("[dim]执行 (须确认全部目标已授权): rangers sweep execute <sweep-plan.json>[/dim]")


@app.command("execute")
def execute_cmd(
    plan_path: Path = typer.Argument(..., help="sweep plan 的 sweep-plan.json",
                                     exists=True),
    parallel: int = typer.Option(2, "--parallel", help="并行 workspace 数"),
    max_steps: int = typer.Option(300, "--max-steps", help="单工作流最大步数"),
    yes: bool = typer.Option(False, "--yes", help="跳过授权确认"),
) -> None:
    """按计划并行执行各 workspace 的完整工作流 (主动测试, 需授权)"""
    if not yes:
        console.print("[yellow]将 对计划内全部目标执行主动测试[/yellow] — 确认均在授权范围内后加 --yes 重跑")
        raise typer.Exit(1)
    try:
        result = service.execute_sweep(plan_path, parallel=parallel, max_steps=max_steps)
    except (ValueError, RuntimeError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1)

    ok = sum(1 for r in result["results"] if r["ok"])
    console.print(f"[green]执行完成[/green] {ok}/{len(result['results'])} 成功 — {result['out_dir']}")
    table = Table(title="执行结果")
    table.add_column("主机")
    table.add_column("阶段")
    table.add_column("发现")
    for s in result["stats"]:
        findings = ", ".join(f"{k}:{v}" for k, v in sorted(
            (s.get("findings") or {}).items())) or "-"
        mark = "✓" if s.get("exec_ok") else "✗"
        table.add_row(f"{mark} {Path(s.get('workspace', '?')).name}",
                      s.get("stage", "?"), findings)
    if table.rows:
        console.print(table)
    console.print(f"[dim]汇总: {Path(result['out_dir']) / 'summary.md'}[/dim]")
