from __future__ import annotations

import json
import shutil
from pathlib import Path
from urllib.parse import urlparse

import httpx
import typer
from rich.console import Console
from rich.table import Table

from rangers import __version__
from rangers.config import DEFAULT_CONFIG_TEXT, load_config
from rangers.core import dag
from rangers.core.paths import (
    DB_NAME,
    create_workspace,
    default_port,
    find_workspace,
    host_of,
    require_workspace,
)
from rangers.core.scope import ScopeGuard
from rangers.core.state import StateRepo, new_id
from rangers.graph.build import build_app, run_workflow
from rangers.tools import importers
from rangers.tools import crawler as crawler_mod
from rangers.tools import fingerprint as fingerprint_mod
from rangers.tools import jsanalyze as js_mod
from rangers.tools import payloadgen
from rangers.tools import websearch as websearch_mod
from rangers.tools.cve import CveDb, find_vulnify_db
from rangers.tools.subdomains import brute as subdomains_brute
from rangers.tools.subdomains import collect as subdomains_collect

app = typer.Typer(add_completion=False, help="Rangers — autonomous pentest agent system")
console = Console()

scope_app = typer.Typer(help="scope origin 管理")
approvals_app = typer.Typer(help="风险审批管理")
import_app = typer.Typer(help="流量导入 (har/raw/burp)")
app.add_typer(scope_app, name="scope")
app.add_typer(approvals_app, name="approvals")
app.add_typer(import_app, name="import")


def _open_repo(ws_arg: str) -> tuple[Path, StateRepo]:
    ws = require_workspace(ws_arg)
    return ws, StateRepo(ws / DB_NAME)


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"rangers {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False, "--version", callback=_version_callback, is_eager=True,
        help="显示版本",
    ),
) -> None:
    """Rangers — autonomous pentest agent system"""


@app.command()
def init(
    target_url: str = typer.Argument(..., help="目标 URL,如 https://example.com"),
    new: bool = typer.Option(False, "--new", help="同 host 已有工作区时报错而非续跑"),
) -> None:
    """初始化(或续跑)一个评估工作区"""
    parsed = urlparse(target_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        console.print(f"[red]invalid target url:[/red] {target_url}")
        raise typer.Exit(1)

    host = host_of(target_url)
    existing = find_workspace(host)
    if existing is not None:
        if new:
            console.print(f"[red]workspace already exists:[/red] {existing}")
            raise typer.Exit(1)
        console.print(f"[yellow]resuming existing workspace:[/yellow] {existing}")
        raise typer.Exit(0)

    ws = create_workspace(host)
    repo = StateRepo(ws / DB_NAME)
    repo.create_run(target_url)
    repo.add_scope_origin(parsed.scheme, host, default_port(target_url), note="init 默认 origin")
    repo.seed_stage_tasks(dag.TASK_SPECS)
    repo.add_event("run.init", {"target": target_url, "workspace": str(ws)})
    console.print(f"[green]workspace created:[/green] {ws}")
    _print_status(repo, ws)
    repo.close()


@app.command("diagnostics")
def diagnostics_cmd(
    workspace: str = typer.Argument(..., help="工作区 (host 名或路径)"),
    full: bool = typer.Option(False, "--full", help="附带日志与数据库 (含目标信息, 需用户同意)"),
    out: str = typer.Option("", "--out", help="输出目录 (默认工作区/diagnostics)"),
) -> None:
    """导出使用诊断包 (摘要 report.md/json; --full 才带日志与库)。"""
    from rangers.core.diagnostics import export
    ws = require_workspace(workspace)
    result = export(ws, full=full, out_dir=Path(out) if out else None)
    console.print(f"[green]诊断包已生成[/green] {result['path']}")
    console.print(f"回执号: [bold]{result['receipt']}[/bold] · "
                  f"大小 {result['bytes']/1024:.0f} KB · 模式 {'完整' if full else '摘要'}")


@app.command()
def status(workspace: str = typer.Argument(..., help="工作区 (host 名或路径)")) -> None:
    """查看工作区运行状态"""
    ws, repo = _open_repo(workspace)
    _print_status(repo, ws)
    repo.close()


def _print_status(repo: StateRepo, ws: Path) -> None:
    run = repo.get_run()
    if run is None:
        console.print("[red]no run record[/red]")
        return
    console.print(f"[bold]target[/bold]    {run['target_url']}")
    console.print(f"[bold]platform[/bold]  {run['platform']}")
    console.print(f"[bold]workspace[/bold] {ws}")
    stage = dag.current_stage(repo)
    console.print(f"[bold]stage[/bold]     {stage or 'all stages terminal'}")

    origins = repo.list_scope_origins()
    scope_table = Table(title="scope", show_header=True)
    scope_table.add_column("origin")
    scope_table.add_column("note")
    for o in origins:
        scope_table.add_row(f"{o['scheme']}://{o['host']}:{o['port']}", o["note"] or "")
    console.print(scope_table)

    tasks = repo.list_tasks()
    task_table = Table(title=f"tasks ({len(tasks)})", show_header=True)
    for col in ("id", "stage", "role", "title", "status"):
        task_table.add_column(col)
    for t in tasks:
        status_txt = t["status"]
        color = {"done": "green", "skipped": "yellow", "claimed": "cyan"}.get(status_txt, "white")
        task_table.add_row(t["id"], t["stage"], t["role"] or "", t["title"], f"[{color}]{status_txt}[/{color}]")
    console.print(task_table)

    console.print(
        f"traffic: {repo.count_traffic()} total "
        f"({repo.count_traffic(trusted=True)} trusted / "
        f"{repo.count_traffic(trusted=False)} untrusted)"
    )


@scope_app.command("add")
def scope_add(
    workspace: str = typer.Argument(...),
    url: str = typer.Argument(..., help="要加入 scope 的 URL"),
    note: str = typer.Option("", "--note"),
) -> None:
    ws, repo = _open_repo(workspace)
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        console.print("[red]invalid url[/red]")
        raise typer.Exit(1)
    added = repo.add_scope_origin(parsed.scheme, host_of(url), default_port(url), note or None)
    console.print("[green]scope origin added[/green]" if added else "[yellow]already in scope[/yellow]")
    repo.close()


@scope_app.command("list")
def scope_list(workspace: str = typer.Argument(...)) -> None:
    ws, repo = _open_repo(workspace)
    for o in repo.list_scope_origins():
        console.print(f"{o['scheme']}://{o['host']}:{o['port']}  {o['note'] or ''}")
    repo.close()


@approvals_app.command("grant")
def approvals_grant(
    workspace: str = typer.Argument(...),
    risk: str = typer.Argument(..., help="P2 / P3 / P4"),
    purpose: str = typer.Option(..., "--purpose", help="用途说明"),
    uses: int = typer.Option(1, "--uses", help="授权次数"),
    ttl: int = typer.Option(0, "--ttl", help="有效分钟数,0 = 使用配置默认"),
) -> None:
    cfg = load_config()
    ws, repo = _open_repo(workspace)
    risk = risk.upper()
    if risk not in ("P2", "P3", "P4"):
        console.print("[red]risk must be P2 / P3 / P4[/red]")
        raise typer.Exit(1)
    minutes = ttl if ttl > 0 else cfg.runtime.approval_ttl_minutes
    approval_id = repo.grant_approval(risk, purpose, uses=uses, ttl_minutes=minutes)
    console.print(
        f"[green]approval #{approval_id}[/green] {risk} purpose='{purpose}' "
        f"uses={uses} ttl={minutes}min"
    )
    repo.close()


@approvals_app.command("list")
def approvals_list(workspace: str = typer.Argument(...)) -> None:
    ws, repo = _open_repo(workspace)
    table = Table(title="approvals", show_header=True)
    for col in ("id", "risk", "purpose", "granted", "used", "status", "expires_at"):
        table.add_column(col)
    for a in repo.list_approvals():
        table.add_row(
            str(a["id"]), a["risk"], a["purpose"], str(a["uses_granted"]),
            str(a["uses_used"]), a["status"], a["expires_at"],
        )
    console.print(table)
    repo.close()


@app.command()
def http(
    workspace: str = typer.Argument(...),
    method: str = typer.Argument(...),
    url: str = typer.Argument(...),
    purpose: str = typer.Option("manual http probe", "--purpose"),
    dry_run: bool = typer.Option(False, "--dry-run", help="只走门禁,不发请求不耗审批"),
) -> None:
    """受 ScopeGuard 约束的 HTTP 请求,自动落 traffic 与证据"""
    cfg = load_config()
    ws, repo = _open_repo(workspace)
    guard = ScopeGuard(repo, dangerous_path_regex=cfg.runtime.dangerous_path_regex,
                                enforce=cfg.runtime.scope_enforce)
    decision = guard.check(method, url, purpose=purpose, consume=not dry_run)
    if not decision.allowed:
        console.print(f"[red]BLOCKED by ScopeGuard:[/red] {decision.reason}")
        repo.close()
        raise typer.Exit(1)
    console.print(f"[green]guard passed:[/green] {decision.reason}")
    if dry_run:
        repo.close()
        raise typer.Exit(0)

    parsed = urlparse(url)
    try:
        with httpx.Client(
            proxy=cfg.proxy.target,
            verify=cfg.runtime.verify_ssl,
            timeout=15.0,
            follow_redirects=False,
        ) as client:
            resp = client.request(method.upper(), url)
    except httpx.HTTPError as exc:
        repo.record_traffic(
            method=method.upper(), url=url, host=parsed.hostname or "",
            path=parsed.path or "/", status=None, source="http",
        )
        console.print(f"[red]request failed:[/red] {exc}")
        repo.close()
        raise typer.Exit(1) from exc

    evidence_dir = ws / "evidence" / new_id("ev")
    evidence_dir.mkdir(parents=True, exist_ok=True)
    (evidence_dir / "request.txt").write_text(_render_request(resp.request), encoding="utf-8")
    (evidence_dir / "response.txt").write_text(_render_response(resp), encoding="utf-8")

    tid = repo.record_traffic(
        method=method.upper(), url=url, host=parsed.hostname or "",
        path=parsed.path or "/", status=resp.status_code, source="http", trusted=1,
        req_headers=dict(resp.request.headers), resp_headers=dict(resp.headers),
        evidence_dir=str(evidence_dir.relative_to(ws)),
    )
    repo.add_event("http.probe", {
        "traffic": tid, "method": method.upper(), "url": url, "status": resp.status_code,
    })
    console.print(f"[bold]status[/bold]   {resp.status_code} {resp.reason_phrase}")
    console.print(f"[bold]traffic[/bold]  {tid}")
    console.print(f"[bold]evidence[/bold] {evidence_dir.relative_to(ws)}")
    repo.close()


def _render_request(request: httpx.Request) -> str:
    lines = [f"{request.method} {request.url}"]
    for k, v in request.headers.items():
        lines.append(f"{k}: {v}")
    body = request.content.decode("utf-8", "replace") if request.content else ""
    return "\n".join(lines) + "\n\n" + body


def _render_response(resp: httpx.Response) -> str:
    lines = [f"{resp.http_version} {resp.status_code} {resp.reason_phrase}"]
    for k, v in resp.headers.items():
        lines.append(f"{k}: {v}")
    return "\n".join(lines) + "\n\n" + (resp.text or "")


@app.command("config")
def config_cmd(
    action: str = typer.Argument("init"),
    path: Path = typer.Option(Path("rangers.toml"), "--path"),
) -> None:
    """生成默认配置文件"""
    if action != "init":
        console.print("usage: rangers config init")
        raise typer.Exit(1)
    if path.exists():
        console.print(f"[red]{path} already exists[/red]")
        raise typer.Exit(1)
    path.write_text(DEFAULT_CONFIG_TEXT, encoding="utf-8")
    console.print(f"[green]default config written:[/green] {path}")


@app.command()
def doctor() -> None:
    """环境体检: LLM 配置与外部工具可用性"""
    cfg = load_config()
    console.print(f"rangers {__version__}")
    console.print(f"config providers: {', '.join(cfg.llm.providers) or '(none)'}")
    try:
        provider, model = cfg.llm.resolve("planner")
        key = cfg.llm.api_key(provider)
        if key:
            source = "rangers.toml" if provider.api_key else f"env {provider.api_key_env}"
            console.print(f"planner model: {model} @ {provider.url}  api_key: set ({source})")
        else:
            console.print(f"planner model: {model} @ {provider.url}  api_key: MISSING "
                          "(在 rangers.toml 的 [llm.providers.*] 里填 api_key)")
    except ValueError as exc:
        console.print(f"[red]llm resolve failed:[/red] {exc}")
    for name, cmd in (("dirsearch", cfg.ext.dirsearch), ("nmap", cfg.ext.nmap), ("ddddocr", cfg.ext.ddddocr)):
        if not cmd:
            console.print(f"{name}: not configured")
            continue
        exe = cmd.split()[0]
        found = shutil.which(exe) or Path(exe).exists()
        console.print(f"{name}: {cmd} -> {'found' if found else '[red]NOT FOUND[/red]'}")
    vdb = find_vulnify_db()
    if vdb:
        console.print(f"cve 情报: 本地快照 {vdb}")
    else:
        console.print("cve 情报: 无本地快照 → 联网 CIRCL/NVD + 本地缓存 "
                      "([dim]data/cve-cache.sqlite[/dim])")
    try:
        import fastapi  # noqa: F401
        import uvicorn  # noqa: F401

        console.print("console: fastapi + uvicorn -> found")
    except ImportError:
        console.print("console: [yellow]fastapi/uvicorn missing[/yellow] (pip install 'rangers[console]'; 不影响核心流程)")
    try:
        import webview  # noqa: F401

        console.print("desktop: pywebview -> found (rangers ui 可用)")
    except ImportError:
        console.print("desktop: [yellow]pywebview missing[/yellow] (pip install 'rangers[desktop]'; rangers ui 将退化为浏览器模式)")
    try:
        import langgraph  # noqa: F401

        console.print("graph: langgraph -> found")
    except ImportError:
        console.print("graph: [red]langgraph missing[/red] (pip install 'rangers[graph]'; rangers run 不可用)")
    from rangers.modules import iter_modules

    mods = iter_modules()
    console.print(f"modules: {len(mods)} registered "
                  f"({', '.join(m.name for m in mods if m.installed) or '0 installed'}; "
                  f"{sum(1 for m in mods if not m.installed)} 个二期插槽)")


@app.command()
def crawl(
    workspace: str = typer.Argument(...),
    url: str = typer.Argument(..., help="起始 URL"),
    max_pages: int = typer.Option(30, "--max-pages"),
    max_depth: int = typer.Option(3, "--max-depth"),
) -> None:
    """原生 HTTP 爬虫: 有界 BFS,爬取即基线流量"""
    cfg = load_config()
    ws, repo = _open_repo(workspace)
    guard = ScopeGuard(repo, cfg.runtime.dangerous_path_regex,
                    enforce=cfg.runtime.scope_enforce)
    sitemaps = crawler_mod.fetch_robots_sitemaps(repo, ws, cfg, url, guard=guard)
    seed_urls: list[str] = [url]
    for sm in sitemaps[:3]:
        seed_urls += crawler_mod.fetch_sitemap(repo, ws, cfg, sm, guard=guard)
    result = crawler_mod.crawl(repo, ws, cfg, seed_urls[0], max_pages=max_pages,
                               max_depth=max_depth, guard=guard)
    for extra in seed_urls[1:]:
        if result.visited >= max_pages:
            break
        r2 = crawler_mod.crawl(repo, ws, cfg, extra, max_pages=max_pages - result.visited,
                               max_depth=1, guard=guard)
        result.visited += r2.visited
        result.new_nodes += r2.new_nodes
        result.forms += r2.forms
    console.print(
        f"[green]crawl done:[/green] visited={result.visited} blocked={result.blocked} "
        f"errors={result.errors} new_nodes={result.new_nodes} forms={result.forms}"
    )
    for b in result.blocked_urls[:5]:
        console.print(f"  [yellow]blocked[/yellow] {b['url']} — {b['reason']}")
    repo.close()


@import_app.command("har")
def import_har_cmd(workspace: str, files: list[str] = typer.Argument(...)) -> None:
    ws, repo = _open_repo(workspace)
    total = sum(importers.import_har(repo, ws, Path(f)) for f in files)
    console.print(f"[green]har imported:[/green] {total} entries")
    repo.close()


@import_app.command("raw")
def import_raw_cmd(workspace: str, files: list[str] = typer.Argument(...)) -> None:
    ws, repo = _open_repo(workspace)
    total = sum(importers.import_raw(repo, ws, Path(f)) for f in files)
    console.print(f"[green]raw imported:[/green] {total} requests")
    repo.close()


@import_app.command("burp")
def import_burp_cmd(workspace: str, files: list[str] = typer.Argument(...)) -> None:
    ws, repo = _open_repo(workspace)
    total = sum(importers.import_burp(repo, ws, Path(f)) for f in files)
    console.print(f"[green]burp imported:[/green] {total} items")
    repo.close()


@app.command()
def fingerprint(workspace: str = typer.Argument(...)) -> None:
    """双源指纹: Wappalyzer + FingerprintHub,产出 technology 节点"""
    ws, repo = _open_repo(workspace)
    matches = fingerprint_mod.analyze(repo, ws)
    console.print(f"[green]fingerprint done:[/green] {len(matches)} technologies")
    for m in matches[:40]:
        ver = f" {m.version}" if m.version else ""
        console.print(f"  {m.name}{ver}  [{m.source}] conf={m.confidence}  {m.evidence[:60]}")
    repo.close()


@app.command()
def js(
    workspace: str = typer.Argument(...),
    chase: bool = typer.Option(False, "--chase", help="追取并分析外部 JS"),
    max_files: int = typer.Option(60, "--max-files"),
) -> None:
    """JS 静态分析: 路由/参数/密钥/DOM sink"""
    cfg = load_config()
    ws, repo = _open_repo(workspace)
    result = js_mod.analyze_workspace(repo, ws, max_files=max_files)
    console.print(
        f"[green]js analyze:[/green] files={result['files']} api_paths={result['api_paths']} "
        f"secrets={result['secrets']} sinks={result['sinks']}"
    )
    if chase:
        r2 = js_mod.chase(repo, ws, cfg, max_files=max_files)
        console.print(f"[green]js chase:[/green] fetched={r2['fetched']}")
    repo.close()


@app.command()
def cve(
    workspace: str = typer.Argument(...),
    text: str = typer.Option("", "--text", help="FTS 全文检索"),
    product: str = typer.Option("", "--product", help="产品名"),
    version: str = typer.Option("", "--version", help="产品版本"),
) -> None:
    """CVE 分析: workspace 技术节点自动匹配,或 --text/--product 手动查

    联网查询 CIRCL + NVD 并缓存到 data/cve-cache.sqlite;
    若放了本地快照 (data/vulnify/<版本>/vulnify.db) 则优先离线查。
    """
    try:
        db = CveDb()
    except Exception as exc:   # 本地快照损坏等罕见情况
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc
    ws, repo = _open_repo(workspace)
    hits = []
    if text:
        hits = db.search_text(text)
    elif product:
        hits = db.analyze_product(product, version or None)
    else:
        for node in repo.list_surface_nodes(kind="technology"):
            attrs = node["attrs_json"]
            name = attrs.split('"name": "')[1].split('"')[0] if '"name": "' in attrs else ""
            version_val = attrs.split('"version": "')[1].split('"')[0] if '"version": "' in attrs else None
            if not name:
                continue
            for h in db.analyze_product(name, version_val, limit=10):
                hits.append(h)
    seen = set()
    console.print(f"[green]cve hits:[/green] {len(hits)}")
    for h in hits[:40]:
        if h.cve_id in seen:
            continue
        seen.add(h.cve_id)
        poc = " poc" if h.public_poc else ""
        console.print(f"  {h.cve_id} [{h.severity or '?'} {h.score or ''}]{poc} {h.summary[:80]}")
    repo.close()
    db.close()


@app.command()
def subdomains(
    workspace: str = typer.Argument(...),
    domain: str = typer.Option("", "--domain", help="根域名,默认取目标 host"),
    brute_wordlist: Path = typer.Option(None, "--brute", help="词表文件,主动爆破(P4)"),
) -> None:
    """被动子域名收集 (CT 日志);--brute 加主动探测"""
    cfg = load_config()
    ws, repo = _open_repo(workspace)
    run = repo.get_run()
    d = domain or (host_of(run["target_url"]).split(".", 1)[-1] if run and run["target_url"].count(".") >= 1 else "")
    if not d:
        console.print("[red]no domain[/red]")
        raise typer.Exit(1)
    subs = subdomains_collect(d, proxy=cfg.proxy.outbound)
    if brute_wordlist is not None:
        words = brute_wordlist.read_text(encoding="utf-8").splitlines()
        subs += subdomains_brute(d, words)
    console.print(f"[green]subdomains of {d}:[/green] {len(subs)}")
    for s in subs[:60]:
        console.print(f"  {s.name}  {','.join(s.sources)}  {s.ip or ''}")
    repo.add_event("subdomains.collect", {"domain": d, "count": len(subs),
                                          "names": [s.name for s in subs[:200]]})
    repo.close()


@app.command()
def search(
    query: str = typer.Argument(...),
    providers: str = typer.Option("bing,baidu,github", "--providers"),
    poc: str = typer.Option("", "--poc", help="按 CVE 编号搜 PoC"),
    save_to: str = typer.Option("", "--save-to", help="工作区,检索证据落盘"),
) -> None:
    """联网检索 provider 链 (bing→baidu→github 自动降级)"""
    cfg = load_config()
    if poc:
        provider, results = websearch_mod.search_poc(poc, proxy=cfg.proxy.outbound)
    else:
        provider, results = websearch_mod.search(
            query, providers=[p.strip() for p in providers.split(",") if p.strip()],
            proxy=cfg.proxy.outbound,
        )
    console.print(f"[green]provider:[/green] {provider}  results={len(results)}")
    for r in results[:15]:
        console.print(f"  [{r.provider}] {r.title[:70]}\n    {r.url}")
    if save_to:
        ws = require_workspace(save_to)
        path = websearch_mod.record_search(ws, poc or query, provider, results)
        console.print(f"[green]saved:[/green] {path.relative_to(ws)}")


@app.command()
def run(
    workspace: str = typer.Argument(..., help="工作区 (host 名或路径)"),
    max_steps: int = typer.Option(0, "--max-steps", help="图执行最大步数 (0=不限制, 默认不限)"),
    grant_p2: bool = typer.Option(False, "--grant-p2", help="预授 P2 审批 (domain POST 探测)"),
    mode: str = typer.Option("agent", "--mode", help="agent | deterministic"),
    resume: bool = typer.Option(False, "--resume"),
) -> None:
    """自动推进工作流,直到门禁拦截/执行器缺失或全部阶段闭合"""
    cfg = load_config()
    ws, repo = _open_repo(workspace)
    if grant_p2:
        repo.grant_approval("P2", "domain testing", uses=200)
    app = build_app(repo, ws, cfg, max_steps=max_steps, mode=mode, resume=resume)

    def on_event(kind: str, payload: dict) -> None:
        if kind == "task.dispatch":
            console.print(f"[cyan]>>[/cyan] dispatch {payload['task']} ({payload['role']}) stage={payload['stage']}")
        elif kind == "task.dispatch-batch":
            console.print(f"[cyan]>>[/cyan] dispatch-batch stage={payload['stage']} "
                          f"x{len(payload['tasks'])}: {', '.join(payload['tasks'])}")
        elif kind == "task.done":
            console.print(f"[green]OK[/green] {payload['task']} [{payload['status']}] {payload['summary'][:140]}")
        elif kind == "task.rework":
            console.print(f"[yellow]REWORK[/yellow] {payload['task']} #{payload['attempt']}: {payload['reason'][:140]}")
        elif kind == "task.error":
            console.print(f"[red]ERR[/red] {payload['task']} {payload['error'][:200]}")
        elif kind == "gate.blocked":
            console.print(f"[red]GATE[/red] stage={payload['stage']}: {payload['reason'][:200]}")

    final = run_workflow(app, on_event=on_event)
    repo.close()
    if final.get("halted"):
        console.print(f"[red]halted:[/red] {final['halted']}")
        raise typer.Exit(1)
    console.print("[green]workflow finished:[/green] all stages terminal")


@app.command()
def report(workspace: str = typer.Argument(..., help="工作区 (host 名或路径)"),
           draft: bool = typer.Option(True, "--draft/--final")) -> None:
    """生成补天提交格式报告 (md + json),只收录 reproduced/confirmed"""
    from rangers.report import butian as butian_mod

    ws, repo = _open_repo(workspace)
    try:
        md, js = butian_mod.generate(repo, ws, draft=draft)
    except ValueError as exc:
        repo.close()
        console.print(str(exc))
        raise typer.Exit(1) from exc
    findings = [f for f in repo.list_findings() if f["status"] == "confirmed"]
    console.print(f"[green]butian report:[/green] {len(findings)} findings")
    console.print(f"  md:   {md.relative_to(ws)}")
    console.print(f"  json: {js.relative_to(ws)}")
    repo.close()


@app.command("waive")
def waive(workspace: str = typer.Argument(...), item_id: str = typer.Argument(...),
          reason: str = typer.Option(..., "--reason"),
          actor: str = typer.Option(..., "--actor")) -> None:
    """Record an explicit user waiver of a plan item; never exposed to the model."""
    from rangers.core.state import new_id
    ws, repo = _open_repo(workspace)
    try:
        if not repo.waive_plan_item(item_id, actor=actor, reason=reason, action_id=new_id("user-action")):
            raise typer.BadParameter("Unknown plan item")
        console.print(f"Waiver recorded: {item_id}")
    finally:
        repo.close()


@app.command("waive-batch")
def waive_batch(workspace: str = typer.Argument(..., help="工作区 (host 名或路径)"),
                vuln_class: str = typer.Option("", "--class", help="只豁免该漏洞类 (如 sqli)"),
                reason: str = typer.Option(..., "--reason", help="为什么要豁免 (写进审计)"),
                actor: str = typer.Option(..., "--actor", help="操作人"),
                yes: bool = typer.Option(False, "--yes", "-y", help="不再确认")) -> None:
    """按漏洞类批量记录"用户豁免" (目标被 WAF 挡死、确实测不了时用)。

    这是**人**的决定, 模型无权调用 —— 只有这里能一次豁免一批。豁免会同时把对应
    复测任务收口, 不留一堆 blocked 把阶段卡住。报告里这些项会标成 waived。
    """
    from rangers.core.state import new_id
    ws, repo = _open_repo(workspace)
    try:
        rows = [r for r in repo.db.execute(
            "SELECT id, vuln_class FROM plan_item WHERE status='pending'"
            " AND (?='' OR vuln_class=?) ORDER BY id", (vuln_class, vuln_class))]
        if not rows:
            console.print("没有匹配的待测计划项")
            return
        console.print(f"将豁免 {len(rows)} 个计划项" + (f" (class={vuln_class})" if vuln_class else ""))
        if not yes:
            typer.confirm("确认? 这些项会在报告里标为 waived", abort=True)
        action = new_id("user-action")
        for row in rows:
            repo.waive_plan_item(row["id"], actor=actor, reason=reason, action_id=action)
        repo.add_event("user.waiver-batch", {"count": len(rows), "class": vuln_class,
                                             "actor": actor, "reason": reason[:300]})
        console.print(f"[green]已豁免 {len(rows)} 项[/green] — 复测任务一并收口")
    finally:
        repo.close()


@app.command("reopen")
def reopen(workspace: str = typer.Argument(..., help="工作区 (host 名或路径)"),
           stage: str = typer.Option("", "--stage", help="只处理该阶段"),
           prefix: str = typer.Option("", "--prefix", help="只处理 id 以此开头的任务"),
           yes: bool = typer.Option(False, "--yes", "-y", help="不再确认")) -> None:
    """把 blocked 的任务放回待办 —— 目标解封/换了出口 IP 之后用。

    为什么需要显式重开: blocked 表示"试过、目标在拒绝我们", 自动派发会一遍遍重撞
    (SQLi 那批复测就是把 WAF 封禁一直续着)。task_next 不再捡 blocked, 要恢复只能
    由人确认目标已可用。
    """
    ws, repo = _open_repo(workspace)
    try:
        rows = [t for t in repo.list_tasks() if t["status"] == "blocked"
                and (not stage or t["stage"] == stage)
                and (not prefix or t["id"].startswith(prefix))]
        if not rows:
            console.print("没有匹配的 blocked 任务")
            return
        if not yes:
            typer.confirm(f"将重开 {len(rows)} 个 blocked 任务?", abort=True)
        for task in rows:
            repo.reopen_task(task["id"])
        repo.add_event("tasks.reopened", {"count": len(rows), "stage": stage,
                                          "prefix": prefix, "actor": "cli"})
        console.print(f"[green]已重开 {len(rows)} 个任务[/green] — 下次 task_next 会重新派发")
    finally:
        repo.close()


@app.command()
def coverage(workspace: str = typer.Argument(..., help="工作区 (host 名或路径)")) -> None:
    """coverage 汇总: tested/waived/untested,未测节点列出"""
    ws, repo = _open_repo(workspace)
    summary = repo.coverage_summary()
    console.print(
        f"coverage: {summary.get('tested', 0)} tested / "
        f"{summary.get('waived', 0)} waived / {summary.get('untested', 0)} untested"
    )
    for row in repo.list_coverage("untested")[:20]:
        note = (row["reason"] or "")[:60]
        console.print(f"  [yellow]untested[/yellow] {row['node_id']}  {note}")
    repo.close()


@app.command("experience")
def experience_cmd(action: str = typer.Argument("list", help="list | search | prune"),
                   query: str = typer.Option("", "--query", "-q", help="关键词"),
                   tags: str = typer.Option("", "--tags", help="逗号分隔的标签"),
                   limit: int = typer.Option(20, "--limit")) -> None:
    """跨工作区经验库: 看看记住了什么 / 检索 / 归档失效条目。"""
    from rangers.core import experience as exp

    if action == "prune":
        out = exp.prune()
        console.print(f"归档: 被反证 {out['archived_by_miss']} 条, 长期未用 {out['archived_by_idle']} 条")
        return
    if action not in ("list", "search"):
        raise typer.BadParameter("action 只能是 list / search / prune")
    tag_list = [x.strip() for x in tags.split(",") if x.strip()]
    items = exp.search(query, tags=tag_list, limit=limit, include_archived=(action == "list"))
    info = exp.stats()
    console.print(f"经验库 {info['store']} · 共 {info['total']} 条 (active {info['active']})")
    if not items:
        console.print("没有匹配条目")
        return
    for item in items:
        console.print(f"  [cyan]{item['id']}[/cyan] [{item['status']}] "
                      f"命中 {item['hits']}/误导 {item['misses']}")
        console.print(f"    条件: {item['condition']}")
        console.print(f"    结论: {item['lesson']}")
        if item["tags"]:
            console.print(f"    标签: {', '.join(item['tags'])}")


@app.command()
def discover(
    workspace: str = typer.Argument(...),
    url: str = typer.Argument(..., help="扫描起始 URL"),
    extensions: str = typer.Option("php,html,js,json,txt", "--extensions"),
    threads: int = typer.Option(10, "--threads"),
) -> None:
    """dirsearch 目录扫描 (P3 审批);命中重探回灌为可重放流量"""
    from rangers.tools.ext import dirsearch as dirsearch_mod

    cfg = load_config()
    ws, repo = _open_repo(workspace)
    try:
        result = dirsearch_mod.discover(repo, ws, cfg, url, extensions=extensions,
                                        threads=threads)
    except Exception as exc:
        console.print(f"[red]dirsearch failed:[/red] {exc}")
        raise typer.Exit(1) from exc
    finally:
        repo.close()
    if result.get("ok"):
        console.print(f"[green]dirsearch done:[/green] hits={result['hits']} "
                      f"reprobed={result['reprobed']} new_nodes={result['new_nodes']}")
    else:
        console.print(f"[red]dirsearch error:[/red] {result.get('error')}")


@app.command()
def nmap(
    workspace: str = typer.Argument(...),
    host: str = typer.Argument(..., help="目标主机"),
    ports: str = typer.Option("F", "--ports", help="端口规格,F=常见千端口"),
) -> None:
    """nmap 端口扫描 (P4 审批);开放端口建 port 节点"""
    from rangers.tools.ext import nmap as nmap_mod

    cfg = load_config()
    ws, repo = _open_repo(workspace)
    try:
        result = nmap_mod.scan_ports(repo, cfg, host, ports=ports)
    except Exception as exc:
        console.print(f"[red]nmap failed:[/red] {exc}")
        raise typer.Exit(1) from exc
    finally:
        repo.close()
    if result.get("ok"):
        console.print(f"[green]nmap done:[/green] {len(result['ports'])} open ports "
                      f"({result['added']} new nodes)")
        for p in result["ports"][:40]:
            console.print(f"  {p['port']}/{p['protocol']}  {p['service']}")
    else:
        console.print(f"[red]nmap error:[/red] {result.get('error')}")
    repo.close()


@app.command()
def captcha(image: Path = typer.Argument(..., help="验证码图片路径")) -> None:
    """ddddocr 验证码识别 (外部工具,缺失时提示安装)"""
    from rangers.tools.ext import ddddocr as ddddocr_mod

    cfg = load_config()
    if not ddddocr_mod.check_tool(cfg):
        console.print(f"[red]ddddocr not found:[/red] {cfg.ext.ddddocr} — "
                      "pip install ddddocr 或在 rangers.toml [ext] 配置命令")
        raise typer.Exit(1)
    text = ddddocr_mod.solve(cfg, image)
    console.print(f"[green]captcha text:[/green] {text if text else '(识别为空)'}")


@app.command()
def payload(vuln_class: str = typer.Argument(...)) -> None:
    """查看某漏洞类的注入阶梯 (debug)"""
    items = payloadgen.generate(vuln_class)
    if not items:
        console.print(f"[red]no ladder for {vuln_class}[/red]")
        raise typer.Exit(1)
    for item in items:
        console.print(f"  [{item.technique}] {item.payload[:80]}")


knowledge_app = typer.Typer(help="角色知识: 准备/状态/三级渐进读取 (参考上游实现)")
app.add_typer(knowledge_app, name="knowledge")


@knowledge_app.command("status")
def knowledge_status(workspace: str = typer.Argument(..., help="工作区 (host 名或路径)"),
                     role: str = typer.Option(None, "--role", help="只看某个角色")) -> None:
    """各角色的知识 readiness (缺哪篇一目了然)"""
    from rangers.core import knowledge as knowledge_mod

    ws, repo = _open_repo(workspace)
    try:
        report = knowledge_mod.readiness_report(repo, role)
        console.print(f"platform: {report['platform']}")
        for item in report["roles"]:
            if not item["required"]:
                continue
            mark = "[green]ready[/green]" if item["ready"] else "[red]未准备[/red]"
            console.print(f"{item['role']}: {mark} "
                          f"({len(item['loaded'])}/{len(item['required'])} 篇)")
            for missing in item["missing"]:
                console.print(f"  [yellow]缺[/yellow] {missing}")
    finally:
        repo.close()


@knowledge_app.command("prepare")
def knowledge_prepare(workspace: str = typer.Argument(...),
                      role: str = typer.Option(None, "--role", help="缺省用当前任务角色")) -> None:
    """加载该角色要求的全部知识并记 sha256 (主动测试的前置条件)"""
    from rangers.core import knowledge as knowledge_mod

    ws, repo = _open_repo(workspace)
    try:
        target = role or knowledge_mod.current_role(repo)
        result = knowledge_mod.prepare_role_knowledge(repo, target)
        console.print(f"[green]{result['role']}[/green] {result['result']} "
                      f"({len(result['loaded'])} 篇, platform={result.get('platform')})")
    finally:
        repo.close()


@knowledge_app.command("read")
def knowledge_read(workspace: str = typer.Argument(...),
                   role: str = typer.Option(None, "--role"),
                   source: str = typer.Option(None, "--source", help="如 knowledge/01-sql-injection.md"),
                   section: str = typer.Option(None, "--section", help="节 id 或标题子串"),
                   full: bool = typer.Option(False, "--full", help="整篇 (逃生舱)")) -> None:
    """三级渐进读取: 不给 --source 看索引, 给 --source 看节树, 再给 --section 读正文"""
    from rangers.core import knowledge as knowledge_mod

    ws, repo = _open_repo(workspace)
    try:
        target = role or knowledge_mod.current_role(repo)
        result = knowledge_mod.read_role_knowledge(
            target, source, section, full=full,
            platform=knowledge_mod.platform_of(repo))
        console.print(json.dumps(result, ensure_ascii=False, indent=2))
    finally:
        repo.close()


@knowledge_app.command("validate")
def knowledge_validate() -> None:
    """校验语料资产: 角色清单指向的文件都在 / 可切节 / 结构化规则可解析"""
    from rangers.core import knowledge as knowledge_mod

    errors = knowledge_mod.validate_knowledge()
    if not errors:
        console.print("[green]knowledge assets OK[/green]")
        return
    console.print(f"[red]{len(errors)} 个语料问题:[/red]")
    for err in errors:
        console.print(f"  [{err['code']}] {err['target']} — {err['message']}")
    raise typer.Exit(1)


playbook_app = typer.Typer(help="流程模板 (playbook): 某类漏洞按什么顺序测、每步要什么证据")
app.add_typer(playbook_app, name="playbook")


@playbook_app.command("list")
def playbook_list_cmd(
    role: str = typer.Option("", "--role", help="只看该角色适用的"),
    vuln_class: str = typer.Option("", "--class", help="只看该漏洞类"),
) -> None:
    """列出全部 playbook (可按角色/漏洞类过滤)"""
    from rangers.core import playbooks as playbooks_mod

    items = playbooks_mod.match_playbooks(role=role, vuln_class=vuln_class)
    table = Table(title=f"playbooks ({len(items)})", show_header=True)
    for col in ("id", "name", "class", "stage", "roles", "steps"):
        table.add_column(col)
    for p in items:
        table.add_row(p["id"], p.get("name") or "", p.get("vuln_class") or "",
                      p.get("stage") or "", ",".join(p.get("roles") or []),
                      str(len(p.get("steps") or [])))
    console.print(table)


@playbook_app.command("show")
def playbook_show_cmd(playbook_id: str = typer.Argument(..., help="playbook id")) -> None:
    """渲染单个 playbook 的完整流程 (步骤/工具/证据判据/护栏)"""
    from rangers.core import playbooks as playbooks_mod

    item = playbooks_mod.get_playbook(playbook_id)
    if item is None:
        console.print(f"[red]未知 playbook:[/red] {playbook_id}")
        console.print("可用: " + ", ".join(p["id"] for p in playbooks_mod.index()))
        raise typer.Exit(1)
    console.print(playbooks_mod.render(item))


@playbook_app.command("validate")
def playbook_validate_cmd() -> None:
    """校验全部 playbook (id 唯一且与文件名一致 / 角色/工具/知识引用真实存在)"""
    from rangers.core import playbooks as playbooks_mod

    errors = playbooks_mod.validate_playbooks()
    if not errors:
        console.print(f"[green]playbooks OK[/green] ({len(playbooks_mod.index())} 个)")
        return
    console.print(f"[red]{len(errors)} 个 playbook 问题:[/red]")
    for err in errors:
        console.print(f"  {err['file']} [{err['code']}] {err['message']}")
    raise typer.Exit(1)


detection_app = typer.Typer(help="检测定义 (声明式): 某类漏洞用哪些 payload、判定要什么证据")
app.add_typer(detection_app, name="detection")


@detection_app.command("list")
def detection_list_cmd() -> None:
    """列出全部声明式检测定义 (references/detections/*.toml)"""
    from rangers.core import detections as detections_mod

    items = detections_mod.index()
    table = Table(title=f"detections ({len(items)})", show_header=True)
    for col in ("class", "name", "role", "severity", "depths", "techniques"):
        table.add_column(col)
    for item in items:
        table.add_row(item["class"], item.get("name") or "", item.get("role") or "",
                      item.get("severity") or "", str(item["depths"]),
                      ", ".join(item["techniques"]))
    console.print(table)


@detection_app.command("show")
def detection_show_cmd(vuln_class: str = typer.Argument(..., help="漏洞类, 如 ssrf")) -> None:
    """渲染单个检测定义 (适用面/深度阶梯/判定分支/证据契约)"""
    from rangers.core import detections as detections_mod

    spec = detections_mod.get_detection(vuln_class)
    if spec is None:
        console.print(f"[red]未知漏洞类:[/red] {vuln_class}")
        console.print("可用: " + ", ".join(i["class"] for i in detections_mod.index()))
        raise typer.Exit(1)
    console.print(f"[bold]{spec.get('name')}[/bold] ({spec['class']})")
    meta = [f"role={spec.get('role') or '-'}", f"severity={spec.get('severity') or '-'}"]
    applicable = spec.get("applicable") or {}
    if applicable:
        meta.append("applicable=" + ", ".join(f"{k}:{v}" for k, v in applicable.items()))
    console.print(" | ".join(meta))
    for depth in spec.get("depths") or []:
        console.print(f"  - {depth.get('id')}: " + ", ".join(depth.get("payloads") or []))
        if depth.get("notes"):
            console.print(f"      {depth['notes']}")
    verdicts = detections_mod.verdict_map(vuln_class)
    if verdicts:
        console.print("判定分支: " + ", ".join(f"{k}→{v}" for k, v in verdicts.items()))
    kinds = {branch: detections_mod.verdict_kind(vuln_class, branch)
             for branch in verdicts.values()}
    kinds = {branch: kind for branch, kind in kinds.items() if kind}
    if kinds:
        console.print("通用证明类型: " + ", ".join(f"{b}→{k}" for b, k in kinds.items()))
    contract = detections_mod.evidence_contract(vuln_class)
    if contract:
        console.print("证据契约 required: " + ", ".join(contract))


@detection_app.command("validate")
def detection_validate_cmd() -> None:
    """校验全部检测定义 (class 与文件名一致 / 角色/严重度合法 / verdict 引用真实深度)"""
    from rangers.core import detections as detections_mod

    errors = detections_mod.validate_detections()
    if not errors:
        console.print(f"[green]detections OK[/green] ({len(detections_mod.index())} 个)")
        return
    console.print(f"[red]{len(errors)} 个检测定义问题:[/red]")
    for err in errors:
        console.print(f"  {err['file']} [{err['code']}] {err['message']}")
    raise typer.Exit(1)


passive_app = typer.Typer(help="被动检测规则（只读已落库流量, 不发新包）")
app.add_typer(passive_app, name="passive")


@passive_app.command("list")
def passive_list_cmd() -> None:
    """列出全部被动规则 (references/passive/*.toml)"""
    from rangers.core import passive as passive_mod

    items = passive_mod.index()
    table = Table(title=f"passive rules ({len(items)})", show_header=True)
    for col in ("id", "name", "category", "severity", "scope", "enabled"):
        table.add_column(col, overflow="fold")
    for item in items:
        table.add_row(item["id"], item["name"], item["category"], item["severity"],
                      item["scope"], "✓" if item["enabled"] else "✗")
    console.print(table)


@passive_app.command("validate")
def passive_validate_cmd() -> None:
    """校验被动规则 (id 唯一 / scope / severity / 表达式与正则可编译)"""
    from rangers.core import passive as passive_mod

    errors = passive_mod.validate_rules()
    if not errors:
        console.print(f"[green]passive rules OK[/green] ({len(passive_mod.index())} 条)")
        return
    console.print(f"[red]{len(errors)} 个被动规则问题:[/red]")
    for err in errors:
        console.print(f"  {err['file']} [{err['code']}] {err['message']}")
    raise typer.Exit(1)


@passive_app.command("scan")
def passive_scan_cmd(
    workspace: str = typer.Argument(..., help="工作区 (host 名或路径)"),
    limit: int = typer.Option(5000, help="最多补扫多少条历史流量"),
) -> None:
    """对历史流量补扫并给每条流量打备注 (新流量在采集时已自动扫描)"""
    from rangers.core import passive as passive_mod

    ws, repo = _open_repo(workspace)
    try:
        result = passive_mod.scan_all(repo, limit=limit)
        table = Table(title=f"passive scan ({result['traffic']} 条, 新增备注 {result['written']})",
                      show_header=True)
        for col in ("rule", "count"):
            table.add_column(col)
        for rule_id, count in sorted(result["by_rule"].items(), key=lambda kv: -kv[1]):
            table.add_row(rule_id, str(count))
        console.print(table)
    finally:
        repo.close()


modules_app = typer.Typer(help="二期模块插槽 (explore/sweep/miniapp)")
app.add_typer(modules_app, name="modules")


@modules_app.command("list")
def modules_list() -> None:
    """列出已注册模块;二期插槽显示为未安装"""
    from rangers.modules import iter_modules, load_cli_groups

    installed = {spec.name for spec, _ in load_cli_groups()}
    table = Table(title="modules")
    table.add_column("name")
    table.add_column("title")
    table.add_column("状态")
    table.add_column("产物目录")
    table.add_column("能力")
    for spec in iter_modules():
        state = "[green]installed[/green]" if spec.name in installed else "[dim]未安装 (二期)[/dim]"
        table.add_row(spec.name, spec.title, state, spec.artifact_dir,
                      ", ".join(spec.capabilities))
    console.print(table)


def _mount_module_groups() -> None:
    """已安装模块的 typer 子命令组挂到主 CLI (rangers <group> ...)。"""
    from rangers.modules import load_cli_groups

    for spec, group in load_cli_groups():
        try:
            app.add_typer(group, name=spec.cli_group)
        except Exception:
            continue


_mount_module_groups()


@app.command("console")
def console_serve(
    workspace: str = typer.Argument(..., help="工作区 (host 名或路径)"),
    host: str = typer.Option("127.0.0.1", help="绑定地址 (默认仅本机)"),
    port: int = typer.Option(7900, help="端口"),
) -> None:
    """启动只读监控 console (FastAPI);含审批恢复入口"""
    try:
        import uvicorn  # noqa: F401
        from rangers.console import create_app
    except ImportError:
        console.print("[red]console 依赖缺失:[/red] pip install 'rangers[console]' "
                      "(fastapi + uvicorn)")
        raise typer.Exit(1)

    ws = require_workspace(workspace)
    cfg = load_config()
    application = create_app(ws, cfg)
    if host not in ("127.0.0.1", "localhost", "::1"):
        console.print(f"[yellow]警告:[/yellow] console 绑定 {host} — 审批恢复入口将暴露给网络,确认受信环境")
    console.print(f"[green]rangers console[/green] → http://{host}:{port}  (workspace: {ws})")
    import uvicorn

    uvicorn.run(application, host=host, port=port, log_level="warning")


@app.command("chat")
def chat_cmd(
    workspace: str = typer.Argument(..., help="工作区 (host 名或路径)"),
    workflow: bool = typer.Option(
        False, "--workflow", "-w",
        help="workflow 模式: AI 领任务/过门禁, 按 skill 流程走到报告"),
) -> None:
    """对话模式: 自然语言驱动 agent 测试 (需 LLM api_key)"""
    from rangers.agent_chat.repl import run_repl

    ws = require_workspace(workspace)
    cfg = load_config()
    repo = StateRepo(ws / DB_NAME)
    try:
        run_repl(repo, ws, cfg, workflow=workflow)
    finally:
        repo.close()


@app.command("ui")
def ui_cmd(
    port: int = typer.Option(0, help="后端端口 (0=自动选择)"),
    browser: bool = typer.Option(False, "--browser",
                                  help="用系统浏览器打开而不是桌面窗口"),
) -> None:
    """桌面应用 (pywebview 窗口 + 内置后端)"""
    try:
        import uvicorn  # noqa: F401
        from rangers.desktop.server import create_desktop_app
    except ImportError as exc:
        console.print(f"[red]desktop 依赖缺失:[/red] {exc} — "
                      "pip install pywebview fastapi uvicorn")
        raise typer.Exit(1)

    if browser:
        import uvicorn

        uvicorn.run(create_desktop_app(), host="127.0.0.1",
                    port=port or 7950, log_level="warning")
        return

    from rangers.desktop.app import launch

    launch()


if __name__ == "__main__":
    app()
