"""FastAPI 只读监控 + 审批恢复入口。

设计约束 (DESIGN.md §7 console/):
- 只读监控: run/tasks/findings/coverage/events/attack-paths 全部 GET;
  唯一写入口是 POST /api/approvals/grant (审批恢复,供无人值守挂起后放行)。
- 与评估进程解耦: console 独立进程打开同一 workspace,SQLite WAL 允许
  评估进程写入的同时 console 读到最新已提交状态。
- 默认只绑 127.0.0.1; 绑定非回环地址时启动横幅警告。
- fastapi/uvicorn 属于 [console] 可选依赖,缺失时 CLI 给出安装指引。
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

from rangers.config import RangersConfig
from rangers.core import dag
from rangers.core.paths import DB_NAME
from rangers.core.state import StateRepo

REPORT_WHITELIST = {
    "butian-submission": "butian-submission.md",
    "recon-summary": "recon-summary.md",
}


class GrantRequest(BaseModel):
    risk: str = Field(pattern="^(P[1-4])$")
    purpose: str = Field(min_length=1, max_length=200)
    uses: int = Field(default=1, ge=1, le=1000)
    ttl_minutes: int = Field(default=30, ge=1, le=24 * 60)


def _row(row: Any) -> dict:
    if row is None:
        return None
    return {k: row[k] for k in row.keys()}


def _payload(row: Any) -> dict:
    try:
        return json.loads(row["payload_json"] or "{}")
    except (json.JSONDecodeError, TypeError):
        return {}


def create_app(ws: Path, cfg: RangersConfig | None = None) -> FastAPI:
    cfg = cfg or RangersConfig()
    repo = StateRepo(ws / DB_NAME)

    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        repo.close()

    app = FastAPI(title="rangers console", docs_url=None, redoc_url=None,
                  lifespan=lifespan)

    # ---- 只读监控 API ----

    @app.get("/api/overview")
    def overview() -> dict:
        run = repo.get_run()
        tasks = repo.list_tasks()
        stage = dag.current_stage(repo)
        by_status: dict[str, int] = {}
        for t in tasks:
            by_status[t["status"]] = by_status.get(t["status"], 0) + 1
        findings = repo.list_findings()
        f_by_status: dict[str, int] = {}
        f_by_sev: dict[str, int] = {}
        for f in findings:
            f_by_status[f["status"]] = f_by_status.get(f["status"], 0) + 1
            sev = f["severity"] or "unset"
            f_by_sev[sev] = f_by_sev.get(sev, 0) + 1
        return {
            "workspace": str(ws),
            "run": _row(run),
            "current_stage": stage,
            "task_counts": by_status,
            "tasks_total": len(tasks),
            "finding_counts": {"by_status": f_by_status, "by_severity": f_by_sev},
            "findings_total": len(findings),
            "attack_paths": len(repo.list_attack_paths()),
            "coverage": repo.coverage_summary(),
            "surface": repo.surface_stats(),
            "traffic": {
                "total": repo.count_traffic(),
                "trusted": repo.count_traffic(trusted=True),
                "untrusted": repo.count_traffic(trusted=False),
            },
            "events_total": repo.count_events(),
            "approvals_active": len(repo.list_approvals()),
        }

    @app.get("/api/tasks")
    def tasks() -> list[dict]:
        return [_row(t) for t in repo.list_tasks()]

    @app.get("/api/findings")
    def findings() -> list[dict]:
        out = []
        for f in repo.list_findings():
            d = _row(f)
            d["evidence"] = repo.finding_evidence(f["id"])
            out.append(d)
        return out

    @app.get("/api/coverage")
    def coverage(status: str | None = None) -> dict:
        return {"summary": repo.coverage_summary(), "nodes": [_row(n) for n in repo.list_coverage(status)]}

    @app.get("/api/events")
    def events(limit: int = Query(default=50, ge=1, le=500), kind: str | None = None) -> list[dict]:
        out = []
        for row in repo.list_events(limit=limit, kind=kind):
            d = _row(row)
            d["payload"] = _payload(row)
            out.append(d)
        return out

    @app.get("/api/approvals")
    def approvals() -> list[dict]:
        return [_row(a) for a in repo.list_approvals()]

    @app.get("/api/attack-paths")
    def attack_paths() -> list[dict]:
        return [_row(p) for p in repo.list_attack_paths()]

    @app.get("/api/report/{name}")
    def report(name: str) -> PlainTextResponse:
        fname = REPORT_WHITELIST.get(name)
        if fname is None:
            raise HTTPException(404, f"unknown report '{name}'")
        path = ws / "reports" / fname
        if not path.exists():
            raise HTTPException(404, f"report not generated yet: {fname}")
        return PlainTextResponse(path.read_text(encoding="utf-8"), media_type="text/markdown")

    # ---- 审批恢复 (唯一写入口) ----

    @app.post("/api/approvals/grant")
    def grant(req: GrantRequest) -> dict:
        approval_id = repo.grant_approval(
            req.risk, req.purpose, uses=req.uses, ttl_minutes=req.ttl_minutes)
        return {"ok": True, "approval_id": approval_id,
                "risk": req.risk, "uses": req.uses, "ttl_minutes": req.ttl_minutes}

    # ---- 只读仪表盘 ----

    @app.get("/", response_class=HTMLResponse)
    def index() -> str:
        return DASHBOARD_HTML

    return app


DASHBOARD_HTML = """<!doctype html>
<html lang="zh">
<head>
<meta charset="utf-8">
<title>rangers console</title>
<style>
  :root { color-scheme: dark; }
  body { font: 13px/1.5 "Segoe UI", system-ui, sans-serif; margin: 0; background:#111418; color:#d7dde3; }
  header { padding: 10px 18px; background:#181d23; border-bottom:1px solid #2a313a; display:flex; gap:16px; align-items:baseline; flex-wrap:wrap;}
  header h1 { font-size:15px; margin:0; color:#7ab0ff; }
  header .meta { color:#8b95a1; font-size:12px; }
  main { padding: 14px 18px; display:grid; gap:14px; }
  section { background:#181d23; border:1px solid #2a313a; border-radius:8px; padding:10px 12px; }
  section h2 { font-size:12px; margin:0 0 8px; color:#9fb2c8; text-transform:uppercase; letter-spacing:.06em; }
  table { border-collapse:collapse; width:100%; }
  th, td { text-align:left; padding:3px 8px; border-bottom:1px solid #232a33; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; max-width:420px; }
  th { color:#8b95a1; font-weight:600; }
  .pill { display:inline-block; padding:0 7px; border-radius:9px; font-size:11px; }
  .s-done { background:#1d3a25; color:#7fd492; } .s-pending { background:#2b2f22; color:#c9c07a; }
  .s-claimed,.s-reopened { background:#25304a; color:#8fb4ff; } .s-skipped { background:#333a42; color:#98a2ad; }
  .sev-critical { background:#4a1d1d; color:#ff9d9d; } .sev-high { background:#4a2d1d; color:#ffb98f; }
  .sev-medium { background:#453a1d; color:#ffe29d; } .sev-low { background:#28383a; color:#9dd3d8; }
  #grant { display:flex; gap:8px; flex-wrap:wrap; align-items:center; }
  #grant input, #grant select { background:#111418; color:#d7dde3; border:1px solid #2a313a; border-radius:5px; padding:4px 7px; font-size:12px; }
  #grant button { background:#25512f; color:#bfe9c6; border:none; border-radius:5px; padding:5px 14px; cursor:pointer; }
  #grant button:hover { background:#2f683b; }
  .ok { color:#7fd492; margin-left:8px; }
  .stats { display:flex; gap:22px; flex-wrap:wrap; color:#aeb9c4; }
  .stats b { color:#e8edf2; font-size:15px; }
  .err { color:#ff9d9d; }
  pre.report { white-space:pre-wrap; max-height:480px; overflow:auto; }
  nav button { background:none; border:1px solid #2a313a; color:#8b95a1; border-radius:5px; padding:3px 10px; cursor:pointer; font-size:12px; }
  nav button.on { color:#7ab0ff; border-color:#33507a; }
</style>
</head>
<body>
<header>
  <h1>rangers console</h1>
  <span class="meta" id="target"></span>
  <span class="meta" id="stage"></span>
  <nav>
    <button data-tab="tasks" class="on">任务</button>
    <button data-tab="findings">发现</button>
    <button data-tab="events">事件流</button>
    <button data-tab="report">报告</button>
  </nav>
</header>
<main>
  <section id="sec-stats"><h2>概览</h2><div class="stats" id="stats"></div></section>
  <section id="sec-grant">
    <h2>审批恢复 (唯一写入口)</h2>
    <form id="grant">
      <select name="risk"><option>P2</option><option>P3</option><option>P4</option><option>P1</option></select>
      <input name="purpose" placeholder="purpose (如 content discovery)" size="26" required>
      <input name="uses" type="number" value="1" min="1" max="1000" style="width:64px" title="次数">
      <input name="ttl" type="number" value="30" min="1" style="width:64px" title="TTL 分钟">
      <button type="submit">grant</button><span class="ok" id="grant-ok"></span>
    </form>
  </section>
  <section id="sec-tab">
    <h2 id="tab-title"></h2>
    <div id="tab-body"></div>
  </section>
</main>
<script>
let tab = "tasks";
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const pill = (cls, text) => `<span class="pill ${cls}">${esc(text)}</span>`;

async function refresh() {
  try {
    const o = await (await fetch("/api/overview")).json();
    $("#target").textContent = o.run ? o.run.target_url : "(no run)";
    $("#stage").textContent = "stage: " + (o.current_stage || "all-terminal");
    $("#stats").innerHTML = `
      <span>任务 <b>${o.tasks_total}</b> ${Object.entries(o.task_counts).map(([k,v])=>`${esc(k)} ${v}`).join(" · ")}</span>
      <span>发现 <b>${o.findings_total}</b> ${Object.entries(o.finding_counts.by_status).map(([k,v])=>`${esc(k)} ${v}`).join(" · ")}</span>
      <span>攻击链 <b>${o.attack_paths}</b></span>
      <span>coverage 探测 <b>${o.coverage.probed ?? 0}</b> / 测试 <b>${o.coverage.tested ?? 0}</b> / 豁免 <b>${o.coverage.waived ?? 0}</b> / 未测 <b>${o.coverage.untested ?? 0}</b></span>
      <span>流量 <b>${o.traffic.total}</b> (trusted ${o.traffic.trusted})</span>`;
    if (tab === "tasks") renderTasks();
    if (tab === "findings") renderFindings();
    if (tab === "events") renderEvents();
  } catch (e) { $("#stats").innerHTML = `<span class="err">refresh failed: ${esc(e)}</span>`; }
}

async function renderTasks() {
  const ts = await (await fetch("/api/tasks")).json();
  $("#tab-title").textContent = `任务 (${ts.length})`;
  $("#tab-body").innerHTML = `<table><tr><th>id</th><th>stage</th><th>role</th><th>status</th><th>summary</th></tr>` +
    ts.map(t => `<tr><td>${esc(t.id)}</td><td>${esc(t.stage)}</td><td>${esc(t.role)}</td>
      <td>${pill("s-" + esc(t.status), t.status)}</td><td title="${esc(t.summary)}">${esc(t.summary)}</td></tr>`).join("") + "</table>";
}

async function renderFindings() {
  const fs = await (await fetch("/api/findings")).json();
  $("#tab-title").textContent = `发现 (${fs.length})`;
  $("#tab-body").innerHTML = `<table><tr><th>id</th><th>title</th><th>class</th><th>severity</th><th>status</th><th>evidence</th></tr>` +
    fs.map(f => `<tr><td>${esc(f.id)}</td><td>${esc(f.title)}</td><td>${esc(f.vuln_class)}</td>
      <td>${pill("sev-" + esc(f.severity || "unset"), f.severity || "unset")}</td>
      <td>${pill("s-" + esc(f.status), f.status)}</td><td>${(f.evidence || []).length}</td></tr>`).join("") + "</table>";
}

async function renderEvents() {
  const es = await (await fetch("/api/events?limit=80")).json();
  $("#tab-title").textContent = `事件流 (最近 ${es.length})`;
  $("#tab-body").innerHTML = `<table><tr><th>time</th><th>kind</th><th>payload</th></tr>` +
    es.map(e => `<tr><td>${esc(e.created_at)}</td><td>${esc(e.kind)}</td>
      <td title="${esc(JSON.stringify(e.payload))}">${esc(JSON.stringify(e.payload)).slice(0, 160)}</td></tr>`).join("") + "</table>";
}

async function renderReport() {
  $("#tab-title").textContent = "补天提交报告 (butian-submission.md)";
  const r = await fetch("/api/report/butian-submission");
  $("#tab-body").innerHTML = r.ok
    ? `<pre class="report">${esc(await r.text())}</pre>`
    : `<span class="err">报告尚未生成 (${r.status})</span>`;
}

document.querySelectorAll("nav button").forEach(b => b.onclick = () => {
  document.querySelectorAll("nav button").forEach(x => x.classList.remove("on"));
  b.classList.add("on"); tab = b.dataset.tab;
  if (tab === "report") renderReport();
  refresh();
});

$("#grant").onsubmit = async (ev) => {
  ev.preventDefault();
  const fd = new FormData(ev.target);
  const body = {risk: fd.get("risk"), purpose: fd.get("purpose"),
                uses: Number(fd.get("uses")), ttl_minutes: Number(fd.get("ttl"))};
  const r = await fetch("/api/approvals/grant", {method: "POST",
    headers: {"content-type": "application/json"}, body: JSON.stringify(body)});
  $("#grant-ok").textContent = r.ok ? `granted #${(await r.json()).approval_id}` : `failed (${r.status})`;
  setTimeout(() => $("#grant-ok").textContent = "", 4000);
};

refresh();
setInterval(refresh, 2000);
</script>
</body>
</html>
"""
