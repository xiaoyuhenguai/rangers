"""sweep 联动编排 (二期): explore candidates → 批量 workspace 初始化 → (可选) 并行评估 → 汇总。

流程:
    输入 (candidates.json 路径 或 根域名→内联 explore) → 优先级过滤/排序/截断
    → 逐候选初始化 workspace (已存在则复用, 不重复建) → sweep-plan.json + summary.md
    → --execute 时并行跑 rangers 工作流 (LangGraph), 汇总各 workspace 任务/发现

授权前提: sweep 默认只初始化 (无主动请求); --execute = 对选中目标主动测试,
须确认全部目标在授权范围内。
"""
from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import urlparse

from rangers.core import dag
from rangers.core.paths import DB_NAME, default_port
from rangers.core.state import StateRepo

PRIO_ORDER = {"high": 0, "medium": 1, "low": 2}


def _load_candidates_file(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    domain = data.get("domain", "")
    out = []
    for c in data.get("candidates", []):
        c = dict(c)
        c.setdefault("domain", domain)
        out.append(c)
    return out


def load_candidates(inputs: list[str], *, explore_fn=None,
                    explore_out: Path | str = "explore") -> list[dict]:
    """输入归一: .json → candidates; 域名 → 内联 explore 后取其 candidates.json。"""
    merged: list[dict] = []
    seen: set[str] = set()
    for inp in inputs:
        p = Path(inp)
        if p.suffix == ".json" or p.is_file():
            for c in _load_candidates_file(p):
                if c.get("host") and c["host"] not in seen:
                    seen.add(c["host"])
                    merged.append(c)
            continue
        if "." not in inp:
            raise ValueError(f"无效输入 (既不是 candidates.json 也不是域名): {inp}")
        explore_fn = explore_fn or _default_explore
        for s in explore_fn([inp], explore_out):
            cpath = Path(s["out_dir"]) / "candidates.json"
            if cpath.is_file():
                for c in _load_candidates_file(cpath):
                    if c.get("host") and c["host"] not in seen:
                        seen.add(c["host"])
                        merged.append(c)
    return merged


def _default_explore(domains, out_base):
    from rangers.modules.explore import service as explore_service

    return explore_service.run_explore(domains, out_base)


def _init_workspace(ws_root: Path, cand: dict) -> dict:
    """为候选建 (或复用) workspace; 返回 plan entry。"""
    host = cand["host"].lower()
    origins = cand.get("origins") or []
    schemes = [o.get("scheme") for o in origins if o.get("scheme")]
    scheme = "https" if "https" in schemes else (schemes[0] if schemes else "https")
    target = f"{scheme}://{host}"

    ws = ws_root / host
    for sub in ("evidence", "reports", "traffic"):
        (ws / sub).mkdir(parents=True, exist_ok=True)
    created = not (ws / DB_NAME).is_file()

    repo = StateRepo(ws / DB_NAME)
    try:
        if repo.get_run() is None:
            repo.create_run(target)
            parsed = urlparse(target)
            try:
                repo.add_scope_origin(parsed.scheme, parsed.hostname,
                                      default_port(target), note="sweep init")
            except Exception:
                pass
            repo.seed_stage_tasks(dag.TASK_SPECS)
            repo.add_event("run.init", {"target": target, "workspace": str(ws),
                                        "source": "sweep"})
        repo.add_event("sweep.planned", {
            "priority": cand.get("priority"), "reasons": cand.get("reasons", []),
            "domain": cand.get("domain", ""),
        })
    finally:
        repo.close()
    return {
        "host": host, "target": target, "workspace": str(ws),
        "priority": cand.get("priority", "low"),
        "reasons": cand.get("reasons", []),
        "techs": cand.get("techs", []),
        "domain": cand.get("domain", ""),
        "created": created,
        "status": "planned",
    }


def summarize_workspace(ws: Path) -> dict:
    """从 workspace 状态库取执行摘要 (stage/任务/发现)。"""
    ws = Path(ws)
    if not (ws / DB_NAME).is_file():
        return {"workspace": str(ws), "error": "no state db"}
    repo = StateRepo(ws / DB_NAME)
    try:
        run = repo.get_run()
        stage = dag.current_stage(repo)
        tasks = repo.list_tasks()
        task_stat: dict[str, int] = {}
        for t in tasks:
            task_stat[t["status"]] = task_stat.get(t["status"], 0) + 1
        findings = repo.list_findings()
        sev_stat: dict[str, int] = {}
        for f in findings:
            sev = f["severity"] or "info"
            sev_stat[sev] = sev_stat.get(sev, 0) + 1
        return {
            "workspace": str(ws),
            "target": run["target_url"] if run else "",
            "stage": stage or "done",
            "tasks_total": len(tasks), "tasks": task_stat,
            "findings_total": len(findings), "findings": sev_stat,
        }
    finally:
        repo.close()


def plan_sweep(inputs: list[str], out_base: Path | str = "sweep", *,
               priorities: tuple[str, ...] = ("high", "medium"),
               max_targets: int = 10, ws_root: Path | None = None,
               explore_fn=None, explore_out: Path | str = "explore",
               progress=None) -> dict:
    """联动计划: candidates → 过滤/排序/截断 → 批量初始化 workspace → 产物落盘。

    `progress(阶段名)` 可选: load → filter → init → plan (桌面端据此显示计划进度)。
    """
    from rangers.core.paths import workspace_root

    ws_root = Path(ws_root) if ws_root is not None else workspace_root()
    out_base = Path(out_base)

    def step(stage: str) -> None:
        if progress is not None:
            try:
                progress(stage)
            except Exception:
                pass

    step("load")
    candidates = load_candidates(inputs, explore_fn=explore_fn, explore_out=explore_out)
    step("filter")
    selected = [c for c in candidates if c.get("priority") in priorities]
    selected.sort(key=lambda c: (PRIO_ORDER.get(c["priority"], 9), c.get("host", "")))
    dropped = len(candidates) - len(selected)
    selected = selected[:max_targets]

    step("init")
    entries = [_init_workspace(ws_root, c) for c in selected]

    step("plan")
    domains = sorted({c.get("domain", "") for c in candidates if c.get("domain")})
    name = domains[0] if len(domains) == 1 else f"multi-{time.strftime('%Y%m%d-%H%M')}"
    out_dir = out_base / name
    out_dir.mkdir(parents=True, exist_ok=True)

    plan = {
        "name": name, "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "inputs": list(inputs),
        "priorities": list(priorities), "max_targets": max_targets,
        "candidates_total": len(candidates), "filtered_out": dropped,
        "selected": len(entries),
        "targets": entries,
        "workspaces": {e["host"]: e["workspace"] for e in entries},
    }
    (out_dir / "sweep-plan.json").write_text(
        json.dumps(plan, ensure_ascii=False, indent=2), encoding="utf-8")

    stats = [summarize_workspace(Path(e["workspace"])) for e in entries]
    _write_summary(out_dir / "summary.md", plan, stats)
    return {"plan": plan, "out_dir": str(out_dir),
            "summary": str(out_dir / "summary.md"),
            "selected": len(entries), "created": sum(1 for e in entries if e["created"])}


def execute_sweep(plan_path: Path | str, *, parallel: int = 2, max_steps: int = 300,
                  run_one=None, cfg=None) -> dict:
    """按 sweep-plan.json 并行执行各 workspace 的完整工作流, 汇总结果。

    run_one: (entry, cfg) -> dict 可注入替换 (测试用); 默认走 LangGraph 工作流。
    """
    plan_path = Path(plan_path)
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    out_dir = plan_path.parent
    entries = plan.get("targets", [])
    if not entries:
        raise ValueError("sweep 计划里没有目标")

    run_one = run_one or _default_run_one

    def _work(entry: dict) -> dict:
        try:
            result = run_one(entry, cfg)
            return {"host": entry["host"], "ok": True, "result": result}
        except Exception as exc:  # 单目标失败不拖垮整批
            return {"host": entry["host"], "ok": False, "error": f"{type(exc).__name__}: {exc}"}

    results = []
    with ThreadPoolExecutor(max_workers=max(1, parallel)) as pool:
        futures = [pool.submit(_work, e) for e in entries]
        for fut in as_completed(futures):
            results.append(fut.result())

    for e in entries:
        e["status"] = "executed" if any(r["host"] == e["host"] and r["ok"]
                                        for r in results) else "error"
    by_host = {r["host"]: r for r in results}
    stats = []
    for e in entries:
        s = summarize_workspace(Path(e["workspace"]))
        s["exec_ok"] = by_host.get(e["host"], {}).get("ok", False)
        s["exec_error"] = by_host.get(e["host"], {}).get("error")
        stats.append(s)

    (out_dir / "sweep-plan.json").write_text(
        json.dumps(plan, ensure_ascii=False, indent=2), encoding="utf-8")
    _write_summary(out_dir / "summary.md", plan, stats, executed=True)
    return {"out_dir": str(out_dir), "results": results, "stats": stats}


def _default_run_one(entry: dict, cfg) -> dict:
    from rangers.config import load_config
    from rangers.graph.build import build_app, run_workflow

    cfg = cfg or load_config()
    ws = Path(entry["workspace"])
    repo = StateRepo(ws / DB_NAME)
    try:
        app = build_app(repo, ws, cfg, max_steps=0)  # 0=不限步数 (与 CLI/驾驶默认一致)
        final = run_workflow(app)
        return {"final_keys": sorted(final.keys()) if isinstance(final, dict) else str(final)}
    finally:
        repo.close()


def _write_summary(path: Path, plan: dict, stats: list[dict], *,
                   executed: bool = False) -> None:
    lines = [
        f"# Sweep 联动{'执行' if executed else '计划'} — {plan['name']}",
        "",
        f"- 生成: {plan['generated_at']}  输入: {', '.join(plan['inputs'])}",
        f"- 候选 {plan['candidates_total']} → 过滤后 {plan['selected']} "
        f"(滤除 {plan['filtered_out']}, 上限 {plan['max_targets']})",
    ]
    if not executed:
        lines.append("- 状态: 仅初始化, 未做主动测试 — 执行前须确认全部目标已授权")
    lines += ["", "## 目标清单", "",
              "| 主机 | 优先级 | 原因 | 工作区 |" if not executed else
              "| 主机 | 优先级 | 阶段 | 发现 | 工作区 |",
              "|---|---|---|---|" if not executed else "|---|---|---|---|---|"]
    stat_by_ws = {s.get("workspace"): s for s in stats}
    for e in plan["targets"]:
        if executed:
            s = stat_by_ws.get(e["workspace"], {})
            findings = ", ".join(f"{k}:{v}" for k, v in sorted(
                (s.get("findings") or {}).items())) or "-"
            lines.append(f"| {e['host']} | {e['priority']} | {s.get('stage', '?')} "
                         f"| {findings} | {e['workspace']} |")
        else:
            lines.append(f"| {e['host']} | {e['priority']} "
                         f"| {'; '.join(e['reasons'])[:80]} | {e['workspace']} |")

    if executed:
        lines += ["", "## 执行结果", ""]
        for s in stats:
            mark = "✓" if s.get("exec_ok") else "✗"
            err = f" ({s['exec_error']})" if s.get("exec_error") else ""
            lines.append(f"- {mark} {s.get('workspace', '?')}: 阶段 {s.get('stage', '?')}, "
                         f"任务 {s.get('tasks_total', 0)}, 发现 {s.get('findings_total', 0)}{err}")

    lines += ["", "## 后续动作", "",
              "- 逐个: `rangers run <workspace>` / `rangers chat <workspace> --workflow`。",
              "- 汇总报告: 各 workspace `reports/butian-submission.md`。",
              "- 失败目标: 检查 LLM 配置 (rangers.toml) 与网络后重跑。"]
    path.write_text("\n".join(lines), encoding="utf-8")
