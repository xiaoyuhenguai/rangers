"""诊断包: 把"使用情况/消耗/产出"汇总成可反馈的报告。

默认只出**摘要**（不含目标数据）；--full 才附带日志与数据库（需用户明确同意）。
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import sys
import time
import zipfile
from pathlib import Path

from rangers import __version__
from rangers.core.paths import DB_NAME
from rangers.core.state import StateRepo

REDACT_KEYS = ("api_key", "apikey", "cookie", "token", "secret", "password")


def cache_summary(repo: StateRepo, limit: int = 200) -> dict:
    """最近 N 次请求的前缀缓存命中情况 (界面上的「缓存 xx%」用它)。

    只统计带 `input_tokens` 的新事件: 旧事件的 miss 是"我们的估算 - 命中",
    估算偏高 54%, 混进来会把命中率拉低一半。一个都没有时才回退旧口径,
    否则老工作区会永远显示 0%。
    """
    try:
        rows = list(repo.db.execute(
            "SELECT payload_json FROM event WHERE kind='llm.cache'"
            " ORDER BY rowid DESC LIMIT ?", (max(1, int(limit)),)))
    except Exception:
        return {"samples": 0, "hit": 0, "miss": 0, "rate": None,
                "last": None, "window": limit}
    parsed = []
    for row in rows:
        try:
            parsed.append(json.loads(row["payload_json"] or "{}"))
        except (TypeError, ValueError):
            continue
    parsed.reverse()                                  # 时间正序
    fresh = [p for p in parsed if p.get("input_tokens")]
    use = fresh or parsed
    hit = sum(int(p.get("cache_hit") or 0) for p in use)
    miss = sum(int(p.get("cache_miss") or 0) for p in use)
    tail20 = use[-20:]
    r_hit = sum(int(p.get("cache_hit") or 0) for p in tail20)
    r_miss = sum(int(p.get("cache_miss") or 0) for p in tail20)
    last = None
    if use:
        tail = use[-1]
        last_hit = int(tail.get("cache_hit") or 0)
        last_miss = int(tail.get("cache_miss") or 0)
        last = {"hit": last_hit, "miss": last_miss,
                "input": int(tail.get("input_tokens") or (last_hit + last_miss)),
                "rate": round(last_hit / (last_hit + last_miss) * 100, 1)
                if last_hit + last_miss else None}
    return {"samples": len(use), "hit": hit, "miss": miss,
            "rate": round(hit / (hit + miss) * 100, 1) if hit + miss else None,
            "recent": {"samples": len(tail20), "hit": r_hit, "miss": r_miss,
                       "rate": round(r_hit / (r_hit + r_miss) * 100, 1)
                       if r_hit + r_miss else None},
            "last": last, "window": len(use), "stale": not fresh}


def _redact_toml(text: str) -> str:
    lines = []
    for line in text.splitlines():
        low = line.lower().strip()
        if "=" in line and any(k in low.split("=")[0] for k in REDACT_KEYS):
            key = line.split("=", 1)[0].rstrip()
            lines.append(f'{key} = "***"')
        else:
            lines.append(line)
    return "\n".join(lines)


def build(ws: Path) -> dict:
    ws = Path(ws)
    repo = StateRepo(ws / DB_NAME)
    try:
        tasks = [dict(t) for t in repo.list_tasks()]
        findings = [dict(f) for f in repo.list_findings()]
        usage = [dict(r) for r in repo.db.execute(
            "SELECT u.actual FROM model_usage u WHERE u.actual IS NOT NULL")]
        cache = list(repo.db.execute(
            "SELECT payload_json FROM event WHERE kind='llm.cache'"))
        tools = list(repo.db.execute(
            "SELECT name, COUNT(*) n, "
            "SUM(CASE WHEN result_json LIKE '%execution_error%' THEN 1 ELSE 0 END) bad "
            "FROM tool_execution GROUP BY name ORDER BY n DESC"))
        ledgers = list(repo.db.execute(
            "SELECT result, COUNT(*) n FROM test_ledger GROUP BY result"))
        traffic_n = repo.db.execute("SELECT COUNT(*) FROM traffic").fetchone()[0]
        plan_n = repo.db.execute("SELECT COUNT(*) FROM plan_item").fetchone()[0]
        run = dict(repo.get_run() or {})
    finally:
        repo.close()

    hits = misses = 0
    parsed = []
    for row in cache:
        try:
            parsed.append(json.loads(row["payload_json"]))
        except (TypeError, ValueError):
            continue
    # 旧事件的分母是"我们的估算"(偏高 54%), 只统计带 input_tokens 的新事件;
    # 一个都没有时才回退旧口径 (否则老工作区会显示 0 命中)。
    fresh = [p for p in parsed if p.get("input_tokens")]
    for data in (fresh or parsed):
        hits += int(data.get("cache_hit") or 0)
        misses += int(data.get("cache_miss") or 0)
    tokens = [int(r["actual"] or 0) for r in usage]
    by_status: dict[str, int] = {}
    by_stage: dict[str, dict[str, int]] = {}
    for t in tasks:
        by_status[t["status"]] = by_status.get(t["status"], 0) + 1
        stage = by_stage.setdefault(t["stage"], {})
        stage[t["status"]] = stage.get(t["status"], 0) + 1
    f_status: dict[str, int] = {}
    f_class: dict[str, int] = {}
    for f in findings:
        f_status[f["status"]] = f_status.get(f["status"], 0) + 1
        f_class[f["vuln_class"]] = f_class.get(f["vuln_class"], 0) + 1
    return {
        "meta": {
            "version": __version__, "os": platform.platform(),
            "python": sys.version.split()[0], "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "has_target": bool(run.get("target_url")),
        },
        "model": {
            "calls": len(tokens),
            "tokens_total": sum(tokens),
            "tokens_avg": int(sum(tokens) / len(tokens)) if tokens else 0,
            "tokens_max": max(tokens) if tokens else 0,
            "cache_hit": hits, "cache_miss": misses,
            "cache_hit_pct": round(hits / (hits + misses) * 100, 1) if hits + misses else None,
        },
        "tools": [{"name": r["name"], "calls": r["n"], "errors": r["bad"] or 0} for r in tools],
        "tasks": {"by_status": by_status, "by_stage": by_stage, "total": len(tasks)},
        "findings": {"by_status": f_status, "by_class": f_class, "total": len(findings)},
        "ledger": {r["result"]: r["n"] for r in ledgers},
        "assets": {"traffic": traffic_n, "plan_items": plan_n},
    }


def render_markdown(report: dict) -> str:
    m = report["meta"]
    md = [f"# Rangers 使用报告", "",
          f"- 版本: {m['version']}",
          f"- 系统: {m['os']}",
          f"- 生成时间: {m['generated_at']}", ""]
    mm = report["model"]
    md += ["## 模型消耗",
           f"- 调用: {mm['calls']} 次",
           f"- tokens: {mm['tokens_total']:,}（单次均值 {mm['tokens_avg']:,}，峰值 {mm['tokens_max']:,}）"]
    if mm["cache_hit_pct"] is not None:
        md.append(f"- 缓存命中: {mm['cache_hit_pct']}%（hit {mm['cache_hit']:,} / miss {mm['cache_miss']:,}）")
    md += ["", "## 工具使用", "", "| 工具 | 次数 | 失败 |", "|---|---|---|"]
    for t in report["tools"][:15]:
        md.append(f"| {t['name']} | {t['calls']} | {t['errors']} |")
    md += ["", "## 流程", f"- 任务 {report['tasks']['total']}：" +
           ", ".join(f"{k} {v}" for k, v in report["tasks"]["by_status"].items())]
    for stage, stats in report["tasks"]["by_stage"].items():
        md.append(f"  - {stage}: " + ", ".join(f"{k} {v}" for k, v in stats.items()))
    md += ["", "## 发现", f"- 总数 {report['findings']['total']}：" +
           ", ".join(f"{k} {v}" for k, v in report["findings"]["by_status"].items()),
           "- 分类: " + ", ".join(f"{k} {v}" for k, v in report["findings"]["by_class"].items()),
           "", "## 资产", f"- 流量 {report['assets']['traffic']} 条 · 计划项 {report['assets']['plan_items']} 个",
           f"- 台账: " + ", ".join(f"{k} {v}" for k, v in report["ledger"].items())]
    return "\n".join(md)


def export(ws: Path, *, full: bool = False, out_dir: Path | None = None) -> dict:
    ws = Path(ws)
    report = build(ws)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    receipt = hashlib.sha256((stamp + json.dumps(report, sort_keys=True)).encode()).hexdigest()[:8]
    base = Path(out_dir) if out_dir else (ws / "diagnostics")
    folder = base / f"rangers-diag-{stamp}-{receipt}"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    (folder / "report.md").write_text(render_markdown(report), encoding="utf-8")
    if full:
        logs = ws / "logs"
        if logs.is_dir():
            for item in sorted(logs.glob("*.log"))[-5:]:
                shutil.copy2(item, folder / item.name)
        cfg = ws / "rangers.toml"
        if cfg.is_file():
            (folder / "rangers.toml.redacted").write_text(
                _redact_toml(cfg.read_text(encoding="utf-8", errors="replace")), encoding="utf-8")
        db = ws / DB_NAME
        if db.is_file():
            shutil.copy2(db, folder / "pentest-state.sqlite")
    archive = folder.with_suffix(".zip")
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        for item in folder.rglob("*"):
            if item.is_file():
                zf.write(item, item.relative_to(folder))
    return {"ok": True, "path": str(archive), "receipt": receipt,
            "full": full, "bytes": archive.stat().st_size, "report": report}
