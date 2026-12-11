"""桌面应用后端: 项目/任务管理 + 执行 + chat SSE (FastAPI)。

数据模型:
- 项目 (project): 磁盘目录或临时目录, 是任务的容器
- 任务 (task): 项目下一个子目录 = 一个 rangers workspace (pentest-state.sqlite)
- registry: ~/.rangers/desktop.json 记录项目 {id,name,path,kind,last_opened}

与 console (单 workspace 只读监控) 不同, 这里是多项目多任务的管理面。
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import sqlite3
import tomllib
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Header, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel

from rangers.config import CONFIG_FILENAME, RangersConfig, find_config_file, load_config
from rangers.core import dag
from rangers.core.paths import (
    DB_NAME,
    load_stored_path,
    project_root,
    projects_root,
    rangers_home,
    store_path,
)
from rangers.core.state import StateRepo
from rangers.desktop.chat_service import KEEPALIVE_SECONDS, RUN_WORKFLOW_PROMPT, ChatSession
from rangers.desktop import native
from rangers.desktop.task_types import (
    analysis_running,
    analysis_view,
    get_task_type,
    infer_type_id,
    list_task_types,
    read_task_meta,
    save_recon_artifacts,
    spec_to_dict,
    start_analysis,
    write_task_meta,
)
from rangers.desktop.task_types import TASK_META_FILE
UI_DIR = Path(__file__).parent / "ui"
# 默认项目目录 = <项目根>/projects ([paths] projects 可覆盖), 临时项目在其 .temp 子目录。
# 全部相对项目根 → 整个仓库拷给别人也能直接跑, 不写死本机路径。
DEFAULT_PROJECT_ROOT = projects_root()
TEMP_ROOT = DEFAULT_PROJECT_ROOT / ".temp"


def _apply_path_config() -> None:
    """`[paths] projects` 显式配置时覆盖默认落点 (未配置则保留模块常量, 便于测试 monkeypatch)。"""
    global DEFAULT_PROJECT_ROOT, TEMP_ROOT
    try:
        cfg = load_config()
    except Exception:
        return
    if (cfg.paths.projects or "").strip():
        DEFAULT_PROJECT_ROOT = projects_root()
        TEMP_ROOT = DEFAULT_PROJECT_ROOT / ".temp"


# ---- registry ----

def registry_path() -> Path:
    return rangers_home() / "desktop.json"


def _load_registry() -> dict:
    p = registry_path()
    if not p.is_file():
        return {"projects": []}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {"projects": []}


def _save_registry(data: dict) -> None:
    p = registry_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def _new_project_id() -> str:
    return uuid.uuid4().hex[:12]


# 正在检测的数据源 (防连点把第三方打爆)
_SOURCE_TESTS: dict[str, bool] = {}


def _dedupe_toml_tables(text: str) -> str:
    """删掉重复的 `[表]` 段 (保留第一次出现)。

    TOML 不允许同名表声明两次; 历史版本保存 cookie 时曾误追加重复段
    (Cannot declare ('sources','aizhan') twice) 导致配置无法加载 —— 这里顺手自愈。
    """
    import re as _re

    seen: set[str] = set()
    out: list[str] = []
    skip = False
    for line in text.splitlines():
        match = _re.match(r"^\s*\[([^\]]+)\]", line)
        if match:
            table = match.group(1).strip()
            if table in seen:
                skip = True
                continue
            seen.add(table)
            skip = False
            out.append(line)
            continue
        if skip:
            continue
        out.append(line)
    return "\n".join(out).rstrip() + "\n" if out else text


def _upsert_table_value(text: str, table: tuple[str, ...], key: str, value: str) -> str:
    """把 `key = value` 写进 `[a.b]` 段 (段缺失则追加), 其它内容与注释原样保留。

    两个坑都踩过, 这里都兜住:
    - 段头可能带行尾注释 (`[sources.aizhan]  # 爱站: ...`), 正则必须容忍, 否则会当成"不存在"
      而追加出第二个同名段 → TOML 报重复声明, 整个配置读不出来;
    - 用 (?ms) 时 `#.*` 的 `.` 会匹配换行 → 段头注释会吞掉整个文件, body 变空
      (踩过: 值被写到错误位置/追加重复段)。所以注释用 `#[^\\n]*` 限定在行内。
    """
    import re as _re

    text = _dedupe_toml_tables(text)
    header = "[" + ".".join(table) + "]"
    value_literal = json.dumps(value, ensure_ascii=False)     # TOML 基本字符串 = JSON 字符串
    section = _re.compile(
        rf"(?ms)^{_re.escape(header)}[^\S\n]*(?:#[^\n]*)?$(?P<body>.*?)(?=^\[|\Z)")
    match = section.search(text)
    if match:
        body = match.group("body")
        if _re.search(rf"(?m)^\s*{_re.escape(key)}\s*=", body):
            body_new = _re.sub(rf"(?m)^(\s*{_re.escape(key)}\s*=\s*).*$",
                               lambda m: m.group(1) + value_literal, body)
        else:
            body_new = f"\n{key} = {value_literal}\n" + body
        return text[: match.start("body")] + body_new + text[match.end("body"):]
    return text.rstrip() + f"\n\n{header}\n{key} = {value_literal}\n"


def _upsert_source_cookie(text: str, name: str, cookie: str) -> str:
    """把 cookie 写进 `[sources.<name>]` 段 (该段缺失则追加), 其它内容与注释原样保留。"""
    return _upsert_table_value(text, ("sources", name), "cookie", cookie)


def _upsert_llm_api_key(text: str, provider: str, api_key: str) -> str:
    """把模型 key 写进 `[llm.providers.<provider>]` 段。

    打包版默认不带 key, 用户第一次必须在界面里填 —— 写回安装目录里的 rangers.toml
    (与数据源 cookie 同一套写法: 只改这一段, 注释与其它内容原样保留)。
    """
    return _upsert_table_value(text, ("llm", "providers", provider), "api_key", api_key)


def mask_secret(value: str, head: int = 5, tail: int = 4) -> str:
    """回显用掩码 (界面要显示"已配置哪个 key", 但绝不把完整密钥再吐回去)。"""
    text = (value or "").strip()
    if not text:
        return ""
    if len(text) <= head + tail:
        return "•" * len(text)
    return f"{text[:head]}…{text[-tail:]}"


def resolve_seed_browser(type_id: str, requested: bool) -> bool:
    """是否预热真浏览器: 只对声明 needs_browser 的任务类型生效。

    小程序/APP/资产测绘/批量计划这类任务用不到浏览器, 客户端传了也不预热
    (否则白弹一个窗口、白等一轮走查)。
    """
    spec = get_task_type(type_id)
    return bool(requested) and (spec is None or spec.needs_browser)


def _dir_slug(name: str) -> str:
    """项目名 → 安全的目录名 (保留中文, 去掉路径非法字符)。"""
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "", (name or "").strip())
    cleaned = re.sub(r"\s+", "-", cleaned).strip(".-")
    return cleaned or "project"


def default_project_dir(name: str | None = None) -> Path:
    """默认项目目录; 传项目名时在其下取唯一子目录 (<默认根>/<项目名>[-2])。"""
    root = Path(DEFAULT_PROJECT_ROOT).expanduser()
    if not name:
        return root
    slug = _dir_slug(name)
    target = root / slug
    index = 2
    while target.exists():
        target = root / f"{slug}-{index}"
        index += 1
    return target


def _scan_tasks(project_dir: Path) -> list[dict]:
    """项目目录下每个含 pentest-state.sqlite 的子目录是一个任务。"""
    tasks = []
    if not project_dir.is_dir():
        return tasks
    for child in sorted(project_dir.iterdir()):
        if not child.is_dir() or not (child / DB_NAME).is_file():
            continue
        info = _task_summary(child)
        if info:
            tasks.append(info)
    return tasks


def _task_summary(ws: Path) -> dict | None:
    try:
        repo = StateRepo(ws / DB_NAME)
    except Exception:
        return None
    try:
        run = repo.get_run()
        target_url = run["target_url"] if run else None
        by_status: dict[str, int] = {}
        for t in repo.list_tasks():
            by_status[t["status"]] = by_status.get(t["status"], 0) + 1
        type_id = infer_type_id(ws, target_url)
        spec = get_task_type(type_id)
        return {
            "name": ws.name,
            "workspace": str(ws),
            "target": target_url,
            "type_id": type_id,
            "stage": dag.current_stage(repo) or "完成",
            "task_counts": by_status,
            "findings": len(repo.list_findings()),
            "traffic": repo.count_traffic(),
            "coverage": repo.coverage_summary(),
            "analysis": analysis_view(ws, spec.pipeline if spec else ()),
        }
    finally:
        repo.close()


# ---- 任务内探索链路 (阶段/计划/资产/发现 血缘) ----

_LINEAGE_LIMITS = {"tasks": 40, "plans": 80, "surfaces": 80, "findings": 40}


def _build_lineage(repo: StateRepo, ws: Path) -> dict:
    """把任务内的计划、攻击面、发现、测试台账拼成可画的链路图。

    只读; 节点按"任务→计划→资产→发现"分层, 边来自 task_plan_link /
    plan_item.node_id / finding.node_id / surface_edge。数据太多时按引用优先
    截断, 并在 truncated 里如实标注。
    """
    run = repo.get_run()
    target = run["target_url"] if run else None
    tasks = [dict(r) for r in repo.db.execute(
        "SELECT id,stage,role,title,status,summary FROM task ORDER BY created_at").fetchall()]
    plans = [dict(r) for r in repo.db.execute(
        "SELECT id,node_id,vuln_class,status,note,updated_at FROM plan_item"
        " ORDER BY updated_at").fetchall()]
    links = [dict(r) for r in repo.db.execute(
        "SELECT task_id,item_id FROM task_plan_link").fetchall()]
    findings = [dict(r) for r in repo.db.execute(
        "SELECT id,title,vuln_class,severity,status,node_id,created_at FROM finding"
        " ORDER BY created_at DESC").fetchall()]
    surfaces = [dict(r) for r in repo.db.execute(
        "SELECT id,kind,method,url,attrs_json,created_at FROM surface_node"
        " ORDER BY created_at DESC").fetchall()]
    surface_edges = [dict(r) for r in repo.db.execute(
        "SELECT src,dst,rel FROM surface_edge").fetchall()]
    ledger_rows = [dict(r) for r in repo.db.execute(
        "SELECT node_id,vuln_class,technique,result,note,traffic_id,created_at"
        " FROM test_ledger ORDER BY id DESC LIMIT 800").fetchall()]
    coverage = {r["node_id"]: r["status"] for r in repo.db.execute(
        "SELECT node_id,status FROM coverage").fetchall()}

    truncated = (len(tasks) > _LINEAGE_LIMITS["tasks"]
                 or len(plans) > _LINEAGE_LIMITS["plans"]
                 or len(surfaces) > _LINEAGE_LIMITS["surfaces"]
                 or len(findings) > _LINEAGE_LIMITS["findings"])
    # 被计划/发现/台账引用过的节点优先展示, 其余按时间倒序补位。
    referred = ({p["node_id"] for p in plans} | {f["node_id"] for f in findings}
                | {row["node_id"] for row in ledger_rows})
    surfaces.sort(key=lambda s: s["id"] not in referred)
    tasks = tasks[:_LINEAGE_LIMITS["tasks"]]
    plans = plans[:_LINEAGE_LIMITS["plans"]]
    surfaces = surfaces[:_LINEAGE_LIMITS["surfaces"]]
    findings = findings[:_LINEAGE_LIMITS["findings"]]
    latest_ledger: dict[str, dict] = {}
    for row in ledger_rows:
        latest_ledger.setdefault(row["node_id"], row)

    nodes: list[dict] = []
    known: set[str] = set()

    def add(node: dict) -> None:
        if node["id"] not in known:
            known.add(node["id"])
            nodes.append(node)

    for t in tasks:
        add({"id": f"task:{t['id']}", "type": "task",
             "label": t["title"] or t["id"],
             "sub": f"{t['stage']}/{t['role'] or '-'}",
             "status": t["status"],
             "data": {"id": t["id"], "stage": t["stage"], "role": t["role"],
                      "status": t["status"], "summary": (t["summary"] or "")[:300]}})
    for p in plans:
        add({"id": f"plan:{p['id']}", "type": "plan",
             "label": p["vuln_class"], "sub": p["node_id"],
             "status": p["status"],
             "data": {"id": p["id"], "node_id": p["node_id"],
                      "vuln_class": p["vuln_class"], "status": p["status"],
                      "note": (p["note"] or "")[:300]}})
    for s in surfaces:
        try:
            attrs = json.loads(s["attrs_json"] or "{}")
        except (TypeError, ValueError):
            attrs = {}
        label = attrs.get("path") or attrs.get("param") or s["id"]
        ledger = latest_ledger.get(s["id"])
        add({"id": f"surface:{s['id']}", "type": "surface",
             "label": str(label)[:80],
             "sub": " ".join(x for x in (s["kind"], s["method"]) if x),
             "tested": bool(ledger),
             "coverage": coverage.get(s["id"]),
             "data": {"id": s["id"], "kind": s["kind"], "method": s["method"],
                      "url": (s["url"] or "")[:500], "attrs": attrs,
                      "coverage": coverage.get(s["id"]),
                      "last_result": (ledger or {}).get("result"),
                      "last_vuln_class": (ledger or {}).get("vuln_class"),
                      "last_technique": (ledger or {}).get("technique"),
                      "traffic_id": (ledger or {}).get("traffic_id")}})
    for f in findings:
        add({"id": f"finding:{f['id']}", "type": "finding",
             "label": f["title"], "sub": f["vuln_class"],
             "status": f["status"], "severity": f["severity"],
             "data": {"id": f["id"], "title": f["title"],
                      "vuln_class": f["vuln_class"], "severity": f["severity"],
                      "status": f["status"], "node_id": f["node_id"]}})

    edges: list[dict] = []
    edge_seen: set[tuple[str, str, str]] = set()

    def link(src: str, dst: str, rel: str) -> None:
        if src in known and dst in known and (src, dst, rel) not in edge_seen:
            edge_seen.add((src, dst, rel))
            edges.append({"src": src, "dst": dst, "rel": rel})

    for row in links:
        link(f"task:{row['task_id']}", f"plan:{row['item_id']}", "owns")
    for p in plans:
        link(f"plan:{p['id']}", f"surface:{p['node_id']}", "targets")
    for f in findings:
        link(f"finding:{f['id']}", f"surface:{f['node_id']}", "found_on")
    for e in surface_edges:
        link(f"surface:{e['src']}", f"surface:{e['dst']}", e["rel"] or "related")

    return {
        "target": target,
        "stage": dag.current_stage(repo) or "",
        "nodes": nodes,
        "edges": edges,
        "stats": {
            "tasks": len(tasks), "plans": len(plans), "surfaces": len(surfaces),
            "findings": len(findings), "edges": len(edges),
            "tested": sum(1 for n in nodes if n.get("tested")),
        },
        "truncated": truncated,
    }


# ---- 全局总览 (跨项目/跨任务聚合) ----
#
# 只读扫描已注册项目下的任务库: 不迁移、不写 WAL, 避免为了看一眼仪表盘把
# 历史任务库全部打开写一遍。老工作区缺表/缺列时按空值处理, 不抛 500。

_GLOBAL_TASK_LIMIT = 200
_GLOBAL_FINDING_LIMIT = 200
_GLOBAL_ASSET_LIMIT = 300
_GLOBAL_ACTIVITY_LIMIT = 60
_GLOBAL_CACHE_EVENT_LIMIT = 3000


def _ro_connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(f"{db_path.as_uri()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _ro_rows(conn: sqlite3.Connection, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
    try:
        return conn.execute(sql, params).fetchall()
    except sqlite3.Error:
        return []


def _stage_from_conn(conn: sqlite3.Connection) -> str:
    rows = _ro_rows(conn, "SELECT stage,status FROM task")
    terminal = {"done", "skipped"}
    try:
        stages = [r["key"] for r in _ro_rows(
            conn, "SELECT key FROM pipeline_stage ORDER BY position,key")]
    except sqlite3.Error:
        stages = []
    for stage in (stages or dag.STAGES):
        statuses = [r["status"] for r in rows if r["stage"] == stage]
        if statuses and any(s not in terminal for s in statuses):
            return stage
    return "完成"


def _event_brief(payload_json: str) -> str:
    """事件 payload 压成一行摘要 (全局活动流只展示结论, 不搬运整包 JSON)。"""
    try:
        data = json.loads(payload_json or "{}")
    except (TypeError, ValueError):
        return str(payload_json or "")[:160]
    if not isinstance(data, dict):
        return str(data)[:160]
    for key in ("title", "name", "summary", "message", "hint", "reason", "target",
                "url", "finding", "task", "status", "result", "technique"):
        value = data.get(key)
        if isinstance(value, (str, int, float)) and str(value).strip():
            return str(value)[:160]
    pairs = [f"{k}={v}" for k, v in data.items()
             if isinstance(v, (str, int, float)) and str(v).strip()][:2]
    return " · ".join(pairs)[:160] or json.dumps(data, ensure_ascii=False)[:160]


def _usage_bucket(usage: dict[str, dict], role: str) -> dict:
    return usage.setdefault(role or "unknown", {
        "role": role or "unknown", "calls": 0, "estimated_input": 0,
        "estimated_output": 0, "actual": 0, "cache_hit": 0, "cache_miss": 0,
    })


def _global_overview() -> dict:
    reg = _load_registry()
    projects: list[dict] = []
    tasks: list[dict] = []
    findings: list[dict] = []
    assets: list[dict] = []
    activity: list[dict] = []
    usage: dict[str, dict] = {}
    truncated = {"tasks": False, "findings": False, "assets": False, "activity": False}

    for p in reg.get("projects", []):
        base = load_stored_path(p["path"])
        project = {"id": p["id"], "name": p["name"], "path": str(base),
                   "kind": p.get("kind"), "task_count": 0}
        projects.append(project)
        if not base.is_dir():
            continue
        try:
            children = sorted(base.iterdir())
        except OSError:
            continue
        for child in children:
            db_path = child / DB_NAME
            if not child.is_dir() or not db_path.is_file():
                continue
            if len(tasks) >= _GLOBAL_TASK_LIMIT:
                truncated["tasks"] = True
                break
            try:
                conn = _ro_connect(db_path)
            except sqlite3.Error:
                continue
            try:
                run = _ro_rows(conn, "SELECT target_url FROM run LIMIT 1")
                target = run[0]["target_url"] if run else None
                type_id = infer_type_id(child, target)
                spec = get_task_type(type_id)
                task_counts: dict[str, int] = {}
                for row in _ro_rows(conn, "SELECT status FROM task"):
                    task_counts[row["status"]] = task_counts.get(row["status"], 0) + 1

                task_findings = _ro_rows(
                    conn, "SELECT id,title,vuln_class,severity,status,created_at"
                          " FROM finding ORDER BY created_at DESC")
                traffic_rows = _ro_rows(conn, "SELECT COUNT(*) AS n FROM traffic")
                traffic = traffic_rows[0]["n"] if traffic_rows else 0
                task_assets = _ro_rows(
                    conn, "SELECT id AS node_id,kind,method,url,attrs_json,created_at"
                          " FROM surface_node ORDER BY created_at DESC")
                coverage = {r["status"]: r["n"] for r in _ro_rows(
                    conn, "SELECT status,COUNT(*) AS n FROM coverage GROUP BY status")}
                events = _ro_rows(
                    conn, "SELECT kind,payload_json,created_at FROM event ORDER BY id DESC LIMIT 12")
                try:
                    analysis = analysis_view(child, spec.pipeline if spec else ())
                except Exception:
                    analysis = {}
                stage = _stage_from_conn(conn)
                last_activity = events[0]["created_at"] if events else None
                tasks.append({
                    "project_id": p["id"], "project_name": p["name"],
                    "workspace": str(child), "name": child.name, "target": target,
                    "type_id": type_id, "stage": stage, "task_counts": task_counts,
                    "findings": len(task_findings), "traffic": traffic,
                    "assets": len(task_assets), "coverage": coverage,
                    "analysis": analysis, "last_activity": last_activity,
                })
                project["task_count"] += 1

                for f in task_findings:
                    severity = str(f["severity"] or "").lower()
                    findings.append({
                        "project_id": p["id"], "project_name": p["name"],
                        "task_workspace": str(child), "task_name": child.name,
                        "id": f["id"], "title": f["title"], "vuln_class": f["vuln_class"],
                        "severity": severity, "status": f["status"],
                        "created_at": f["created_at"],
                    })
                for a in task_assets:
                    try:
                        attrs = json.loads(a["attrs_json"] or "{}")
                    except (TypeError, ValueError):
                        attrs = {}
                    assets.append({
                        "project_id": p["id"], "project_name": p["name"],
                        "task_workspace": str(child), "task_name": child.name,
                        "node_id": a["node_id"], "kind": a["kind"], "method": a["method"],
                        "url": a["url"], "created_at": a["created_at"],
                        "attrs": {k: attrs.get(k) for k in
                                  ("path", "host", "param", "type", "discovered_by")
                                  if attrs.get(k) is not None},
                    })
                for e in events:
                    activity.append({
                        "project_id": p["id"], "project_name": p["name"],
                        "task_workspace": str(child), "task_name": child.name,
                        "kind": e["kind"], "summary": _event_brief(e["payload_json"]),
                        "created_at": e["created_at"],
                    })

                for r in _ro_rows(
                    conn,
                    "SELECT u.role AS role, COUNT(*) AS calls,"
                    " COALESCE(SUM(u.actual),0) AS actual,"
                    " COALESCE(SUM(d.estimated_input),0) AS est_in,"
                    " COALESCE(SUM(d.estimated_output),0) AS est_out"
                    " FROM model_usage u LEFT JOIN model_usage_detail d ON d.id=u.id"
                    " GROUP BY u.role"):
                    bucket = _usage_bucket(usage, r["role"])
                    bucket["calls"] += r["calls"] or 0
                    bucket["actual"] += r["actual"] or 0
                    bucket["estimated_input"] += r["est_in"] or 0
                    bucket["estimated_output"] += r["est_out"] or 0
                cache_payloads = []
                for r in _ro_rows(
                        conn,
                        "SELECT payload_json FROM session_event WHERE kind='llm.cache'"
                        " ORDER BY seq DESC LIMIT ?", (_GLOBAL_CACHE_EVENT_LIMIT,)):
                    try:
                        cache_payloads.append(json.loads(r["payload_json"] or "{}"))
                    except (TypeError, ValueError):
                        continue
                # 旧事件的 miss 是"估算 - 命中"(估算偏高 54%) → 命中率被算低。
                # 只要有带 input_tokens 的新事件, 就只按新口径统计。
                fresh = [p for p in cache_payloads if p.get("input_tokens")]
                for payload in (fresh or cache_payloads):
                    bucket = _usage_bucket(usage, str(payload.get("role") or "unknown"))
                    bucket["cache_hit"] += int(payload.get("cache_hit") or 0)
                    bucket["cache_miss"] += int(payload.get("cache_miss") or 0)
            finally:
                conn.close()

    tasks.sort(key=lambda x: (x.get("last_activity") or "", x["name"]), reverse=True)
    findings.sort(key=lambda x: (x.get("created_at") or "", x["id"]), reverse=True)
    assets.sort(key=lambda x: (x.get("created_at") or "", x["node_id"]), reverse=True)
    activity.sort(key=lambda x: x.get("created_at") or "", reverse=True)

    if len(findings) > _GLOBAL_FINDING_LIMIT:
        truncated["findings"] = True
        findings = findings[:_GLOBAL_FINDING_LIMIT]
    if len(assets) > _GLOBAL_ASSET_LIMIT:
        truncated["assets"] = True
        assets = assets[:_GLOBAL_ASSET_LIMIT]
    if len(activity) > _GLOBAL_ACTIVITY_LIMIT:
        truncated["activity"] = True
        activity = activity[:_GLOBAL_ACTIVITY_LIMIT]

    usage_rows = sorted(usage.values(), key=lambda x: -(x["estimated_input"] + x["actual"]))
    for row in usage_rows:
        total_cache = row["cache_hit"] + row["cache_miss"]
        row["cache_hit_rate"] = round(row["cache_hit"] / total_cache, 4) if total_cache else 0.0

    confirmed_status = {"confirmed", "reproduced"}
    severity = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    confirmed = 0
    for f in findings:
        if f["status"] in confirmed_status:
            confirmed += 1
            severity[f["severity"] if f["severity"] in severity else "info"] += 1
    asset_kinds: dict[str, int] = {}
    for a in assets:
        asset_kinds[a["kind"]] = asset_kinds.get(a["kind"], 0) + 1

    token_totals = {
        "calls": sum(r["calls"] for r in usage_rows),
        "estimated_input": sum(r["estimated_input"] for r in usage_rows),
        "estimated_output": sum(r["estimated_output"] for r in usage_rows),
        "actual": sum(r["actual"] for r in usage_rows),
        "cache_hit": sum(r["cache_hit"] for r in usage_rows),
        "cache_miss": sum(r["cache_miss"] for r in usage_rows),
    }
    cache_total = token_totals["cache_hit"] + token_totals["cache_miss"]
    token_totals["cache_hit_rate"] = (
        round(token_totals["cache_hit"] / cache_total, 4) if cache_total else 0.0)

    return {
        "generated_at": time.time(),
        "projects": projects,
        "tasks": tasks,
        "findings": findings,
        "assets": assets,
        "activity": activity,
        "usage_by_role": usage_rows,
        "totals": {
            "projects": len(projects),
            "tasks": len(tasks),
            "active_tasks": sum(
                1 for t in tasks
                if t["task_counts"].get("claimed") or
                (t.get("analysis") or {}).get("state") == "running"),
            "traffic": sum(t["traffic"] for t in tasks),
            "assets": sum(t["assets"] for t in tasks),
            "asset_kinds": asset_kinds,
            "findings": {
                "confirmed": confirmed,
                "candidate": sum(1 for f in findings if f["status"] in {"candidate", "suspected"}),
                "severity": severity,
            },
            "tokens": token_totals,
        },
        "truncated": truncated,
    }


# ---- 安全: 任务归属 + 请求来源 ----
#
# 本管理面只绑 127.0.0.1, 但"本机端口"并不等于"只有本程序能访问": 恶意网页可以借
# 浏览器向 127.0.0.1:<port> 发跨站请求, 本机任意进程也能直连。因此:
#   1) 每个 /api/tasks/<path>/... 请求都必须证明该 path 属于本程序管理的任务;
#   2) 非 GET/HEAD 请求若是浏览器跨站发来的 (Origin/Referer 非本机) 直接拒绝。

# 本机来源白名单 (Origin/Referer 的 host 部分; IPv6 回环按 urlsplit 的结果归一)
_LOCAL_ORIGIN_HOSTS = {"127.0.0.1", "localhost", "::1"}

# 统一安全响应头。桌面 UI 完全同源 (index.html 只引 /style.css /app.js /
# workspace-tools.js, 无外部 CDN、无 eval/new Function), 所以 CSP 可以收到最小集。
# 其中 style-src 必须保留 'unsafe-inline': app.js 用 innerHTML 模板拼了大量
# style="..." 内联样式 (面板显隐/尺寸), 去掉后前端样式会散架 —— 这是放宽的唯一原因,
# 与脚本执行无关 (script-src 仍是严格的 'self')。
_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    ),
    "Referrer-Policy": "no-referrer",
}

# 本机 UI 资源 (index.html / app.js / style.css) 一律要求重新校验:
# FileResponse 默认只带 Last-Modified/ETag, 浏览器会做启发式强缓存 —— 前端改了但刷新
# 看不到效果 (本次就踩到: 新加的流程播报气泡不出现)。no-cache = 允许缓存但必须回源校验,
# 未改动时仍是 304, 不影响性能。
_UI_CACHE_HEADERS = {"Cache-Control": "no-cache"}


def _is_local_origin(value: str) -> bool:
    """Origin/Referer 头的值是否指向本机 (127.0.0.1 / localhost / ::1)。"""
    try:
        host = urlsplit(value).hostname
    except ValueError:
        return False
    return bool(host) and host.lower() in _LOCAL_ORIGIN_HOSTS


def _owned_task_ws(ws: Path) -> Path | None:
    """任务归属校验: 这个 workspace 目录是不是本程序管理的合法任务?

    判定规则 (两个条件都必须满足, 绝不退化成"有状态库就放行"):

    1. `ws` 目录里存在 `pentest-state.sqlite` (原行为: 没有就不是任务); 且
    2. 满足下面任一归属证据:
       a. `ws.resolve()` 落在某个**已注册项目目录**之下 (含项目目录本身)。
          `_load_registry()` 的 path 经 `load_stored_path()` 还原后同样 resolve();
          比较用 `is_relative_to`, Windows 上 `resolve()` 会展开短路径 (8.3) 并规范化
          大小写, `PureWindowsPath` 本身也按大小写不敏感比较 —— 两者叠加足以兜住
          大小写/短路径差异。
       b. 兼容路径: `ws` 自身带 `.rangers-task.json` 侧文件 —— 这是任务创建处理器
          (`task_types.write_task_meta`) 写在 workspace 里的归属标记, 让"本程序创建过、
          但项目暂未注册"的任务 (测试隔离目录 / 手工搬运 / 迁移中的 workspace) 仍可用。

    合法 → 返回原样传入的 `ws` (不改成 resolve() 后的路径, 保证 STATE.sessions /
    STATE.runs 等以 str(ws) 为 key 的缓存与前端传回的字符串一致); 否则返回 None。
    """
    if not (ws / DB_NAME).is_file():
        return None
    try:
        resolved = Path(ws).resolve()
    except OSError:                     # 路径无法解析 (非法盘符/超长等) → 不是本程序的任务
        return None
    if (Path(ws) / TASK_META_FILE).is_file():
        return ws
    try:
        reg = _load_registry()
    except Exception:
        return None
    for p in reg.get("projects", []):
        try:
            project = load_stored_path(p["path"]).resolve()
        except (KeyError, OSError, TypeError):
            continue
        if resolved.is_relative_to(project):        # 含项目目录本身 (与项目目录相同也放行)
            return ws
    return None


# ---- app state ----

class DesktopState:
    def __init__(self):
        from rangers.llm.provider_store import augment_providers
        from rangers.core.mcp_store import merge_into
        self.cfg: RangersConfig = merge_into(augment_providers(load_config()))
        self._cfg_stamp = self._config_stamp()
        self._store_stamp = self._provider_store_stamp()
        self.runs: dict[str, dict] = {}       # task workspace -> run info
        self.sessions: dict[str, ChatSession] = {}  # task workspace -> chat
        self.collab: dict[str, object] = {}   # task workspace -> CollaborativeRunner
        self.browser_install: dict = {
            "running": False, "done": False, "ok": None, "log": []}
        self._lock = threading.Lock()

    @staticmethod
    def _provider_store_stamp():
        """全局厂商库指纹: 增删厂商后立即重建配置, 不必重启 (删掉的厂商不会留在内存里)。"""
        try:
            from rangers.llm.provider_store import STORE_PATH
            st = STORE_PATH.stat()
            return (str(STORE_PATH), st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    @staticmethod
    def _config_stamp():
        p = find_config_file()
        if p is None:
            return None
        try:
            return (str(p), p.stat().st_mtime)
        except OSError:
            return None

    def current_cfg(self) -> RangersConfig:
        """配置热重载: rangers.toml 变更后自动生效, 无需重启应用。

        已缓存的 chat 会话同步换 cfg 并丢弃旧 agent (对话历史保留在
        self.messages, 不受影响); 运行中的 agent 持有旧引用继续跑完,
        下一条消息即用新 key/模型。
        """
        from rangers.llm.provider_store import augment_providers
        stamp = self._config_stamp()
        store_stamp = self._provider_store_stamp()
        if store_stamp != self._store_stamp:
            # 厂商库变了 (新增/删除/改协议) → 从磁盘重建, 删除的厂商不会残留在内存
            self._store_stamp = store_stamp
            try:
                fresh = load_config()
            except Exception:
                fresh = None
            if fresh is not None:
                from rangers.core.mcp_store import merge_into
                self.cfg = merge_into(augment_providers(fresh))
                self._cfg_stamp = self._config_stamp()
                self._sync_sessions()
                return self.cfg
        if stamp != self._cfg_stamp:
            try:
                fresh = load_config()
            except Exception:
                return self.cfg  # 新配置解析失败, 沿用旧配置
            from rangers.core.mcp_store import merge_into
            self.cfg = merge_into(augment_providers(fresh))
            self._cfg_stamp = self._config_stamp()
            self._sync_sessions()
            return self.cfg
        # 全局自定义厂商增删后同样即时生效 (rangers.toml 未变)
        augmented = augment_providers(self.cfg)
        if augmented is not self.cfg:
            self.cfg = augmented
            self._sync_sessions()
        return self.cfg

    def reload_cfg(self) -> RangersConfig:
        """强制重新读 rangers.toml 再合并自定义厂商 (恢复/删除内置厂商后用)。"""
        self._cfg_stamp = None
        return self.current_cfg()

    def _sync_sessions(self) -> None:
        fresh = self.cfg
        for s in self.sessions.values():
            s.cfg = fresh
            s._agent = None

    def session_for(self, ws: Path) -> ChatSession:
        key = str(ws)
        with self._lock:
            if key not in self.sessions:
                repo = StateRepo(ws / DB_NAME)
                self.sessions[key] = ChatSession(repo, ws, self.current_cfg(), workflow=True)
            return self.sessions[key]

    def collab_for(self, ws):
        """任务工作区的协作运行器 (懒加载, 复用同一个队列/线程池)。"""
        key = str(ws)
        with self._lock:
            if key not in self.collab:
                from rangers.core.collab import CollaborativeRunner
                self.collab[key] = CollaborativeRunner(
                    StateRepo(ws / DB_NAME), ws, self.current_cfg(),
                    decision_planner=True)
            return self.collab[key]

    def reload_mcp(self):
        """MCP 存储变更后强制重新合并配置 (不依赖 rangers.toml mtime)。"""
        self._cfg_stamp = None
        return self.current_cfg()

    def invalidate_sessions(self) -> None:
        """注册表变更后清掉已缓存 Agent 图, 下一次对话重新读取提示词/工具/Skill/MCP。"""
        with self._lock:
            sessions = list(self.sessions.values())
        for session in sessions:
            try:
                session.invalidate_agent()
            except Exception:
                pass


STATE = DesktopState()


# ---- models ----

class TempProjectIn(BaseModel):
    name: str = "临时项目"


class DiskProjectIn(BaseModel):
    name: str
    path: str = ""          # 留空 = 用默认目录 (<默认根>/<项目名>)


class OpenProjectIn(BaseModel):
    path: str = ""          # 留空 = 用默认目录


class DialogIn(BaseModel):
    initial: str = ""


class MissionIn(BaseModel):
    """任务模式委托书 (目标/范围/禁止项/预算/交付物)。"""

    objective: str
    target: str = ""
    forbidden: list[str] = []
    credentials: str = ""
    budget_hours: float = 0
    deliverable: str = ""


class ScopeImportIn(BaseModel):
    """把小程序里发现的 API 域名纳入测试范围 (授权动作, 由用户点按钮触发)。"""

    hosts: list[str] = []
    note: str = "miniapp api host"


class RawImportIn(BaseModel):
    """粘贴一条原始 HTTP 请求: 入库 + 把 Host 纳入授权范围。"""

    text: str
    scheme: str = "https"


class CommandRuleIn(BaseModel):
    """命令拦截规则 (设置页可增删/启停)。"""

    id: str | None = None
    name: str
    pattern: str
    priority: int = 80
    note: str = ""
    enabled: bool = True


class ReconQueryIn(BaseModel):
    """测绘面板的查询参数 (顶部开关一一对应)。"""

    target: str = ""
    depth: int = 1
    holding_subsidiary: bool = False     # 展开控股子公司/分支 (depth=1)
    port_scan: bool = False              # 端口探测 (主动, 默认关)
    web_index: bool = True               # Web 指数 (爱站 SEO 指标)
    use_proxy: bool = False              # 走 [proxy] outbound
    resume: bool = False


class SourceCookieIn(BaseModel):
    name: str
    cookie: str = ""


class TaskIn(BaseModel):
    type_id: str
    form: dict[str, str] = {}


class RunIn(BaseModel):
    grant_p2: bool = True
    seed_browser: bool = False  # 前端「▶ 开始执行」置 true: 强制先开真窗口浏览器再走查


class ChatIn(BaseModel):
    message: str
    workflow: bool | None = None


class ModeIn(BaseModel):
    workflow: bool


class PermissionIn(BaseModel):
    mode: str


class ScriptNoteIn(BaseModel):
    note: str = ""


class ProviderIn(BaseModel):
    name: str
    url: str
    api_key: str
    wire_api: str = "chat"          # chat=Chat Completions; responses=OpenAI Responses API
    reasoning_effort: str = ""      # 仅 responses: low/medium/high/xhigh


class LLMKeyIn(BaseModel):
    """给内置厂商填/更新 key (name 留空 = 默认厂商)。"""
    api_key: str
    name: str = ""


class KnowledgePackIn(BaseModel):
    enabled: bool = True


class AgentKnowledgeIn(BaseModel):
    packs: list[str] = []
    required: bool = False


class DiagnosticsIn(BaseModel):
    full: bool = False


class SkipIn(BaseModel):
    reason: str


class SkipDecisionIn(BaseModel):
    allow: bool = True


class ChatParamsIn(BaseModel):
    reasoning_effort: str | None = None
    max_output_tokens: int | None = None
    context_window: int | None = None


class DiscoverIn(BaseModel):
    url: str
    api_key: str
    name: str = ""
    wire_api: str = "chat"
    reasoning_effort: str = ""
    name: str | None = None  # 给出名字则发现后自动保存该厂商


class HttpSendIn(BaseModel):
    raw: str
    purpose: str = "domain testing"


class CaptureProxyIn(BaseModel):
    port: int = 8081


class BrowserOpenIn(BaseModel):
    headed: bool | None = None


class RepeaterTabsIn(BaseModel):
    tabs: list[dict] = []


class BrowserNavigateIn(BaseModel):
    url: str


class BrowserActionIn(BaseModel):
    kind: str
    x: float | None = None
    y: float | None = None
    index: int | None = None
    text: str = ""
    key: str = ""
    dx: float = 0
    dy: float = 0
    delay: int = 8


class BrowserSessionIn(BaseModel):
    session: str
    identity: str = ""


class BrowserUiIn(BaseModel):
    headed: bool


class ToolFlagsIn(BaseModel):
    flags: dict[str, bool] = {}


class ModelIn(BaseModel):
    spec: str


class AgentIn(BaseModel):
    id: str | None = None
    name: str
    description: str = ""
    prompt: str = ""
    model: str = ""
    tool_groups: list[str] = []
    max_steps: int = 0
    enabled: bool = True
    agent_type: str = "chat"
    role: str = ""
    allowed_tools: list[str] = []
    denied_tools: list[str] = []
    skills: list[str] = []
    mcp_servers: list[str] = []
    timeout_seconds: int = 0
    budget_tokens: int = 0
    max_concurrency: int = 1


class AgentCloneIn(BaseModel):
    id: str | None = None
    name: str | None = None


class AgentPickIn(BaseModel):
    agent_id: str


class CollabIn(BaseModel):
    workers: int = 2
    decision_planner: bool = True
    planner_agent: str = ""


class PipelineStageIn(BaseModel):
    key: str
    label: str
    after: str | None = None
    before: str | None = None


class PipelineAssignIn(BaseModel):
    stage: str
    agent_id: str
    title: str | None = None


class IntentIn(BaseModel):
    kind: str = "role"
    summary: str
    detail: str = ""
    scope: dict = {}
    priority: int = 50
    task_id: str | None = None
    parent_id: str | None = None
    agent_id: str = ""


class TriggerIn(BaseModel):
    agent_id: str
    event_kind: str
    template: str = ""
    filter: dict = {}
    policy: str = "queue"
    enabled: bool = True


class TriggerFireIn(BaseModel):
    event_kind: str
    payload: dict = {}


class SkillIn(BaseModel):
    id: str
    content: str


class SkillImportIn(BaseModel):
    path: str


class McpIn(BaseModel):
    name: str
    enabled: bool = True
    command: str = ""
    url: str = ""
    bearer_token_env: str = ""
    bearer_token_file: str = ""
    allow_tools: list[str] = []
    deny_tools: list[str] = []
    timeout: float = 60.0
    max_concurrency: int = 4
    failure_threshold: int = 3
    cooldown_seconds: float = 30.0


class CustomToolIn(BaseModel):
    id: str | None = None
    name: str
    description: str = ""
    type: str = "http"
    method: str = "GET"
    url: str = ""
    headers: dict[str, str] = {}
    body: str = ""
    command: str = ""
    code: str = ""
    args: list[dict] = []
    agents: list[str] = []
    timeout_seconds: int = 30
    enabled: bool = True


class CustomToolRunIn(BaseModel):
    args: dict = {}


class GrantIn(BaseModel):
    risk: str = "P2"
    purpose: str = "domain testing"
    uses: int = 5


def _tool_timings(repo: StateRepo, *, limit: int = 4000) -> dict[str, dict]:
    """execution_id → {started, finished, duration_ms}。

    优先用 tool.started/finished 事件里的 epoch 秒 (`ts`, 毫秒级精度);
    老数据回退到 event.created_at (ISO, 秒级)。
    """
    timings: dict[str, dict] = {}
    for ev in repo.db.execute(
            "SELECT kind,payload_json,created_at FROM event"
            " WHERE kind IN ('tool.started','tool.finished') ORDER BY id DESC LIMIT ?", (limit,)):
        try:
            payload = json.loads(ev["payload_json"] or "{}")
        except (TypeError, ValueError):
            continue
        eid = payload.get("execution_id")
        if not eid:
            continue
        slot = timings.setdefault(eid, {})
        ts = payload.get("ts")
        if not isinstance(ts, (int, float)):
            try:
                from datetime import datetime
                ts = datetime.fromisoformat(ev["created_at"]).timestamp()
            except (TypeError, ValueError):
                ts = None
        slot["started" if ev["kind"] == "tool.started" else "finished"] = ts
    for slot in timings.values():
        started, finished = slot.get("started"), slot.get("finished")
        slot["duration_ms"] = (int((finished - started) * 1000)
                               if started is not None and finished is not None else None)
    return timings


def create_desktop_app() -> FastAPI:
    _apply_path_config()
    app = FastAPI(title="rangers desktop", docs_url=None, redoc_url=None)

    # ---- 全局安全中间件 ----
    # 1) 所有响应补安全头 (_SECURITY_HEADERS);
    # 2) 非 GET/HEAD (写操作) 校验来源: 浏览器跨站页面带的 Origin/Referer 若不是本机
    #    → 403。没有 Origin/Referer 的请求 (curl、本机脚本、TestClient、桌面 WebView 的
    #    同源请求在极端情况下也不带) 必须放行, 否则会打断 CLI/自动化。
    #    这里不做一次性 token: 那会牵动前端所有 fetch, 风险大于收益。
    @app.middleware("http")
    async def _security_middleware(request: Request, call_next):
        if request.method not in ("GET", "HEAD"):
            source = request.headers.get("origin") or request.headers.get("referer")
            if source and not _is_local_origin(source):
                return JSONResponse(
                    {"detail": "拒绝非本机来源的写操作 (Origin/Referer 校验)"},
                    status_code=403,
                )
        response = await call_next(request)
        for name, value in _SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        return response

    # ---- 任务类型 (可插拔注册表) ----

    @app.get("/api/task-types")
    def task_types() -> list[dict]:
        return [spec_to_dict(s) for s in list_task_types()]

    # ---- Agent 注册表 ----

    def _check_agent_model(spec: str) -> None:
        name = (spec or "").strip().partition(":")[0]
        if name and name not in STATE.current_cfg().llm.providers:
            raise HTTPException(400, f"未知 provider: {name} (先到设置里配置厂商)")

    @app.get("/api/agents")
    def agents_list() -> dict:
        from rangers.core.agents import list_agents, tool_groups_meta
        from rangers.llm.factory import list_model_options
        return {"agents": list_agents(), "tool_groups": tool_groups_meta(),
                "models": list_model_options(STATE.current_cfg())}

    @app.post("/api/agents")
    def agents_create(body: AgentIn) -> dict:
        from rangers.core.agents import get_agent, save_agent
        if body.id and get_agent(body.id.strip().lower()) is not None:
            raise HTTPException(400, f"Agent id 已存在: {body.id}")
        _check_agent_model(body.model)
        try:
            row = save_agent(body.model_dump())
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        STATE.invalidate_sessions()
        return row

    @app.put("/api/agents/{agent_id}")
    def agents_update(agent_id: str, body: AgentIn) -> dict:
        from rangers.core.agents import get_agent, save_agent
        current = get_agent(agent_id)
        if current is None:
            raise HTTPException(404, "Agent 不存在")
        if current.get("builtin"):
            raise HTTPException(400, "内置 Agent 只读, 请先克隆")
        _check_agent_model(body.model)
        payload = body.model_dump()
        payload["id"] = agent_id
        try:
            row = save_agent(payload)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        STATE.invalidate_sessions()
        return row

    @app.delete("/api/agents/{agent_id}")
    def agents_delete(agent_id: str) -> dict:
        from rangers.core.agents import delete_agent, get_agent
        current = get_agent(agent_id)
        if current is None:
            raise HTTPException(404, "Agent 不存在")
        if current.get("builtin"):
            raise HTTPException(400, "内置 Agent 不可删除")
        ok = delete_agent(agent_id)
        STATE.invalidate_sessions()
        return {"ok": ok}

    @app.post("/api/agents/{agent_id}/knowledge")
    def agents_knowledge(agent_id: str, body: AgentKnowledgeIn) -> dict:
        """给 Agent(含内置流程角色)挂知识包 —— 编辑界面勾选, 保存即生效。"""
        from rangers.core.agents import set_agent_knowledge
        try:
            result = set_agent_knowledge(agent_id, body.packs, required=body.required)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        STATE.invalidate_sessions()
        return result

    @app.post("/api/agents/{agent_id}/clone")
    def agents_clone(agent_id: str, body: AgentCloneIn) -> dict:
        from rangers.core.agents import clone_agent
        try:
            row = clone_agent(agent_id, new_id=body.id, name=body.name)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        STATE.invalidate_sessions()
        return row

    # ---- Skill 库 ----

    @app.get("/api/skills")
    def skills_list() -> list[dict]:
        from rangers.core import skills
        return [{k: v for k, v in item.items() if k not in ("body", "raw")}
                for item in skills.list_skills()]

    @app.get("/api/skills/{skill_id}")
    def skills_get(skill_id: str) -> dict:
        from rangers.core import skills
        item = skills.get_skill(skill_id)
        if item is None:
            raise HTTPException(404, "Skill 不存在")
        return item

    @app.post("/api/skills")
    def skills_save(body: SkillIn) -> dict:
        from rangers.core import skills
        try:
            item = skills.save_skill(body.id, body.content)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        STATE.invalidate_sessions()
        return {k: v for k, v in item.items() if k not in ("body", "raw")}

    @app.delete("/api/skills/{skill_id}")
    def skills_delete(skill_id: str) -> dict:
        from rangers.core import skills
        if not skills.delete_skill(skill_id):
            raise HTTPException(404, "Skill 不存在")
        STATE.invalidate_sessions()
        return {"ok": True}

    @app.post("/api/skills/import")
    def skills_import(body: SkillImportIn) -> dict:
        from rangers.core import skills
        try:
            item = skills.import_path(body.path)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        STATE.invalidate_sessions()
        return {k: v for k, v in item.items() if k not in ("body", "raw")}

    # ---- MCP 管理 ----

    @app.get("/api/mcp")
    def mcp_list() -> dict:
        from rangers.core.mcp_store import stored_names, store_path
        stored = stored_names()
        servers = []
        for server in STATE.current_cfg().mcp_servers:
            item = server.model_dump()
            item["source"] = "store" if server.name in stored else "config"
            servers.append(item)
        return {"servers": servers, "store_path": str(store_path())}

    @app.post("/api/mcp")
    def mcp_save(body: McpIn) -> dict:
        from rangers.core import mcp_store
        try:
            row = mcp_store.save(body.model_dump())
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        STATE.reload_mcp()
        STATE.invalidate_sessions()
        return {**row, "source": "store"}

    @app.put("/api/mcp/{name}")
    def mcp_update(name: str, body: McpIn) -> dict:
        from rangers.core import mcp_store
        payload = body.model_dump()
        payload["name"] = name
        try:
            row = mcp_store.save(payload)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        STATE.reload_mcp()
        STATE.invalidate_sessions()
        return {**row, "source": "store"}

    @app.delete("/api/mcp/{name}")
    def mcp_delete(name: str) -> dict:
        from rangers.core import mcp_store
        if not mcp_store.delete(name):
            raise HTTPException(400, "该 MCP 来自 rangers.toml, 只读; 请在配置文件里删除")
        STATE.reload_mcp()
        STATE.invalidate_sessions()
        return {"ok": True}

    @app.post("/api/mcp/{name}/test")
    def mcp_test(name: str) -> dict:
        """真连一次, 回"服务器给了多少工具 / 实际放开多少 / 被谁挡掉"。

        以前这里只看配置格式 (`hint=配置有效, 工具列表在 Agent 构建时刷新`),
        所以 allow_tools 把工具挡光了, 界面上也看不出来 —— agent 那边自然"没工具"。
        """
        cfg = STATE.current_cfg()
        server = next((s for s in cfg.mcp_servers if s.name == name), None)
        if server is None:
            raise HTTPException(404, "MCP 不存在")
        transport = "stdio" if server.command else "http"
        info = {"ok": True, "name": name, "transport": transport, "enabled": server.enabled,
                "listed": 0, "exposed": 0, "filtered": 0, "tools": [], "error": "",
                "hint": "配置有效但当前已禁用"}
        if not server.enabled:
            return info
        fed = None
        try:
            from rangers.tools.mcp_federation import McpFederation, _tool_allowed
            only = cfg.model_copy(deep=True)
            only.mcp_servers = [server]
            if server.timeout > 20:
                only.mcp_servers[0].timeout = 20      # 设置页别让人干等 60 秒
            fed = McpFederation(only)
            tools = fed.tools(force=True)
            names = sorted(q.split("::", 1)[1] for q in tools if q.startswith(f"{name}::"))
            exposed = [n for n in names
                       if _tool_allowed(name, n, server.allow_tools, server.deny_tools)]
            hidden = [n for n in names if n not in exposed]
            info.update(listed=len(names), exposed=len(exposed), filtered=len(hidden),
                        tools=[{"name": n, "exposed": n not in hidden} for n in names],
                        hint=(f"{len(names)} 个工具，放开 {len(exposed)} 个"
                              + (f"；{len(hidden)} 个被 allow_tools/deny_tools 过滤: "
                                 + ", ".join(hidden[:6])
                                 + ("…" if len(hidden) > 6 else "")
                                 if hidden else "")))
        except Exception as exc:
            info["ok"] = False
            info["error"] = f"{type(exc).__name__}: {exc}"[:300]
            info["hint"] = "连接失败: " + info["error"]
        finally:
            if fed is not None:
                try:
                    fed.close()
                except Exception:
                    pass
        return info

    # ---- 自定义工具 (HTTP / shell / script) ----

    @app.get("/api/custom-tools")
    def custom_tools_list() -> dict:
        from rangers.core import custom_tools
        return {
            "tools": custom_tools.list_tools(),
            "types": [{"key": key, "label": custom_tools.TYPE_LABELS[key],
                       "group": custom_tools.TYPE_GROUPS[key]}
                      for key in custom_tools.TYPES],
            "store_path": str(custom_tools.store_path()),
        }

    @app.get("/api/custom-tools/{tool_id}")
    def custom_tools_get(tool_id: str) -> dict:
        from rangers.core import custom_tools
        spec = custom_tools.get_tool(tool_id)
        if spec is None:
            raise HTTPException(404, "自定义工具不存在")
        return spec

    @app.post("/api/custom-tools")
    def custom_tools_create(body: CustomToolIn) -> dict:
        from rangers.core import custom_tools
        payload = body.model_dump()
        if not payload.get("id"):
            payload["id"] = f"tool-{int(time.time())}"
        if custom_tools.get_tool(payload["id"]) is not None:
            raise HTTPException(400, f"工具 id 已存在: {payload['id']}")
        try:
            row = custom_tools.save_tool(payload)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        STATE.invalidate_sessions()
        return row

    @app.put("/api/custom-tools/{tool_id}")
    def custom_tools_update(tool_id: str, body: CustomToolIn) -> dict:
        from rangers.core import custom_tools
        if custom_tools.get_tool(tool_id) is None:
            raise HTTPException(404, "自定义工具不存在")
        payload = body.model_dump()
        payload["id"] = tool_id
        try:
            row = custom_tools.save_tool(payload)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        STATE.invalidate_sessions()
        return row

    @app.delete("/api/custom-tools/{tool_id}")
    def custom_tools_delete(tool_id: str) -> dict:
        from rangers.core import custom_tools
        if not custom_tools.delete_tool(tool_id):
            raise HTTPException(404, "自定义工具不存在")
        STATE.invalidate_sessions()
        return {"ok": True}

    @app.post("/api/tasks/{task:path}/custom-tools/{tool_id}/run")
    def custom_tool_run(task: str, tool_id: str, body: CustomToolRunIn) -> dict:
        """在工作区里试运行一个自定义工具 (与 Agent 调用同一条执行链)。"""
        from rangers.agent_chat.custom_tools import execute
        from rangers.core import custom_tools
        ws = _ws_from(task)
        spec = custom_tools.get_tool(tool_id)
        if spec is None:
            raise HTTPException(404, "自定义工具不存在")
        repo = StateRepo(ws / DB_NAME)
        try:
            return execute(spec, repo, ws, STATE.current_cfg(), body.args,
                           source="desktop test")
        finally:
            repo.close()

    @app.get("/api/global/overview")
    def global_overview() -> dict:
        """跨项目/跨任务的全局总览 (仪表盘 + 发现/资产/活动流 + Token)。"""
        return _global_overview()

    # ---- 项目 ----

    @app.get("/api/projects")
    def projects() -> list[dict]:
        reg = _load_registry()
        out = []
        for p in reg["projects"]:
            project_dir = load_stored_path(p["path"])
            tasks = _scan_tasks(project_dir)
            out.append({
                "id": p["id"], "name": p["name"], "path": str(project_dir),
                "kind": p["kind"], "last_opened": p.get("last_opened"),
                "tasks": tasks,
            })
        out.sort(key=lambda x: x.get("last_opened") or 0, reverse=True)
        return out

    @app.post("/api/projects/temp")
    def create_temp(body: TempProjectIn) -> dict:
        TEMP_ROOT.mkdir(parents=True, exist_ok=True)
        pid = _new_project_id()
        path = TEMP_ROOT / f"{pid}"
        path.mkdir(parents=True, exist_ok=True)
        reg = _load_registry()
        reg["projects"].append({
            "id": pid, "name": body.name.strip() or "临时项目",
            "path": store_path(path), "kind": "temp", "created": time.time(),
            "last_opened": time.time(),
        })
        _save_registry(reg)
        return {"ok": True, "id": pid, "path": str(path)}

    @app.post("/api/projects/disk")
    def create_disk(body: DiskProjectIn) -> dict:
        name = body.name.strip()
        if not name:
            raise HTTPException(400, "项目名称不能为空")
        raw = (body.path or "").strip()
        if raw:
            path = Path(raw).expanduser()
            if not path.is_absolute():
                raise HTTPException(400, "请提供绝对路径")
        else:
            path = default_project_dir(name)      # 没选目录 → 默认目录下按项目名建
        path.mkdir(parents=True, exist_ok=True)
        pid = _new_project_id()
        reg = _load_registry()
        reg["projects"].append({
            "id": pid, "name": name, "path": store_path(path), "kind": "disk",
            "created": time.time(), "last_opened": time.time(),
        })
        _save_registry(reg)
        return {"ok": True, "id": pid, "path": str(path), "default_used": not raw}

    @app.post("/api/projects/open")
    def open_project(body: OpenProjectIn) -> dict:
        raw = (body.path or "").strip()
        if raw:
            path = Path(raw).expanduser()
            if not path.is_absolute():
                raise HTTPException(400, "请提供绝对路径")
            if not path.is_dir():
                raise HTTPException(400, f"目录不存在: {path}")
        else:
            path = default_project_dir()          # 没选目录 → 默认目录
            path.mkdir(parents=True, exist_ok=True)
        reg = _load_registry()
        for p in reg["projects"]:
            existing = load_stored_path(p["path"])
            if existing == path.resolve() or existing == path:
                p["last_opened"] = time.time()
                _save_registry(reg)
                return {"ok": True, "id": p["id"]}
        pid = _new_project_id()
        reg["projects"].append({
            "id": pid, "name": path.name, "path": store_path(path), "kind": "external",
            "created": time.time(), "last_opened": time.time(),
        })
        _save_registry(reg)
        return {"ok": True, "id": pid}

    @app.delete("/api/projects/{pid}")
    def remove_project(pid: str, delete_files: bool = False) -> dict:
        reg = _load_registry()
        target = next((p for p in reg["projects"] if p["id"] == pid), None)
        if target is None:
            raise HTTPException(404, "项目不存在")
        reg["projects"] = [p for p in reg["projects"] if p["id"] != pid]
        _save_registry(reg)
        deleted = False
        if delete_files and target["kind"] == "temp":
            import shutil

            shutil.rmtree(load_stored_path(target["path"]), ignore_errors=True)
            deleted = True
        return {"ok": True, "files_deleted": deleted}

    # ---- 原生目录选择 (创建/打开项目不再手输路径) ----

    @app.get("/api/dialog/directory")
    def dialog_directory_info() -> dict:
        """目录选择能力 + 默认目录 (前端据此渲染提示文案)。"""
        caps = native.capabilities()
        return {**caps, "default_dir": str(default_project_dir())}

    @app.post("/api/dialog/directory")
    def dialog_pick_directory(body: DialogIn) -> dict:
        """弹出系统目录选择框。取消 → ok=false/cancelled=true (调用方回落到默认目录)。"""
        result = native.pick_directory(body.initial or str(default_project_dir()))
        payload = result.to_dict()
        if payload["path"]:
            payload["path"] = str(Path(payload["path"]))   # tkinter 返回正斜杠, 统一成系统原生
        return {**payload, "default_dir": str(default_project_dir())}

    # ---- 任务 (项目内 workspace) ----

    @app.get("/api/projects/{pid}/tasks")
    def project_tasks(pid: str) -> list[dict]:
        reg = _load_registry()
        p = next((x for x in reg["projects"] if x["id"] == pid), None)
        if p is None:
            raise HTTPException(404, "项目不存在")
        return _scan_tasks(load_stored_path(p["path"]))

    @app.post("/api/projects/{pid}/tasks")
    def create_task(pid: str, body: TaskIn) -> dict:
        reg = _load_registry()
        p = next((x for x in reg["projects"] if x["id"] == pid), None)
        if p is None:
            raise HTTPException(404, "项目不存在")
        spec = get_task_type(body.type_id)
        if spec is None:
            raise HTTPException(400, f"未知任务类型: {body.type_id}")
        if not spec.available:
            raise HTTPException(400, f"'{spec.title}' 为二期模块, 尚未开放")
        from rangers.desktop.task_types import _HANDLERS

        handler = _HANDLERS.get(body.type_id)
        if handler is None:
            raise HTTPException(500, f"'{spec.title}' 未注册创建处理器")
        try:
            result = handler(load_stored_path(p["path"]), body.form)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        # handler 会返回一个仍打开的 StateRepo (方便 miniapp 等扩展处理器使用);
        # 这里用完必须关闭, 否则连接泄漏 → Windows 下目录被锁, 任务无法删除
        leaked = result.pop("repo", None)
        if leaked is not None:
            try:
                leaked.close()
            except Exception:
                pass
        # 耗时分析 (测绘/解包) 放后台线程: 创建请求立刻返回, 进度写进 workspace
        deferred = result.pop("deferred", None)
        analyzing = False
        if deferred:
            analyzing = start_analysis(Path(result["ws"]), deferred["label"], deferred["work"],
                descriptor={"type_id": body.type_id, "form": {**body.form, "name": result["name"]}},
                max_workers=STATE.current_cfg().runtime.max_background_jobs)
        p["last_opened"] = time.time()
        _save_registry(reg)
        return {"ok": True, "name": result["name"], "workspace": str(result["ws"]),
                "target": result["target"], "default_mode": spec.default_mode,
                "analyzing": analyzing, "async_create": bool(spec.async_create)}

    # ---- 可插拔流水线: 阶段 / 阶段上的 Agent ----
    # 注意: 这些 DELETE 路由必须先于通用的 DELETE /api/tasks/{task:path} 注册,
    # 否则贪婪的 {task:path} 会先吃掉 /pipeline/... 导致 404。

    @app.get("/api/tasks/{task:path}/pipeline")
    def task_pipeline(task: str) -> dict:
        from rangers.core import pipeline
        ws = _ws_from(task)
        repo = StateRepo(ws / DB_NAME)
        try:
            return pipeline.pipeline_view(repo)
        finally:
            repo.close()

    @app.post("/api/tasks/{task:path}/diagnostics")
    def task_diagnostics(task: str, body: DiagnosticsIn) -> dict:
        """导出诊断包: full=false 只出摘要, true 附带日志/DB (界面需二次确认)。"""
        from rangers.core.diagnostics import export
        ws = _ws_from(task)
        result = export(ws, full=body.full)
        result.pop("report", None)      # 报告已写进 zip, 不回传大对象
        return result

    @app.get("/api/tasks/{task:path}/tasks")
    def task_tasks(task: str) -> dict:
        from rangers.core import dag
        ws = _ws_from(task)
        repo = StateRepo(ws / DB_NAME)
        try:
            return {"tasks": [dict(t) for t in repo.list_tasks()],
                    "current": dag.current_stage(repo)}
        finally:
            repo.close()

    @app.post("/api/tasks/{task:path}/tasks/{task_id}/skip")
    def task_skip(task: str, task_id: str, body: SkipIn) -> dict:
        """用户主动跳过任务 (豁免审计): 置 skipped 并留痕。"""
        from rangers.core import waivers
        ws = _ws_from(task)
        repo = StateRepo(ws / DB_NAME)
        try:
            result = waivers.skip_task(repo, task_id, body.reason, actor="user")
        finally:
            repo.close()
        if not result.get("ok"):
            raise HTTPException(400, result.get("error", "跳过失败"))
        STATE.invalidate_sessions()      # 任务状态变了, 重建 agent 的提示词/车道
        return result

    @app.get("/api/tasks/{task:path}/skip-requests")
    def skip_requests(task: str) -> dict:
        from rangers.core import waivers
        ws = _ws_from(task)
        repo = StateRepo(ws / DB_NAME)
        try:
            return {"requests": waivers.pending_requests(repo)}
        finally:
            repo.close()

    @app.post("/api/tasks/{task:path}/skip-requests/{request_id}/decide")
    def skip_decide(task: str, request_id: str, body: SkipDecisionIn) -> dict:
        from rangers.core import waivers
        ws = _ws_from(task)
        repo = StateRepo(ws / DB_NAME)
        try:
            result = waivers.decide_skip(repo, request_id, bool(body.allow), actor="user")
        finally:
            repo.close()
        if not result.get("ok"):
            raise HTTPException(400, result.get("error", "处理失败"))
        STATE.invalidate_sessions()
        return result

    @app.get("/api/tasks/{task:path}/waiver-requests")
    def waiver_requests(task: str) -> dict:
        from rangers.core import waivers
        ws = _ws_from(task)
        repo = StateRepo(ws / DB_NAME)
        try:
            return {"requests": waivers.pending_waivers(repo)}
        finally:
            repo.close()

    @app.post("/api/tasks/{task:path}/waiver-requests/{request_id}/decide")
    def waiver_decide(task: str, request_id: str, body: SkipDecisionIn) -> dict:
        """用户批准/拒绝"批量免测申请" —— 只有这里能让一批计划项变成 waived。"""
        from rangers.core import waivers
        ws = _ws_from(task)
        repo = StateRepo(ws / DB_NAME)
        try:
            result = waivers.decide_waiver(repo, request_id, bool(body.allow), actor="user")
        finally:
            repo.close()
        if not result.get("ok"):
            raise HTTPException(400, result.get("error", "处理失败"))
        STATE.invalidate_sessions()      # 计划项/任务状态变了, 重建 agent 的提示词/车道
        return result

    @app.post("/api/tasks/{task:path}/pipeline/stages")
    def task_pipeline_add_stage(task: str, body: PipelineStageIn) -> dict:
        from rangers.core import pipeline
        ws = _ws_from(task)
        repo = StateRepo(ws / DB_NAME)
        try:
            return pipeline.add_stage(repo, body.key, body.label,
                                      after=body.after, before=body.before)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        finally:
            repo.close()

    @app.delete("/api/tasks/{task:path}/pipeline/stages")
    def task_pipeline_delete_stage(task: str, key: str) -> dict:
        from rangers.core import pipeline
        ws = _ws_from(task)
        repo = StateRepo(ws / DB_NAME)
        try:
            if not pipeline.delete_stage(repo, key):
                raise HTTPException(404, "阶段不存在")
            return {"ok": True}
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        finally:
            repo.close()

    @app.post("/api/tasks/{task:path}/pipeline/assignments")
    def task_pipeline_assign(task: str, body: PipelineAssignIn) -> dict:
        from rangers.core import pipeline
        ws = _ws_from(task)
        repo = StateRepo(ws / DB_NAME)
        try:
            return pipeline.add_assignment(repo, body.stage, body.agent_id, body.title)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        finally:
            repo.close()

    @app.delete("/api/tasks/{task:path}/pipeline/assignments")
    def task_pipeline_unassign(task: str, assignment_id: str) -> dict:
        from rangers.core import pipeline
        ws = _ws_from(task)
        repo = StateRepo(ws / DB_NAME)
        try:
            if not pipeline.delete_assignment(repo, assignment_id):
                raise HTTPException(404, "指派不存在")
            return {"ok": True}
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        finally:
            repo.close()

    @app.delete("/api/tasks/{task:path}")
    def delete_task(task: str) -> dict:
        """删除任务: 移除会话/浏览器槽并物理删除该 workspace 目录(全部数据)。

        仅允许删除已注册项目目录下的 workspace, 防止误删任意路径 (这里是物理删除,
        所以归属校验沿用历史上更明确的 403, 与其它只读路由的 404 区分开);
        正在执行/驾驶中的任务拒绝删除, 需先停止。
        """
        raw = Path(task)
        if not (raw / DB_NAME).is_file():
            raise HTTPException(404, f"任务不存在: {task}")
        ws = _owned_task_ws(raw)                    # 必须有状态库 + 有归属证据才算任务
        if ws is None:
            raise HTTPException(403, "该任务不属于任何已注册项目, 拒绝删除")
        key = str(ws)
        # 1) 运行中保护 (后台分析线程也持有状态库句柄, 删目录会失败)
        if analysis_running(ws):
            raise HTTPException(409, "任务正在后台分析 — 请等分析结束后再删除")
        s = STATE.sessions.get(key)
        if s is not None and s.busy:
            raise HTTPException(409, "任务正在执行 — 请先在对话里点 ■ 停止, 再删除")
        run = STATE.runs.get(key)
        if run and run.get("alive", False):
            raise HTTPException(409, "任务正在执行 — 请先停止, 再删除")
        # 2) 关闭该任务的浏览器槽与会话 (释放 sqlite/文件句柄, Windows 才能删目录)
        try:
            from rangers.tools.browser_live import BROWSER
            BROWSER.close(key)
        except Exception:
            pass
        s = STATE.sessions.pop(key, None)
        if s is not None:
            try:
                s._stop = True
                s.auto_drive = False
                s.repo.close()
            except Exception:
                pass
        STATE.runs.pop(key, None)
        # 3) 物理删除 (短暂重试兜住 flush 线程的句柄释放)
        import shutil
        for _ in range(5):
            try:
                shutil.rmtree(ws)
                break
            except OSError as exc:
                last = exc
                time.sleep(0.3)
        else:
            raise HTTPException(409, f"目录被占用, 删除失败: {last} 请稍后重试")
        return {"ok": True, "workspace": key, "files_deleted": True}

    # ---- 资产测绘面板 (recon 任务专属界面) ----

    @app.get("/api/tasks/{task:path}/survey")
    def recon_panel(task: str, target: str = "") -> dict:
        """测绘面板数据: 四张信息卡 + 标签计数 + 各标签表格 (全部来自真实产物)。"""
        from rangers.modules.recon import ui_data
        from rangers.tools import sources as sources_tool

        ws = _ws_from(task)
        # 还没测绘过时: 用创建任务时记下的目标回填输入框 (面板点【查询】即可开跑)
        meta = read_task_meta(ws)
        prefill = (target or "").strip() or str(meta.get("query") or "")
        data = ui_data.build_survey(ws, prefill or None)
        cfg = STATE.current_cfg()
        data["cookie_state"] = {
            name: {"configured": bool(cfg.source_cookie(name)),
                   "enabled": bool(getattr(cfg.sources.get(name), "enabled", True))}
            for name in ("aizhan", "chinaz", "riskbird")
        }
        try:
            data["running"] = analysis_running(ws)
        except Exception:
            data["running"] = False
        data["analysis"] = analysis_view(ws)
        return data

    @app.post("/api/tasks/{task:path}/survey/requery")
    def recon_requery(task: str, body: ReconQueryIn) -> dict:
        """面板点【查询】→ 后台测绘 (与创建时同一套后台分析机制: 状态/阶段写 workspace)。"""
        ws = _ws_from(task)
        target = (body.target or "").strip()
        if not target:
            raise HTTPException(400, "请填写公司名 / 域名 / IP")
        if analysis_running(ws):
            return {"ok": False, "error": "该任务已有测绘在进行中"}
        cfg = STATE.current_cfg()
        flags = {
            "depth": max(0, min(int(body.holding_subsidiary and 1 or body.depth or 0), 3)),
            "port_scan": bool(body.port_scan),
            "probe_http": bool(body.web_index) or True,   # 探活是基础能力, Web指数只影响 SEO 展示
            "proxy": (cfg.proxy.outbound or cfg.proxy.target) if body.use_proxy else None,
        }
        if body.holding_subsidiary and flags["depth"] == 0:
            flags["depth"] = 1

        def work(workspace: Path, repo: StateRepo, progress) -> None:
            from rangers.modules.recon import service as recon_service

            repo.add_event("recon.start", {"target": target, **flags})
            summaries = recon_service.run_recon(
                [target], workspace / "recon", depth=flags["depth"], max_hosts=60,
                probe_http=flags["probe_http"], port_scan=flags["port_scan"],
                proxy=flags["proxy"], use_proxy=body.use_proxy, progress=progress, resume=body.resume)
            for s in summaries:
                repo.add_event("recon.done", {"target": target, "counts": s["counts"],
                                              "reused_steps": s.get("reused_steps", 0),
                                              "source_errors": s["source_errors"][:10]})
                save_recon_artifacts(workspace, s)      # 报告页读 workspace/reports
            counts = (summaries[0]["counts"] if summaries else {})
            repo.add_event("task.hint", {
                "mode": "chat",
                "hint": f"资产测绘完成: 域名 {counts.get('domains', 0)} / "
                        f"主机 {counts.get('hosts', 0)} / 存活 {counts.get('alive', 0)} "
                        f"(高价值 {counts.get('high', 0)} · 中 {counts.get('medium', 0)})"
                        " — 见 报告→测绘报告; 高价值候选确认授权后逐个建渗透测试任务",
            })
            return {"reused_steps": sum(s.get("reused_steps", 0) for s in summaries)}

        write_task_meta(ws, "recon", query=target)      # 记住这次的目标 → 下次回填
        _audit(ws, "recon.requery", {"target": target, **flags})
        if not start_analysis(ws, f"资产测绘: {target}", work,
                              descriptor={"type_id": "recon", "query": body.model_dump()},
                              max_workers=cfg.runtime.max_background_jobs):
            return {"ok": False, "error": "该任务已有测绘在进行中"}
        return {"ok": True, "started": True, "target": target, "flags": flags}

    @app.get("/api/tasks/{task:path}/survey/export")
    def recon_export(task: str, target: str = "", tab: str = "") -> JSONResponse:
        """导出: 指定标签的表格 (CSV 文本) 或整份 assets.csv。"""
        from rangers.modules.recon import ui_data

        ws = _ws_from(task)
        survey = ui_data.build_survey(ws, target or None)
        if not survey.get("found"):
            raise HTTPException(404, "该任务还没有测绘产物")
        if tab and tab in survey.get("tables", {}):
            cols = survey["columns"][tab]
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(cols)
            for row in survey["tables"][tab]:
                writer.writerow(row)
            text = buf.getvalue()
            name = f"{survey['target']}-{tab}.csv"
        else:
            path = ws / "reports" / "assets.csv"
            if not path.is_file():
                raise HTTPException(404, "assets.csv 尚未生成")
            text = path.read_text(encoding="utf-8-sig")
            name = f"{survey['target']}-assets.csv"
        return JSONResponse({"name": name, "content": text})

    @app.get("/api/settings/sources")
    def sources_get() -> dict:
        cfg = STATE.current_cfg()
        out = {}
        for name, label in (("aizhan", "爱站 (备案/SEO/同IP反查)"),
                            ("chinaz", "站长之家 (whois/子域名/备案)"),
                            ("riskbird", "风鸟 (企业/分支/投资/备案域名/小程序/APP)")):
            cookie = cfg.source_cookie(name)
            out[name] = {"label": label, "configured": bool(cookie),
                         "cookie_len": len(cookie), "cookie_tail": cookie[-6:] if cookie else ""}
        return {"sources": out, "config_file": str(find_config_file() or "")}

    @app.post("/api/settings/sources")
    def sources_post(body: SourceCookieIn) -> dict:
        """把 cookie 写进 rangers.toml 的 [sources.<名>] (只改该段, 其它内容原样保留)。"""
        name = (body.name or "").strip()
        if name not in ("aizhan", "chinaz", "riskbird"):
            raise HTTPException(400, "未知数据源")
        path = find_config_file()
        if path is None:
            raise HTTPException(400, "找不到配置文件 (先在仓库根建 rangers.toml)")
        text = path.read_text(encoding="utf-8")
        new_text = _upsert_source_cookie(text, name, (body.cookie or "").strip())
        try:                                   # 绝不把配置写坏: 先校验能解析, 再备份 + 落盘
            tomllib.loads(new_text)
        except tomllib.TOMLDecodeError as exc:
            raise HTTPException(500, f"写入会破坏配置 (已放弃): {exc}") from exc
        try:
            path.with_suffix(path.suffix + ".bak").write_text(text, encoding="utf-8")
        except OSError:
            pass
        path.write_text(new_text, encoding="utf-8")
        STATE.current_cfg()
        return {"ok": True, "saved": str(path)}

    @app.post("/api/settings/sources/test")
    def sources_test(body: SourceCookieIn) -> dict:
        """检测数据源 cookie 是否有效: 真打一次该源接口, 判定登录态/可用性。

        body.cookie 为空 → 用已配置的 cookie; 传了 → 用传进来的 (保存前先测也行)。
        """
        from rangers.tools import sources as sources_tool

        name = (body.name or "").strip()
        if name not in ("aizhan", "chinaz", "riskbird"):
            raise HTTPException(400, "未知数据源")
        cookie = (body.cookie or "").strip() or STATE.current_cfg().source_cookie(name)
        if not cookie:
            return {"source": name, "ok": False, "logged_in": False,
                    "detail": "未填写 cookie", "latency_ms": 0}
        if _SOURCE_TESTS.get(name):
            return {"source": name, "ok": False, "logged_in": False,
                    "detail": "上一个检测还在进行中", "latency_ms": 0}
        cfg = STATE.current_cfg()
        proxy = cfg.proxy.outbound or cfg.proxy.target
        _SOURCE_TESTS[name] = True
        try:
            checker = getattr(sources_tool.__getattr__(name), "check")
            result = checker(cookie, proxy=proxy)
        except Exception as exc:
            result = {"source": name, "ok": False, "logged_in": False, "latency_ms": 0,
                      "detail": f"检测异常: {type(exc).__name__}: {exc}"}
        finally:
            _SOURCE_TESTS.pop(name, None)
        result["checked_at"] = time.strftime("%H:%M:%S")
        return result

    # ---- 任务详情 / 执行 ----

    def _miniapp_hosts(ws: Path) -> list[dict]:
        path = ws / "miniapp" / "hosts.json"
        if not path.is_file():
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        return ([item for item in data if isinstance(item, dict)]
                if isinstance(data, list) else [])

    def _ws_from(task: str) -> Path:
        """请求里的 task 路径 → 合法 workspace, 否则 404。

        判定规则 (= `_owned_task_ws`, 见模块级 docstring):
          1. 目录里必须有 `pentest-state.sqlite`, 否则 404 (原行为);
          2. 必须能证明归属: 落在某个已注册项目目录之下 (`Path.resolve()` +
             `is_relative_to`, 兼容 Windows 大小写/短路径), 或该目录自身带
             `.rangers-task.json` 任务侧文件; 否则同样 404。
        一律用 404 而不是 403: 403 会泄露"该路径存在但不是你的"这一信息。
        返回原样传入的路径 (不做 resolve), 保证 str(ws) 缓存键与前端传回的字符串一致。
        """
        ws = Path(task)
        owned = _owned_task_ws(ws)
        if owned is None:
            raise HTTPException(404, f"任务不存在: {task}")
        return owned

    def _ws_task_type(ws: Path) -> str:
        """workspace 的任务类型 (侧文件优先; 老 workspace 按 target scheme 推断)。"""
        target = None
        try:
            repo = StateRepo(ws / DB_NAME)
            try:
                run = repo.get_run()
                target = run["target_url"] if run else None
            finally:
                repo.close()
        except Exception:
            pass
        return infer_type_id(ws, target)

    @app.get("/api/tasks/{task:path}/analysis")
    def analysis_status(task: str):
        return analysis_view(_ws_from(task))

    @app.post("/api/tasks/{task:path}/analysis/cancel")
    def analysis_cancel(task: str):
        from rangers.core.jobs import JOBS
        return {"ok": JOBS.cancel(_ws_from(task))}

    @app.post("/api/tasks/{task:path}/analysis/retry")
    def analysis_retry(task: str):
        from rangers.core.jobs import JOBS
        from rangers.desktop.task_types import _HANDLERS
        ws = _ws_from(task)
        if JOBS.running(ws):
            raise HTTPException(409, "后台任务仍在运行")
        state = JOBS.status(ws)
        descriptor = state.get("descriptor") or {}
        if descriptor.get("type_id") == "recon" and descriptor.get("query"):
            return recon_requery(task, ReconQueryIn(**{**descriptor["query"], "resume": True}))
        handler = _HANDLERS.get(descriptor.get("type_id"))
        if not handler or not descriptor.get("form"):
            raise HTTPException(409, "旧任务缺少重试参数，请重新创建")
        result = handler(ws.parent, {**descriptor["form"], "name": ws.name})
        leaked = result.pop("repo", None)
        if leaked:
            leaked.close()
        deferred = result.get("deferred")
        if not deferred or Path(result["ws"]).resolve() != ws.resolve():
            raise HTTPException(409, "任务类型不支持重试")
        return {"ok": start_analysis(ws, deferred["label"], deferred["work"], descriptor=descriptor,
                max_workers=STATE.current_cfg().runtime.max_background_jobs), "retry_mode": "restart"}

    @app.get("/api/tasks/{task:path}/overview")
    def task_overview(task: str) -> dict:
        ws = _ws_from(task)
        info = _task_summary(ws)
        if info is None:
            raise HTTPException(500, "workspace 读取失败")
        info["running"] = ((str(ws) in STATE.sessions and STATE.sessions[str(ws)].busy)
                           or (str(ws) in STATE.runs and STATE.runs[str(ws)].get("alive", False)))
        info["chat_busy"] = str(ws) in STATE.sessions and STATE.sessions[str(ws)].busy
        return info

    @app.get("/api/tasks/{task:path}/detail")
    def task_detail(task: str) -> dict:
        ws = _ws_from(task)
        repo = StateRepo(ws / DB_NAME)
        try:
            run = repo.get_run()
            # 阶段标签/角色名要对上真实配置: 自定义阶段 (key="11") 只显示 key 时,
            # 表格里就是"11 漏洞浏览追溯 100"这种像乱码的行。
            stage_rows = {r["key"]: dict(r) for r in repo.db.execute(
                "SELECT key,label,position FROM pipeline_stage")}
            try:
                from rangers.core import agents as agents_mod
                agent_names = {a["id"]: (a.get("name") or a["id"])
                               for a in agents_mod.list_agents()}
            except Exception:
                agent_names = {}

            def _task_row(row):
                stage = str(row["stage"] or "")
                meta = stage_rows.get(stage) or {}
                return {
                    "id": row["id"], "stage": stage,
                    "stage_label": meta.get("label") or stage,
                    "role": row["role"],
                    # 任务里的 role 是 "surface-agent", Agent 仓库里的 id 是
                    # "role:surface-agent" —— 两种都认, 否则自定义/内置角色都显示成 id。
                    "role_name": (agent_names.get(str(row["role"] or ""))
                                  or agent_names.get("role:" + str(row["role"] or ""))
                                  or row["role"]),
                    "title": row["title"], "status": row["status"],
                    "summary": (row["summary"] or "")[:200],
                    "created_at": row["created_at"], "updated_at": row["updated_at"],
                }

            tasks = [_task_row(t) for t in repo.list_tasks()]
            # 阶段内按"最近动过"排。rowid 是创建顺序: 同阶段里先跑完的会排在后建的
            # 前面, 看起来像执行顺序, 其实不是 (injection-001 就排在 file/poc 之前,
            # 但它晚了一天才跑完)。
            order = {key: meta["position"] for key, meta in stage_rows.items()}
            tasks.sort(key=lambda item: (order.get(item["stage"], 999),
                                         item["updated_at"] or ""))
            findings = [{
                "id": f["id"], "title": f["title"], "class": f["vuln_class"],
                "severity": f["severity"], "status": f["status"],
            } for f in repo.list_findings()]
            from rangers.graph.guards import final_report_gate
            budget = dict(repo.db.execute("SELECT COUNT(*) AS calls, COALESCE(SUM(COALESCE(actual,reserved)),0) AS tokens FROM model_usage").fetchone())
            budget.update(dict(repo.db.execute("SELECT COALESCE(SUM(actual),0) AS actual_tokens, "
                "COALESCE(SUM(CASE WHEN actual IS NULL THEN reserved ELSE 0 END),0) AS estimated_or_reserved_tokens, "
                "COUNT(CASE WHEN actual IS NULL THEN 1 END) AS unreported_calls FROM model_usage").fetchone()))
            calls = [dict(r) for r in repo.db.execute(
                "SELECT u.id,u.role,u.status,u.actual,u.reserved,d.input_bytes,d.estimated_input,d.estimator,d.started,d.finished,d.error "
                "FROM model_usage u LEFT JOIN model_usage_detail d ON d.id=u.id ORDER BY u.rowid DESC LIMIT 8")]
            job = analysis_view(ws)
            execution = {"job": job, "model_calls": calls, "http_requests": repo.count_traffic(),
                         "elapsed_seconds": max(0, (job.get("finished") or time.time()) - job["started"]) if job.get("started") else None}
            tools = [dict(r) for r in repo.db.execute("SELECT id,name,status FROM tool_execution ORDER BY rowid DESC LIMIT 8").fetchall()]
            reason = final_report_gate(repo, ws)
            from rangers.core import mission as mission_mod
            miniapp_status = None
            status_path = ws / "miniapp" / "status.json"
            if status_path.is_file():
                try:
                    miniapp_status = json.loads(status_path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    miniapp_status = None
            return {
                "mission": mission_mod.load(ws),
                "miniapp": miniapp_status,
                "budget": budget, "tool_progress": tools, "execution": execution,
                "current_task": next((t["id"] for t in tasks if t["status"] == "claimed"), None),
                "pause_reason": reason,
                "report_kind": "final" if (ws / "reports" / "butian-submission.json").is_file() and reason is None else "draft",
                "target": run["target_url"] if run else None,
                "stage": dag.current_stage(repo) or "完成",
                "stage_order": dag.stage_order(repo),
                "tasks": tasks, "findings": findings,
                "coverage": repo.coverage_summary(),
                "attack_paths": len(repo.list_attack_paths()),
            }
        finally:
            repo.close()

    @app.post("/api/tasks/{task:path}/traffic/import-raw")
    def traffic_import_raw(task: str, body: RawImportIn) -> dict:
        """用户直接粘贴的请求: 解析 → 存 traffic → 把 Host 加进授权范围。

        这是"用户明确给了这条请求"的动作, 所以顺带授权该域名; 不会自动扩大到别的域。
        """
        import re
        from urllib.parse import urlsplit

        from rangers.core.requests import parse_raw
        from rangers.core.traffic import persist_exchange, register_request

        ws = _ws_from(task)
        text = (body.text or "").replace("\r\n", "\n")
        starts = [m.start() for m in re.finditer(r"(?m)^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+",
                                                 text)]
        if not starts:
            raise HTTPException(400, "没认出请求行 (需要 GET/POST ... 开头)")
        block = text[starts[0]: (starts[1] if len(starts) > 1 else len(text))]
        host = ""
        for line in block.splitlines():
            if line.lower().startswith("host:"):
                host = line.split(":", 1)[1].strip()
                break
        if not host:
            raise HTTPException(400, "请求里没有 Host 头")
        first_line = block.splitlines()[0].split()
        scheme = body.scheme if body.scheme in ("http", "https") else "https"
        url = f"{scheme}://{host}{first_line[1]}" if first_line[1].startswith("/") else first_line[1]
        try:
            request = parse_raw(block.encode("utf-8", "replace"), url=url)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(400, f"解析失败: {exc}") from exc

        repo = StateRepo(ws / DB_NAME)
        try:
            tid = persist_exchange(repo, ws, request, status=None, source="pasted",
                                   trusted=0, raw_request=block.encode("utf-8", "replace"))
            register_request(repo, request, tid)
            split = urlsplit(request.url)
            port = split.port or (443 if split.scheme == "https" else 80)
            repo.add_scope_origin(split.scheme, split.hostname or host, port,
                                  note="pasted raw request")
            repo.add_event("traffic.import", {"format": "pasted", "host": split.hostname,
                                              "traffic_id": tid})
        finally:
            repo.close()
        STATE.invalidate_sessions()
        return {"ok": True, "traffic_id": tid, "host": split.hostname,
                "method": request.method, "url": request.url}

    @app.post("/api/tasks/{task:path}/miniapp/retry")
    def miniapp_retry(task: str) -> dict:
        """重新找包并分析 (任务先建好, 用户去微信打开小程序后点这个)。"""
        from rangers.core.jobs import JOBS
        from rangers.desktop import task_types as task_types_mod

        ws = _ws_from(task)
        path = ws / "miniapp" / "request.json"
        if not path.is_file():
            raise HTTPException(404, "这个任务没有保存小程序请求参数")
        try:
            spec = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise HTTPException(400, "请求参数损坏") from exc
        ok = JOBS.submit(ws, "小程序重新找包",
                         lambda workspace, wrepo, progress: task_types_mod.miniapp_work(
                             workspace, wrepo, progress, spec, workspace.name))
        if not ok:
            raise HTTPException(409, "已有分析在进行中")
        return {"ok": True}

    @app.get("/api/tasks/{task:path}/scope")
    def scope_list(task: str) -> dict:
        ws = _ws_from(task)
        repo = StateRepo(ws / DB_NAME)
        try:
            rows = repo.list_scope_origins()
            return {"origins": [dict(r) for r in rows]}
        finally:
            repo.close()

    @app.get("/api/tasks/{task:path}/scope-candidates")
    def scope_candidates(task: str) -> dict:
        """小程序解包后发现、但还没纳入范围的 API 域名。"""
        ws = _ws_from(task)
        path = ws / "miniapp" / "hosts.json"
        if not path.is_file():
            return {"hosts": []}
        try:
            items = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {"hosts": []}
        if not isinstance(items, list):
            return {"hosts": []}
        repo = StateRepo(ws / DB_NAME)
        try:
            in_scope = {r["host"] for r in repo.list_scope_origins()}
        finally:
            repo.close()
        return {"hosts": [item for item in items
                          if isinstance(item, dict) and item.get("host")
                          and item["host"] not in in_scope]}

    @app.post("/api/tasks/{task:path}/scope/import")
    def scope_import(task: str, body: ScopeImportIn) -> dict:
        from urllib.parse import urlsplit

        ws = _ws_from(task)
        repo = StateRepo(ws / DB_NAME)
        added = 0
        try:
            known = {item["host"]: item for item in _miniapp_hosts(ws)}
            for raw in body.hosts:
                host = str(raw or "").strip().lower()
                if not host:
                    continue
                scheme = (known.get(host) or {}).get("scheme") or "https"
                port = 443 if scheme == "https" else 80
                if repo.add_scope_origin(scheme, host, port, note=body.note):
                    added += 1
                repo.add_event("scope.imported", {"host": host, "scheme": scheme,
                                                  "source": "miniapp"})
        finally:
            repo.close()
        STATE.invalidate_sessions()
        return {"ok": True, "added": added}

    @app.get("/api/tasks/{task:path}/mission")
    def mission_get(task: str) -> dict:
        from rangers.core import mission as mission_mod
        ws = _ws_from(task)
        return {"mission": mission_mod.load(ws)}

    @app.post("/api/tasks/{task:path}/mission")
    def mission_create(task: str, body: MissionIn) -> dict:
        from rangers.core import mission as mission_mod
        ws = _ws_from(task)
        try:
            data = mission_mod.create(ws, objective=body.objective, target=body.target,
                                      forbidden=body.forbidden, credentials=body.credentials,
                                      budget_hours=body.budget_hours,
                                      deliverable=body.deliverable)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        repo = StateRepo(ws / DB_NAME)
        try:
            repo.add_event("mission.created", {"objective": data["objective"][:200]})
        finally:
            repo.close()
        STATE.invalidate_sessions()
        return {"ok": True, "mission": data}

    @app.get("/api/tasks/{task:path}/lineage")
    def task_lineage(task: str) -> dict:
        """任务内探索链路: 阶段/计划/攻击面/发现/测试台账 → 节点 + 边。"""
        ws = _ws_from(task)
        repo = StateRepo(ws / DB_NAME)
        try:
            return _build_lineage(repo, ws)
        finally:
            repo.close()

    @app.get("/api/tasks/{task:path}/collab/status")
    def collab_status(task: str) -> dict:
        ws = _ws_from(task)
        return STATE.collab_for(ws).status()

    @app.post("/api/tasks/{task:path}/collab/start")
    def collab_start(task: str, body: CollabIn) -> dict:
        ws = _ws_from(task)
        STATE.current_cfg()
        runner = STATE.collab_for(ws)
        runner.decision_planner = bool(body.decision_planner)
        if body.planner_agent.strip():
            runner.planner_agent_id = body.planner_agent.strip()
        result = runner.start(body.workers)
        STATE.session_for(ws).set_collab(True)
        return result

    @app.post("/api/tasks/{task:path}/collab/stop")
    def collab_stop(task: str) -> dict:
        ws = _ws_from(task)
        result = STATE.collab_for(ws).stop()
        STATE.session_for(ws).set_collab(False)
        return result

    @app.get("/api/tasks/{task:path}/intents")
    def task_intents(task: str, status: str = "", limit: int = 200) -> list[dict]:
        from rangers.core import intents
        ws = _ws_from(task)
        return intents.list_intents(ws / DB_NAME, status=status or None, limit=limit)

    @app.post("/api/tasks/{task:path}/intents")
    def task_intent_add(task: str, body: IntentIn) -> dict:
        from rangers.core import intents
        ws = _ws_from(task)
        scope = dict(body.scope or {})
        if body.agent_id:
            scope["agent_id"] = body.agent_id
        try:
            return intents.enqueue(
                ws / DB_NAME, kind=body.kind, summary=body.summary, detail=body.detail,
                scope=scope, priority=body.priority, task_id=body.task_id,
                parent_id=body.parent_id, created_by="human")
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/api/tasks/{task:path}/intents/{intent_id}/stop")
    def task_intent_stop(task: str, intent_id: str, cascade: bool = False) -> dict:
        from rangers.core import intents
        ws = _ws_from(task)
        runner = STATE.collab.get(str(ws))
        if runner is not None:
            # 运行中的意图: 置位 cancel_event, 让 LLM/工具在下一次检查点退出。
            count = runner.cancel_tree(intent_id) if cascade else runner.cancel_intent(intent_id)
        else:
            count = (intents.stop_tree(ws / DB_NAME, intent_id) if cascade
                     else int(intents.stop(ws / DB_NAME, intent_id)))
        if not count:
            raise HTTPException(404, "意图不存在或已终态")
        return {"ok": True, "stopped": count}

    @app.get("/api/tasks/{task:path}/triggers")
    def task_triggers(task: str, event_kind: str = "") -> list[dict]:
        from rangers.core import triggers
        ws = _ws_from(task)
        return triggers.list_triggers(ws / DB_NAME, event_kind=event_kind)

    @app.post("/api/tasks/{task:path}/triggers")
    def task_trigger_add(task: str, body: TriggerIn) -> dict:
        from rangers.core import triggers
        ws = _ws_from(task)
        try:
            return triggers.register(
                ws / DB_NAME, agent_id=body.agent_id, event_kind=body.event_kind,
                template=body.template, filter=body.filter, policy=body.policy,
                enabled=body.enabled)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.delete("/api/tasks/{task:path}/triggers/{trigger_id}")
    def task_trigger_delete(task: str, trigger_id: str) -> dict:
        from rangers.core import triggers
        ws = _ws_from(task)
        if not triggers.delete(ws / DB_NAME, trigger_id):
            raise HTTPException(404, "触发器不存在")
        return {"ok": True}

    @app.post("/api/tasks/{task:path}/triggers/fire")
    def task_trigger_fire(task: str, body: TriggerFireIn) -> dict:
        from rangers.core import triggers
        ws = _ws_from(task)
        ids = triggers.fire(ws / DB_NAME, body.event_kind, body.payload)
        return {"ok": True, "intents": ids}

    @app.get("/api/tasks/{task:path}/collab/tools")
    def collab_tools(task: str, limit: int = 50) -> list[dict]:
        """协作工具展示: 最近工具调用 + 起止时间/耗时 (session_event 补时间)。"""
        ws = _ws_from(task)
        repo = StateRepo(ws / DB_NAME)
        try:
            rows = repo.db.execute(
                "SELECT id,name,status,arguments_json,result_json FROM tool_execution"
                " ORDER BY rowid DESC LIMIT ?", (max(1, min(200, int(limit))),)).fetchall()
            timings = _tool_timings(repo, limit=2000)
            out = []
            for row in rows:
                slot = timings.get(row["id"], {})
                out.append({
                    "id": row["id"], "name": row["name"], "status": row["status"],
                    "started": slot.get("started"), "finished": slot.get("finished"),
                    "duration_ms": slot.get("duration_ms"),
                    "args": (row["arguments_json"] or "")[:300],
                    "result": (row["result_json"] or "")[:400],
                })
            return out
        finally:
            repo.close()

    @app.get("/api/tasks/{task:path}/tool-executions/{execution_id}")
    def tool_execution_detail(task: str, execution_id: str) -> dict:
        """单次工具执行的完整参数/结果 (对话工具卡"查看完整结果")。"""
        ws = _ws_from(task)
        repo = StateRepo(ws / DB_NAME)
        try:
            row = repo.db.execute(
                "SELECT id,name,status,arguments_json,result_json FROM tool_execution WHERE id=?",
                (execution_id,)).fetchone()
            if row is None:
                raise HTTPException(404, "工具执行记录不存在")

            def _parse(text):
                try:
                    return json.loads(text or "null")
                except (TypeError, ValueError):
                    return text

            slot = _tool_timings(repo).get(execution_id, {})
            return {
                "id": row["id"], "name": row["name"], "status": row["status"],
                "args": _parse(row["arguments_json"]),
                "result": _parse(row["result_json"]),
                "started": slot.get("started"), "finished": slot.get("finished"),
                "duration_ms": slot.get("duration_ms"),
            }
        finally:
            repo.close()

    @app.get("/api/tasks/{task:path}/timeline")
    def task_timeline(task: str, before: str = "", limit: int = 50):
        from rangers.desktop.timeline import list_entries
        repo = StateRepo(_ws_from(task) / DB_NAME)
        try:
            return list_entries(repo, before, limit)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        finally:
            repo.close()

    @app.get("/api/tasks/{task:path}/timeline/entry/{identifier}")
    def task_timeline_entry(task: str, identifier: str):
        from rangers.desktop.timeline import entry_detail
        repo = StateRepo(_ws_from(task) / DB_NAME)
        try:
            result = entry_detail(repo, identifier)
            if result is None:
                raise HTTPException(404, "记录不存在")
            return result
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        finally:
            repo.close()

    @app.get("/api/tasks/{task:path}/timeline/evidence")
    def task_timeline_evidence(task: str, path: str):
        from rangers.desktop.timeline import evidence_file
        try:
            file = evidence_file(_ws_from(task), path)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        if not file.is_file():
            raise HTTPException(404, "证据文件不存在")
        return FileResponse(file, headers={"X-Content-Type-Options": "nosniff"})

    @app.get("/api/tasks/{task:path}/events")
    def task_events(task: str, after: int = 0) -> list[dict]:
        ws = _ws_from(task)
        repo = StateRepo(ws / DB_NAME)
        try:
            rows = repo.db.execute(
                "SELECT id, kind, payload_json, created_at FROM event "
                "WHERE id > ? ORDER BY id ASC LIMIT 200", (after,),
            ).fetchall()
            out = []
            for r in rows:
                try:
                    payload = json.loads(r["payload_json"] or "{}")
                except json.JSONDecodeError:
                    payload = {}
                out.append({"id": r["id"], "kind": r["kind"],
                            "payload": payload, "at": r["created_at"]})
            return out
        finally:
            repo.close()

    BROWSER_WALK_PRELUDE = (
        "【信息收集·浏览器交互走查 (必须完整走完, 不许只开首页就进 HTTP 阶段)】\n"
        "浏览器是摸功能面的主通道, 不是点缀:\n"
        "1) browse_navigate 打开目标(会弹出真窗口供人围观), 然后进入交互闭环:\n"
        "   browse_snapshot 拿到可点目标与表单 → 挑一个功能点 browse_click / browse_fill / "
        "browse_type / browse_key(Enter) 触发它;\n"
        "2) 每次动作的返回里都有 triggered=该操作触发的网络请求清单 — 这些接口已自动登记攻击面, "
        "你要在下一步继续点时利用它判断页面状态变化(是否跳转/弹窗/局部刷新);\n"
        "3) 沿页面导航把主要用户功能走完: 首页、列表、详情、菜单/标签、搜索、分页、登录/注册表单"
        "(用授权测试凭据)… 每到一个新页面重复 snapshot→click 闭环, 直到\n"
        "4) 结束标准 = 连续两轮 snapshot 不再出现未访问过的新目标(链接/按钮/表单), 才结束走查;\n"
        "5) 危险项(注销/退出/删除/重置/支付/转账 或 /logout /delete /reset /payment /transfer)一律跳过不点;\n"
        "6) 若担心手动点漏页面, 可直接 browse_walk(max_pages) 做确定性同源走查(BFS 自动打开站内链接)兜底;\n"
        "7) 页面点击不到的隐藏/静态路径, 如实说明并提示 dirsearch 兜底, 不要假装已覆盖。\n"
        "8) 走查结束总结: 看到了哪些页面/功能、登录态如何、浏览器触发登记了多少接口, 再进入 HTTP 阶段。\n"
    )

    @app.post("/api/tasks/{task:path}/run")
    def task_run(task: str, body: RunIn) -> dict:
        """开始执行 = 启动流程驾驶会话 (不再黑盒跑图)。
        复用一个 ChatSession 的 workflow agent: 自动注入"走完整流程"指令,
        阶段/任务/工具调用全部以对话流 (SSE) 实时可见, 可终止、可继续给指令。
        CLI 的 deterministic 模式 (离线回归/无模型) 保留在 rangers run --mode deterministic。
        """
        ws = _ws_from(task)  # 无状态库的任务路径在此即 404
        STATE.current_cfg()
        s = STATE.session_for(ws)
        if s.busy:
            return {"ok": False, "error": "流程驾驶已在进行中 — 对话里实时可见, 点 ■ 可终止"}

        # 任务类型声明不需要浏览器 (小程序/APP/资产测绘/批量计划) → 忽略浏览器预热请求
        task_type = _ws_task_type(ws)
        seed_browser = resolve_seed_browser(task_type, body.seed_browser)
        if body.seed_browser and not seed_browser:
            _audit(ws, "task.run", {"seed_browser": "ignored",
                                    "reason": f"{task_type} 任务不需要浏览器"})

        if body.grant_p2:
            repo = StateRepo(ws / DB_NAME)
            try:
                if repo.find_valid_approval("P2", "domain testing") is None:
                    repo.grant_approval("P2", "domain testing", uses=5)
            finally:
                repo.close()

        from rangers.desktop.tool_flags import browser_walk_enabled
        from rangers.tools.browser_live import BROWSER
        prompt = RUN_WORKFLOW_PROMPT
        if browser_walk_enabled(ws):
            BROWSER.configure(headed=bool(_browser_ui_settings().get("headed", True)))
            seed_note = ""
            if seed_browser:
                # 确定性兜底: 不等模型自觉, 服务端先把真窗口打开并导航到目标首页
                repo = StateRepo(ws / DB_NAME)
                try:
                    run = repo.get_run()
                    target = run["target_url"] if run else None
                finally:
                    repo.close()
                try:
                    if target:
                        slot = BROWSER.ensure_page(str(ws), ws, capture=True, target_url=target)
                        seed_note = (f"[已为你打开浏览器: {slot.url or target}] "
                                     "现在从 browse_snapshot 开始把目标主要功能走查一遍。\n")
                except Exception as exc:
                    seed_note = f"[浏览器启动失败: {exc}] 跳过走查, 直接进入 HTTP 阶段。\n"
            prompt = seed_note + BROWSER_WALK_PRELUDE + "\n" + prompt

        s.set_mode(True)  # 强制流程驾驶
        res = s.send(prompt, auto=True)
        if not res.get("ok"):
            return {"ok": False, "error": res.get("error", "启动驾驶失败")}
        return {"ok": True, "chat": True, "workflow": True}

    @app.get("/api/tasks/{task:path}/tool-flags")
    def tool_flags_get(task: str) -> dict:
        from rangers.desktop.tool_flags import read_flags
        ws = _ws_from(task)
        return {"flags": read_flags(ws)}

    @app.post("/api/tasks/{task:path}/tool-flags")
    def tool_flags_post(task: str, body: ToolFlagsIn) -> dict:
        from rangers.desktop.tool_flags import write_flags
        ws = _ws_from(task)
        return {"flags": write_flags(ws, body.flags)}

    @app.get("/api/tasks/{task:path}/report/{name}")
    def task_report(task: str, name: str):
        ws = _ws_from(task)
        allowed = {"butian-draft": "butian-draft.md", "recon-summary": "recon-summary.md",
               "butian-submission": "butian-submission.md",
               "attack-plan": "attack-plan.md",
               "miniapp": "miniapp-report.md",
               "mobile": "mobile-report.md",
               "recon": "recon-report.md",         # 资产测绘报告
               "assets-csv": "assets.csv",         # 资产清单 (测绘任务)
               "candidates": "candidates.json",    # 候选清单 (可喂 sweep)
               "explore": "explore-report.md",     # 兼容早期 explore 任务工作区
               "sweep": "sweep-report.md"}
        if name not in allowed:
            raise HTTPException(400, "未知报告")
        path = ws / "reports" / allowed[name]
        if not path.is_file():
            raise HTTPException(404, "报告尚未生成")
        return JSONResponse({"name": name,
                             "content": path.read_text(encoding="utf-8")[:20000]})

    # ---- chat ----

    @app.get("/api/tasks/{task:path}/chat/history")
    def chat_history(task: str) -> dict:
        ws = _ws_from(task)
        STATE.current_cfg()
        s = STATE.session_for(ws)
        from rangers.llm.factory import default_chat_spec

        return {"messages": s.history(), "busy": s.busy, "workflow": s.workflow,
                "permission": s.permission,
                "model": s.model_spec or default_chat_spec(STATE.cfg)}

    @app.get("/api/tasks/{task:path}/chat/activity")
    def chat_activity(task: str) -> dict:
        """结构化活动日志: 切界面/刷新/重启后据此重放完整对话 (含工具卡片/思考/终止)。"""
        ws = _ws_from(task)
        s = STATE.session_for(ws)
        from rangers.llm.factory import default_chat_spec
        snap = s.snapshot()
        events = snap.get("events") or []
        if len(events) > 600:      # 切页面/刷新只回放最近 600 条: 长任务日志上万条会把界面拖死
            snap["events"] = events[-600:]
            snap["truncated"] = True
        # 输入区底部的「缓存 xx%」: 打开界面时先给一份现成值, 之后靠 SSE 的 cache 事件刷新
        cache = {"samples": 0, "hit": 0, "miss": 0, "rate": None, "last": None}
        try:
            from rangers.core.diagnostics import cache_summary
            repo = StateRepo(ws / DB_NAME)
            try:
                cache = cache_summary(repo)
            finally:
                repo.close()
        except Exception:
            pass
        return {**snap, "busy": s.busy, "workflow": s.workflow,
                "permission": s.permission, "agent": s.agent_id,
                "model": s.model_spec or default_chat_spec(STATE.cfg),
                "cache": cache,
                }

    @app.post("/api/tasks/{task:path}/chat")
    def chat_send(task: str, body: ChatIn) -> dict:
        ws = _ws_from(task)
        STATE.current_cfg()
        s = STATE.session_for(ws)
        # 不再有"对话/流程驾驶"两个模式: 统一会话里由消息本身决定范围
        # (流程词 → 连续驾驶; 具体指令 → 只做这一轮), 见 ChatSession.send。
        try:
            from rangers.tools.browser_live import BROWSER
            BROWSER.configure(headed=bool(_browser_ui_settings().get("headed", True)))
        except Exception:
            pass
        return s.send(body.message)

    @app.post("/api/tasks/{task:path}/chat/stop")
    def chat_stop(task: str) -> dict:
        ws = _ws_from(task)
        s = STATE.session_for(ws)
        return s.stop()

    @app.get("/api/tasks/{task:path}/chat/models")
    def chat_models(task: str) -> dict:
        ws = _ws_from(task)
        cfg = STATE.current_cfg()
        s = STATE.session_for(ws)
        from rangers.llm.factory import default_chat_spec, list_model_options

        return {"options": list_model_options(cfg),
                "current": s.model_spec or default_chat_spec(cfg),
                "params": s.params(),
                "effort_options": [
                    {"value": "low", "label": "低"}, {"value": "medium", "label": "中"},
                    {"value": "high", "label": "高"}, {"value": "xhigh", "label": "极致"}]}

    @app.post("/api/tasks/{task:path}/chat/params")
    def chat_params(task: str, body: ChatParamsIn) -> dict:
        """会话级模型参数: 思考强度 + 单轮输出上限 (前端模型菜单里可调)。"""
        ws = _ws_from(task)
        STATE.current_cfg()
        s = STATE.session_for(ws)
        return s.set_params(reasoning_effort=body.reasoning_effort,
                            max_output_tokens=body.max_output_tokens,
                            context_window=body.context_window)

    @app.get("/api/tasks/{task:path}/chat/agents")
    def chat_agents(task: str) -> dict:
        from rangers.core.agents import selectable_agents
        ws = _ws_from(task)
        s = STATE.session_for(ws)
        return {"current": s.agent_id, "agents": selectable_agents()}

    @app.post("/api/tasks/{task:path}/chat/agent")
    def chat_set_agent(task: str, body: AgentPickIn) -> dict:
        ws = _ws_from(task)
        STATE.current_cfg()
        s = STATE.session_for(ws)
        return s.set_agent(body.agent_id)

    @app.post("/api/tasks/{task:path}/chat/model")
    def chat_set_model(task: str, body: ModelIn) -> dict:
        ws = _ws_from(task)
        STATE.current_cfg()
        s = STATE.session_for(ws)
        return s.set_model(body.spec)

    @app.post("/api/tasks/{task:path}/chat/mode")
    def chat_mode(task: str, body: ModeIn) -> dict:
        """兼容保留: 桌面已取消"对话/流程驾驶"两个模式 (统一按消息判范围)。

        仍可用于脚本/调试把会话强制成纯对话 (workflow=False), UI 不再暴露。
        """
        ws = _ws_from(task)
        STATE.current_cfg()
        s = STATE.session_for(ws)
        if s.busy:
            return {"ok": False, "error": "agent 处理中, 无法切换模式"}
        s.set_mode(body.workflow)
        return {"ok": True, "workflow": s.workflow}

    @app.post("/api/tasks/{task:path}/chat/permission")
    def chat_permission(task: str, body: PermissionIn) -> dict:
        """普通权限 (脚本需人工放行) / full (脚本直接执行) — 只影响脚本审批。"""
        ws = _ws_from(task)
        s = STATE.session_for(ws)
        if s.busy:
            return {"ok": False, "error": "agent 处理中, 稍后切换权限"}
        return s.set_permission(body.mode)

    # ---- 脚本起草审批 (方案 B: 普通权限下人工放行, 执行只落在工作区 tmp/scripts) ----

    @app.get("/api/tasks/{task:path}/scripts/pending")
    def scripts_pending(task: str) -> list[dict]:
        ws = _ws_from(task)
        from rangers.tools import script_run as sr
        return [{"id": p["id"], "title": p["title"], "reason": p["reason"],
                 "script_path": p["script_path"], "code": p["code"],
                 "created_at": p["created_at"]} for p in sr.list_pending(ws)]

    @app.post("/api/tasks/{task:path}/scripts/{pid}/approve")
    def script_approve(task: str, pid: str) -> dict:
        from rangers.tools import script_run as sr
        ws = _ws_from(task)
        s = STATE.session_for(ws)
        pending = sr.get_pending(ws, pid)
        if pending is None:
            raise HTTPException(404, "待批脚本不存在或已处理")
        try:
            if pending.get("kind") == "shell":
                from rangers.tools import shell as shell_mod
                result = shell_mod.run_shell(ws, pending.get("command") or pending["code"])
            else:
                result = sr.run_script(ws, pending["script_id"], is_id=True)
        except Exception as exc:
            result = {"ok": False, "error": repr(exc)}
        sr.update_pending(ws, pid, "executed" if result.get("ok") else "failed",
                          note=result.get("error"))
        try:
            repo = StateRepo(ws / DB_NAME)
            repo.add_event("script.approved", {
                "id": pid, "title": pending["title"], "code": result.get("code"),
                "error": result.get("error")})
            repo.close()
        except Exception:
            pass
        # 批准后自动把结果推回对话并驱动 agent 继续 (busy 时才只入队, 不重复开跑)
        summary = (result.get("stdout") or "")[:800]
        err = (result.get("stderr") or "")[:400]
        note = (result.get("error") or "")
        text = (f"[脚本已批准并执行] {pending['script_path']} 退出码={result.get('code')} "
                f"耗时={result.get('duration_ms')}ms")
        if note:
            text += f" 错误: {note}"
        if summary:
            text += f"\n输出:\n{summary}"
        if err:
            text += f"\nstderr:\n{err}"
        s._emit({"type": "script_result", "id": pid, "title": pending["title"],
                 "ok": result.get("ok"), "code": result.get("code")})
        if not s.busy:
            s.send(text + "\n请基于以上执行结果继续当前任务。")
        return {"ok": True, "result": result}

    @app.post("/api/tasks/{task:path}/scripts/{pid}/reject")
    def script_reject(task: str, pid: str, body: ScriptNoteIn) -> dict:
        from rangers.tools import script_run as sr
        ws = _ws_from(task)
        if sr.get_pending(ws, pid) is None:
            raise HTTPException(404, "待批脚本不存在或已处理")
        sr.update_pending(ws, pid, "rejected", note=body.note or "用户拒绝")
        try:
            repo = StateRepo(ws / DB_NAME)
            repo.add_event("script.rejected", {"id": pid})
            repo.close()
        except Exception:
            pass
        return {"ok": True}

    @app.get("/api/tasks/{task:path}/chat/stream")
    def chat_stream(task: str, after: int = 0, last_event_id: str | None = Header(default=None)):
        ws = _ws_from(task)
        s = STATE.session_for(ws)

        try:
            cursor = max(0, after, int(last_event_id or 0))
        except (ValueError, TypeError):
            raise HTTPException(400, "Invalid event cursor")

        def gen():
            nonlocal cursor
            idle = 0
            while True:
                events = s.log.read(cursor, chat_only=True)
                if not events:
                    idle += 1
                    if idle >= KEEPALIVE_SECONDS * 5:
                        idle = 0
                        yield ": keepalive\n\n"
                    if not s.busy:
                        yield f"data: {json.dumps({'type': 'done'})}\n\n"
                        return
                    time.sleep(0.2)
                    continue
                idle = 0
                for item in events:
                    cursor = item["seq"]
                    if "type" not in item:
                        continue
                    # A previous turn's terminal event must not close a resumed stream.
                    if item.get("type") == "done":
                        continue
                    yield f"id: {cursor}\ndata: {json.dumps(item, ensure_ascii=False)}\n\n"

        return StreamingResponse(gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache",
                                          "X-Accel-Buffering": "no"})

    @app.get("/api/tasks/{task:path}/findings/{finding_id}")
    def finding_detail(task: str, finding_id: str) -> dict:
        """漏洞详情: 概览 + 每条证据的请求/响应 + 验证结论 (给客户看的那个页面)。"""
        ws = _ws_from(task)
        repo = StateRepo(ws / DB_NAME)
        try:
            finding = repo.get_finding(finding_id)
            if finding is None:
                raise HTTPException(404, "发现不存在")
            try:
                evidence = json.loads(finding["evidence_json"] or "{}")
            except (TypeError, ValueError):
                evidence = {}
            items = []
            for item in (evidence.get("items") or [])[:8]:
                traffic_id = item.get("traffic")
                if not traffic_id:
                    continue
                row = repo.db.execute("SELECT * FROM traffic WHERE id=?", (traffic_id,)).fetchone()
                snap = repo.db.execute("SELECT * FROM request_snapshot WHERE traffic_id=?",
                                       (traffic_id,)).fetchone()
                if row is None:
                    continue
                request = {}
                if snap is not None:
                    try:
                        request = json.loads(snap["request_json"])
                    except (TypeError, ValueError):
                        request = {}
                body = bytes(snap["response_body"] or b"") if snap is not None else b""
                text = body.decode("utf-8", "replace")
                headers = request.get("headers") or {}
                if isinstance(headers, list):        # as_dict() 里是 [[k,v], ...]
                    headers = {str(k): str(v) for k, v in headers if isinstance(k, str)}
                items.append({
                    "label": item.get("label") or "",
                    "traffic_id": traffic_id,
                    "method": row["method"], "url": row["url"], "status": row["status"],
                    "elapsed_ms": snap["elapsed_ms"] if snap is not None else None,
                    "request": {
                        "headers": headers,
                        "body": str(request.get("body") or "")[:20000],
                    },
                    "response": {
                        "headers": json.loads(snap["response_headers_json"] or "{}")
                        if snap is not None else {},
                        "body": text[:20000], "truncated": len(text) > 20000,
                    },
                })
            verifications = [dict(r) for r in repo.db.execute(
                "SELECT technique, status, reason FROM verification_result"
                " WHERE finding_id=? ORDER BY id", (finding_id,)).fetchall()]
            node = repo.get_surface_node(finding["node_id"]) if finding["node_id"] else None
        finally:
            repo.close()
        return {
            "id": finding["id"], "title": finding["title"],
            "class": finding["vuln_class"], "severity": finding["severity"],
            "status": finding["status"], "node": finding["node_id"],
            "node_url": (json.loads(node["attrs_json"] or "{}").get("url") if node else None),
            "role": finding["role"], "created_at": finding["created_at"],
            "description": evidence.get("detail") or "",
            "items": items, "verifications": verifications,
        }

    @app.get("/api/tasks/{task:path}/preview")
    def task_preview(task: str, kind: str, ref: str) -> dict:
        """卡片点击后的只读预览: traffic=请求/响应, file=工作区文本/markdown。"""
        ws = _ws_from(task)
        if kind == "traffic":
            repo = StateRepo(ws / DB_NAME)
            try:
                snap = repo.db.execute("SELECT * FROM request_snapshot WHERE traffic_id=?",
                                       (ref,)).fetchone()
                row = repo.db.execute("SELECT * FROM traffic WHERE id=?", (ref,)).fetchone()
                note = None
                try:
                    found = repo.db.execute("SELECT note FROM traffic_note WHERE traffic_id=?",
                                            (ref,)).fetchone()
                    note = found["note"] if found else None
                except Exception:
                    note = None
            finally:
                repo.close()
            if snap is None or row is None:
                raise HTTPException(404, "流量不存在")
            try:
                request = json.loads(snap["request_json"])
            except (TypeError, ValueError):
                request = {}
            body = bytes(snap["response_body"] or b"")
            text = body.decode("utf-8", "replace")
            return {"kind": "traffic", "id": ref,
                    "title": f"{row['method']} {row['url']}",
                    "note": note, "status": row["status"],
                    "request": {"method": request.get("method"), "url": request.get("url"),
                                "headers": request.get("headers") or {},
                                "body": str(request.get("body") or "")[:20000]},
                    "response": {"headers": json.loads(snap["response_headers_json"] or "{}"),
                                 "body": text[:200000], "truncated": len(text) > 200000},
                    "elapsed_ms": snap["elapsed_ms"]}
        if kind == "approval":
            # 跳过申请: 点开卡片能看到完整理由, 也能当场决定 (卡片上的按钮被折叠/重放时用这条)。
            from rangers.core import waivers
            repo = StateRepo(ws / DB_NAME)
            try:
                waivers.ensure_tables(repo)
                row = repo.db.execute("SELECT * FROM skip_request WHERE id=?", (ref,)).fetchone()
                task = repo.get_task(row["task_id"]) if row is not None else None
            finally:
                repo.close()
            if row is None:
                raise HTTPException(404, "申请不存在")
            return {"kind": "approval", "id": ref, "status": row["status"],
                    "reason": row["reason"], "task_id": row["task_id"],
                    "task_title": task["title"] if task else None,
                    "role": task["role"] if task else None,
                    "task_status": task["status"] if task else None}
        if kind == "waiver":
            # 批量免测申请: 点开能看到证据摘要与影响范围, 也能当场决定。
            from rangers.core import waivers
            repo = StateRepo(ws / DB_NAME)
            try:
                waivers.ensure_tables(repo)
                row = repo.db.execute("SELECT * FROM waiver_request WHERE id=?", (ref,)).fetchone()
            finally:
                repo.close()
            if row is None:
                raise HTTPException(404, "申请不存在")
            try:
                evidence = json.loads(row["evidence"] or "{}")
                items = json.loads(row["item_ids"] or "[]")
            except (TypeError, ValueError):
                evidence, items = {}, []
            return {"kind": "waiver", "id": ref, "status": row["status"],
                    "vuln_class": row["vuln_class"], "reason": row["reason"],
                    "count": len(items), "items": items[:40],
                    "evidence": evidence, "requested_by": row["requested_by"]}
        if kind == "file":
            target = (ws / ref).resolve()
            if not target.is_relative_to(ws.resolve()) or not target.is_file():
                raise HTTPException(404, "文件不存在或不在工作区")
            data = target.read_bytes()[:400000]
            try:
                text = data.decode("utf-8")
                return {"kind": "file", "path": str(target), "text": text,
                        "truncated": target.stat().st_size > 400000}
            except UnicodeDecodeError:
                raise HTTPException(400, "二进制文件暂不支持预览")
        raise HTTPException(400, f"未知预览类型: {kind}")

    # ---- 设置: 全局模型厂商 (自定义 baseURL/api_key, /models 自动发现) ----

    @app.get("/api/settings/llm/providers")
    def settings_llm_providers() -> dict:
        from rangers.llm.provider_store import disabled_builtins, list_custom
        cfg = STATE.current_cfg()
        custom = list_custom()
        providers = []
        for name, p in cfg.llm.providers.items():
            key = cfg.llm.api_key(p) or ""
            providers.append({
                "name": name, "url": p.url,
                "api_key_set": bool(key),
                # 只回掩码: 界面要显示"已配置哪个 key", 但绝不把完整密钥吐回前端
                "key_hint": mask_secret(key),
                "key_source": "env" if (not (p.api_key or "").strip() and key) else "config",
                # 自定义厂商展示 store 里发现的全部模型; 内置厂商只有主/弱两个档
                "models": (custom.get(name, {}).get("models")
                           or list(dict.fromkeys([p.model] + ([p.weak_model] if p.weak_model else [])))),
                "wire_api": getattr(p, "wire_api", "chat") or "chat",
                "reasoning_effort": getattr(p, "reasoning_effort", "") or "",
                "source": "config" if name not in custom else "custom",
                # 内置厂商的 key 直接写回 rangers.toml (界面里能填, 不用手改文件)
                "can_set_key": name not in custom,
                "deletable": True,
                "config_file": str(find_config_file() or ""),
            })
        # 自定义厂商即使没进 cfg 也展示 (如解析失败时)
        for name, rec in custom.items():
            if not any(pr["name"] == name for pr in providers):
                providers.append({
                    "name": name, "url": rec.get("url", ""),
                    "api_key_set": bool(rec.get("api_key")),
                    "key_hint": mask_secret(rec.get("api_key") or ""),
                    "key_source": "store", "can_set_key": False,
                    "models": rec.get("models", []), "source": "custom",
                    "wire_api": rec.get("wire_api") or "chat",
                    "reasoning_effort": rec.get("reasoning_effort") or "",
                    "deletable": True,
                })
        return {"providers": providers,
                "ready": any(p["api_key_set"] for p in providers),
                "disabled_builtins": disabled_builtins(),
                "config_file": str(find_config_file() or "")}

    @app.get("/api/settings/knowledge")
    def settings_knowledge() -> dict:
        """知识包清单 (可装卸): 目录 = references/, 禁用状态存 ~/.rangers/knowledge.json。"""
        from rangers.core import knowledge_packs
        from rangers.core.frozen import references_dir
        return {"packs": knowledge_packs.list_packs(),
                "dir": str(references_dir()),
                "hint": "把知识目录放进 references/ 即自动成为一个包; 禁用后该包的知识不再进菜单、不可读取"}

    @app.post("/api/settings/knowledge/{pack}")
    def settings_knowledge_toggle(pack: str, body: KnowledgePackIn) -> dict:
        from rangers.core import knowledge_packs
        try:
            result = knowledge_packs.set_enabled(pack, body.enabled)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        STATE.invalidate_sessions()   # 提示词里的知识菜单要重建
        return result

    @app.post("/api/settings/llm/key")
    def settings_llm_key(body: LLMKeyIn) -> dict:
        """给**内置厂商**填/更新 API Key —— 写进 rangers.toml 的 [llm.providers.<名>]。

        打包版默认不带 key, 用户第一次必须能在界面里填 (否则只能手动改文件)。
        写回前先 tomllib 校验 + 备份 .bak, 绝不把配置写坏; 写完热重载 (下次对话即生效)。
        """
        name = (body.name or "").strip().lower()
        key = (body.api_key or "").strip()
        cfg = STATE.current_cfg()
        if not name:
            name = cfg.llm.default_provider
        if name not in cfg.llm.providers:
            raise HTTPException(400, f"未知厂商: {name}")
        if not key:
            raise HTTPException(400, "请填写 API Key")
        from rangers.llm.provider_store import list_custom

        if name in list_custom():
            # 自定义厂商的 key 存在全局 store 里 (与新增厂商同一套)
            from rangers.llm.provider_store import upsert

            rec = list_custom()[name]
            upsert(name, rec.get("url", ""), key, models=rec.get("models"),
                   wire_api=rec.get("wire_api"), reasoning_effort=rec.get("reasoning_effort"))
            STATE.current_cfg()
            return {"ok": True, "provider": name, "saved": "llm-providers.json"}

        path = find_config_file()
        if path is None:
            # 源码模式下可能还没建配置: 用内置模板落一份, 用户填的 key 才有地方放
            from rangers.config import DEFAULT_CONFIG_TEXT

            path = project_root() / CONFIG_FILENAME
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(DEFAULT_CONFIG_TEXT, encoding="utf-8")
            except OSError as exc:
                raise HTTPException(500, f"配置不可写: {path} ({exc})") from exc
        text = path.read_text(encoding="utf-8")
        new_text = _upsert_llm_api_key(text, name, key)
        try:                                   # 绝不把配置写坏: 先校验能解析, 再备份 + 落盘
            tomllib.loads(new_text)
        except tomllib.TOMLDecodeError as exc:
            raise HTTPException(500, f"写入会破坏配置 (已放弃): {exc}") from exc
        try:
            path.with_suffix(path.suffix + ".bak").write_text(text, encoding="utf-8")
            path.write_text(new_text, encoding="utf-8")
        except OSError as exc:
            raise HTTPException(500, f"配置不可写: {path} ({exc})") from exc
        STATE.current_cfg()                    # mtime 变了 → 立即热重载
        cfg = STATE.current_cfg()
        provider = cfg.llm.providers.get(name)
        return {"ok": True, "provider": name, "saved": str(path),
                "api_key_set": bool(cfg.llm.api_key(provider)) if provider else False,
                "key_hint": mask_secret(cfg.llm.api_key(provider) or "") if provider else ""}

    @app.post("/api/settings/llm/providers")
    def settings_llm_upsert(body: ProviderIn) -> dict:
        from rangers.llm.provider_store import list_custom, upsert
        builtin = [n for n in STATE.current_cfg().llm.providers
                   if n not in list_custom()]
        if body.name.strip().lower() in builtin:
            raise HTTPException(400, "与内置厂商重名, 换一个名字 (内置不可覆盖)")
        try:
            upsert(body.name, body.url, body.api_key,
                   wire_api=body.wire_api, reasoning_effort=body.reasoning_effort)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        STATE.current_cfg()  # 立即并入当前配置/会话
        return {"ok": True}

    @app.delete("/api/settings/llm/providers/{name}")
    def settings_llm_delete(name: str) -> dict:
        """任何厂商都能删: 自定义的从 store 移除; 内置/配置文件里的记墓碑(可恢复)。"""
        from rangers.llm.provider_store import disabled_builtins, hide_builtin, remove

        key = name.strip().lower()
        if remove(key):
            STATE.current_cfg()
            return {"ok": True, "removed": "custom"}
        if key in STATE.cfg.llm.providers or key in disabled_builtins():
            hide_builtin(key)
            STATE.current_cfg()
            return {"ok": True, "removed": "builtin"}
        raise HTTPException(404, "厂商不存在")

    @app.post("/api/settings/llm/providers/{name}/restore")
    def settings_llm_restore(name: str) -> dict:
        """恢复被删掉的内置厂商 (清墓碑 + 重新读配置)。"""
        from rangers.llm.provider_store import show_builtin

        if not show_builtin(name):
            raise HTTPException(404, "该厂商没有被删除")
        STATE.reload_cfg()
        return {"ok": True, "restored": name.strip().lower()}

    @app.post("/api/settings/llm/discover")
    def settings_llm_discover(body: DiscoverIn) -> dict:
        from rangers.llm.provider_store import discover, list_custom, upsert
        models = discover(body.url, body.api_key)
        saved = None
        if body.name:
            builtin = [n for n in STATE.current_cfg().llm.providers
                       if n not in list_custom()]
            if body.name.strip().lower() in builtin:
                raise HTTPException(400, "与内置厂商重名, 换一个名字 (内置不可覆盖)")
            try:
                upsert(body.name, body.url, body.api_key, models=models,
                       wire_api=body.wire_api, reasoning_effort=body.reasoning_effort)
                saved = body.name
            except ValueError as exc:
                raise HTTPException(400, str(exc))
            STATE.current_cfg()
        return {"ok": True, "saved": saved, "models": models[:200]}

    @app.post("/api/settings/llm/providers/{name}/discover")
    def settings_llm_provider_discover(name: str) -> dict:
        from rangers.llm.provider_store import discover, list_custom, upsert
        rec = list_custom().get(name.strip().lower())
        if not rec:
            raise HTTPException(404, "自定义厂商不存在 (内置只读, 不支持拉取)")
        try:
            models = discover(rec["url"], rec.get("api_key", ""))
            upsert(name, rec["url"], rec.get("api_key", ""), models=models)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        STATE.current_cfg()
        return {"ok": True, "models": models[:200]}

    # ---- HTTP 历史 + 重发器 (Burp/Yakit 式) ----

    @app.get("/api/tasks/{task:path}/http/entries")
    def http_entries(task: str, url: str = "", method: str = "", status: str = "",
                     req: str = "", resp: str = "", label: str = "",
                     severity: str = "", limit: int = 400) -> dict:
        from rangers.desktop import http_api
        ws = _ws_from(task)
        repo = StateRepo(ws / DB_NAME)
        try:
            return http_api.list_entries(repo, url=url, method=method, status=status,
                                         req=req, resp=resp, label=label,
                                         severity=severity, limit=limit)
        finally:
            repo.close()

    @app.get("/api/tasks/{task:path}/http/{tid}")
    def http_entry(task: str, tid: str) -> dict:
        from rangers.desktop import http_api
        ws = _ws_from(task)
        detail = http_api.entry_detail(ws, tid)
        if detail is None:
            raise HTTPException(404, "流量不存在")
        return detail

    @app.post("/api/tasks/{task:path}/passive/scan")
    def passive_scan(task: str, limit: int = 5000, include_js: bool = True) -> dict:
        """对历史流量补扫被动规则（老工作区/新增规则后用；新流量采集时已自动扫描）。

        `include_js=True` 时一并重扫已落盘的 JS（`evidence/js/`）—— 采集路径只扫
        头尾 32KB，落盘文件是对完整正文重扫，中间的密钥不会漏。
        """
        from rangers.core import passive
        from rangers.tools import jsanalyze
        ws = _ws_from(task)
        repo = StateRepo(ws / DB_NAME)
        try:
            out = passive.scan_all(repo, limit=limit)
            if include_js:
                out["js"] = jsanalyze.rescan_saved(repo, ws)
            return out
        finally:
            repo.close()

    # ---- 抓包代理: 浏览器/外部工具把 HTTP 代理指到这里, 流量直接进"流量"页 ----

    def _proxy_cfg_path() -> Path:
        return rangers_home() / "capture-proxy.json"

    def _proxy_default_port() -> int:
        try:
            data = json.loads(_proxy_cfg_path().read_text(encoding="utf-8"))
            return max(1, min(int(data.get("port") or 8081), 65535))
        except (OSError, ValueError, json.JSONDecodeError):
            return 8081

    @app.get("/api/tasks/{task:path}/proxy")
    def capture_proxy_state(task: str) -> dict:
        from rangers.tools.capture_proxy import CAPTURE
        ws = _ws_from(task)
        st = CAPTURE.status()
        if st.get("ws"):
            try:
                st["mine"] = Path(st["ws"]).resolve() == ws.resolve()
            except OSError:
                st["mine"] = False
        else:
            st["mine"] = False
        st["default_port"] = _proxy_default_port()
        return st

    @app.post("/api/tasks/{task:path}/proxy")
    def capture_proxy_start(task: str, body: CaptureProxyIn) -> dict:
        from rangers.tools.capture_proxy import CAPTURE
        ws = _ws_from(task)
        port = max(1, min(int(body.port or 8081), 65535))
        result = CAPTURE.start(ws, port=port)
        if not result.get("ok"):
            raise HTTPException(400, result.get("error") or "代理启动失败")
        try:
            _proxy_cfg_path().parent.mkdir(parents=True, exist_ok=True)
            _proxy_cfg_path().write_text(json.dumps({"port": port}), encoding="utf-8")
        except OSError:
            pass
        return {**result, "mine": True, "default_port": port,
                "hint": f"把浏览器/系统的 HTTP 代理设为 {result['host']}:{result['port']}，"
                        "明文 HTTP 会完整入库；HTTPS 只记录 CONNECT（不解密）"}

    @app.post("/api/tasks/{task:path}/proxy/stop")
    def capture_proxy_stop(task: str) -> dict:
        """停止抓包代理。

        注意: 不能用 DELETE `/proxy` —— `DELETE /api/tasks/{task:path}` (删任务) 是
        贪婪匹配, 会把 "/proxy" 吃掉当任务路径, 请求根本到不了这里。
        """
        from rangers.tools.capture_proxy import CAPTURE
        _ws_from(task)
        return CAPTURE.stop()

    @app.get("/api/tasks/{task:path}/repeaters")
    def repeaters_get(task: str) -> dict:
        from rangers.desktop import http_api
        ws = _ws_from(task)
        return {"tabs": http_api.load_tabs(ws)}

    @app.put("/api/tasks/{task:path}/repeaters")
    def repeaters_put(task: str, body: RepeaterTabsIn) -> dict:
        from rangers.desktop import http_api
        ws = _ws_from(task)
        http_api.save_tabs(ws, body.tabs)
        return {"ok": True}

    @app.post("/api/tasks/{task:path}/repeater/send")
    def repeater_send(task: str, body: HttpSendIn) -> dict:
        """raw 重发(手动调试器): 默认 force — 不做 scope/审批/危险路径拦截, 像 Burp Repeater
        可发任意目标; 发送仍落 traffic/证据(来源 repeater) 供审计。"""
        from rangers.desktop import http_api
        ws = _ws_from(task)
        cfg = STATE.current_cfg()
        repo = StateRepo(ws / DB_NAME)
        try:
            result = http_api.send_raw(repo, ws, cfg, body.raw, purpose=body.purpose, force=True)
        finally:
            repo.close()
        if result.get("blocked"):
            return {"ok": False, "blocked": True, "reason": result["reason"]}
        if result.get("error"):
            return {"ok": False, "error": result["error"]}
        return {"ok": True, "tid": result["traffic_id"], "status": result["status"],
                "elapsed_ms": result.get("elapsed_ms")}

    # ---- 🖥 内嵌浏览器 (AI 可操作, 画面流) ----

    def _browser_slot(task: str):
        from rangers.tools.browser_live import BROWSER
        ws = _ws_from(task)
        key = str(ws)
        return ws, key, BROWSER

    def _audit(ws, kind: str, payload: dict) -> None:
        """浏览器动作审计: 写任务事件流 (🖥 操作全程可查/可回放)。"""
        try:
            repo = StateRepo(ws / DB_NAME)
            try:
                repo.add_event(kind, payload)
            finally:
                repo.close()
        except Exception:
            pass

    def _browser_ui_path() -> Path:
        return rangers_home() / "browser-ui.json"

    def _browser_ui_settings() -> dict:
        try:
            data = json.loads(_browser_ui_path().read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def _save_browser_ui(data: dict) -> None:
        path = _browser_ui_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")

    @app.get("/api/tasks/{task:path}/browser/state")
    def browser_state(task: str) -> dict:
        ws, key, br = _browser_slot(task)
        if not br.available():
            return {"available": False, "reason": "playwright 未安装 (pip install playwright)"}
        st = br.state(key)
        repo = StateRepo(ws / DB_NAME)
        try:
            run = repo.get_run()
            target = run["target_url"] if run else None
        finally:
            repo.close()
        return {"available": True, "started": st is not None,
                "url": st["url"] if st else None, "title": st["title"] if st else "",
                "target_url": target}

    @app.get("/api/settings/browser/ui")
    def settings_browser_ui_get() -> dict:
        data = _browser_ui_settings()
        return {"headed": bool(data.get("headed", True))}

    @app.post("/api/settings/browser/ui")
    def settings_browser_ui_post(body: BrowserUiIn) -> dict:
        from rangers.tools.browser_live import BROWSER
        _save_browser_ui({"headed": body.headed})
        BROWSER.configure(headed=body.headed)
        return {"ok": True, "headed": body.headed}

    @app.post("/api/tasks/{task:path}/browser/open")
    def browser_open(task: str, body: BrowserOpenIn | None = None) -> dict:
        from rangers.tools.browser_live import BROWSER
        ws, key, br = _browser_slot(task)
        # 真窗口模式: 弹出可见浏览器 (像真 Chrome, 可直接手点; AI 同时驱动)。
        # 流量页的「打开内置浏览器」显式要 headed=True —— 这个按钮是给人用的,
        # 不该被"无头"设置悄悄吞掉。
        want = (body.headed if body is not None and body.headed is not None
                else _browser_ui_settings().get("headed", True))
        br.configure(headed=bool(want))
        repo = StateRepo(ws / DB_NAME)
        try:
            run = repo.get_run()
            target = (run["target_url"] if run else None) or "about:blank"
        finally:
            repo.close()
        try:
            slot = br.ensure_page(key, ws, capture=True, target_url=target)
        except Exception as exc:
            raise HTTPException(500, f"启动浏览器失败: {exc}")
        return {"ok": True, "url": slot.url, "title": slot.title, "headed": bool(want)}

    @app.get("/api/tasks/{task:path}/browser/frame")
    def browser_frame(task: str) -> dict:
        _, key, br = _browser_slot(task)
        if br.state(key) is None:
            return {"started": False}
        try:
            return {"started": True, **br.screenshot(key)}
        except Exception as exc:
            raise HTTPException(500, str(exc))

    @app.post("/api/tasks/{task:path}/browser/action")
    def browser_action(task: str, body: BrowserActionIn) -> dict:
        ws, key, br = _browser_slot(task)
        kw = {}
        for f in ("x", "y", "index", "text", "key", "dx", "dy", "delay"):
            v = getattr(body, f)
            if v is not None:
                kw[f] = v
        try:
            result = br.action(key, body.kind, **kw)
            if result.get("error"):
                raise HTTPException(400, result["error"])
            _audit(ws, "browser.action",
                   {"kind": body.kind, "url": result.get("url") or kw.get("url")})
            return {"ok": True, "url": result.get("url")}
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(400, str(exc))

    @app.post("/api/tasks/{task:path}/browser/navigate")
    def browser_navigate(task: str, body: BrowserNavigateIn) -> dict:
        ws, key, br = _browser_slot(task)
        try:
            result = br.navigate(key, body.url)
            if result.get("blocked"):
                return result
            _audit(ws, "browser.navigate", {"url": body.url})
            return result
        except Exception as exc:
            raise HTTPException(400, str(exc))

    @app.post("/api/tasks/{task:path}/browser/session/export")
    def browser_session_export(task: str, body: BrowserSessionIn) -> dict:
        ws, key, br = _browser_slot(task)
        try:
            r = br.session_export(key, body.session, identity=body.identity or None)
        except Exception as exc:
            raise HTTPException(400, str(exc))
        _audit(ws, "browser.session-export", {"session": body.session})
        return r

    @app.post("/api/tasks/{task:path}/browser/session/import")
    def browser_session_import(task: str, body: BrowserSessionIn) -> dict:
        ws, key, br = _browser_slot(task)
        try:
            r = br.session_import(key, body.session)
        except Exception as exc:
            raise HTTPException(400, str(exc))
        _audit(ws, "browser.session-import", {"session": body.session})
        return r

    @app.post("/api/tasks/{task:path}/browser/session/clear")
    def browser_session_clear(task: str) -> dict:
        ws, key, br = _browser_slot(task)
        r = br.session_clear(key)
        _audit(ws, "browser.session-clear", {})
        return r

    BROWSER_WALK_PROMPT = (
        "【浏览器走查·信息收集】(上游平台 桥渗透模式) 用内嵌浏览器把目标的主要可见功能"
        "逐一遍历并摸清:\n"
        "1) browse_navigate 到目标首页;\n"
        "2) 反复 browse_snapshot, 找出还没访问过的可点目标(链接/按钮/tab/菜单/分页),"
        " 用 browse_click 按序号点进去, 新页面继续 snapshot;\n"
        "3) 表单: 用 browse_fill 填合理测试值(账号可用 admin/test 等授权测试凭据)再继续;\n"
        "4) 危险动作绝不触发: 目标含 注销/退出登录/删除/重置/支付/转账/登出 等字样,"
        " 或路径匹配 /logout /delete /reset /payment /transfer 的一律跳过;\n"
        "5) 每次浏览产生的请求已自动进入 📡历史 与 攻击面, 无需手工登记;"
        " 每次行动前先用一句话说明你接下来要点什么/填什么(≤40字)再调用工具;\n"
        "6) 当连续两轮 browse_snapshot 都没有新可点目标时结束;\n"
        "7) 最后总结: 走查到的页面/功能清单, 登录入口与字段, 会话状态,"
        " 以及哪些功能还需要登录态或 dirsearch 才能覆盖, 写成简短清单。"
    )

    @app.post("/api/tasks/{task:path}/browser/walkthrough")
    def browser_walkthrough(task: str) -> dict:
        """一键: 让 AI 以浏览器走查模式做信息收集 (人在真窗口/画面里看着它点)。"""
        ws = _ws_from(task)
        s = STATE.session_for(ws)
        if s.busy:
            return {"ok": False, "error": "对话忙(可能在走查/测试中), 稍后再发起"}
        s.set_mode(True)
        res = s.send(BROWSER_WALK_PROMPT, auto=True)
        if not res.get("ok"):
            return {"ok": False, "error": res.get("error", "启动走查失败")}
        return {"ok": True, "workflow": True}

    @app.post("/api/tasks/{task:path}/browser/snapshot")
    def browser_snapshot(task: str) -> dict:
        _, key, br = _browser_slot(task)
        if br.state(key) is None:
            return {"started": False}
        try:
            return {"started": True, **br.snapshot(key)}
        except Exception as exc:
            raise HTTPException(500, str(exc))

    @app.post("/api/tasks/{task:path}/browser/close")
    def browser_close(task: str) -> dict:
        _, key, br = _browser_slot(task)
        br.close(key)
        return {"ok": True}

    # ---- 🖥 浏览器内核: 自带 (playwright chromium) / 系统兜底 ----

    @app.get("/api/settings/browser")
    def settings_browser_status() -> dict:
        from rangers.tools.browser_live import BROWSER
        return {**BROWSER.engine_status(), "install": dict(STATE.browser_install)}

    @app.get("/api/settings/command-rules")
    def command_rules_list() -> dict:
        from rangers.core import command_rules
        return {"rules": command_rules.load()}

    @app.post("/api/settings/command-rules")
    def command_rules_upsert(body: CommandRuleIn) -> dict:
        from rangers.core import command_rules
        try:
            rule = command_rules.upsert(body.model_dump())
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"ok": True, "rule": rule}

    @app.delete("/api/settings/command-rules/{rule_id}")
    def command_rules_delete(rule_id: str) -> dict:
        from rangers.core import command_rules
        if not command_rules.delete(rule_id):
            raise HTTPException(404, "规则不存在")
        return {"ok": True}

    @app.post("/api/settings/browser/install")
    def settings_browser_install() -> dict:
        st = STATE.browser_install
        if st["running"]:
            return {"ok": False, "error": "内核安装进行中"}
        import subprocess

        from rangers.core.frozen import bundled_browser_available, is_frozen

        def _install_cmd() -> list[str]:
            """打包模式没有 python 解释器可用: 直接用包内 playwright 驱动的 node CLI 下载。

            安装包已经把 chromium 打进去了 (bundled_browser_available()), 所以这条路径
            只在用户手工删了 browsers/ 目录时才会走到。
            """
            if is_frozen():
                from playwright._impl._driver import compute_driver_executable

                node, cli = compute_driver_executable()
                return [str(node), str(cli), "install", "chromium"]
            return [sys.executable, "-m", "playwright", "install", "chromium"]

        def worker():
            st["running"] = True
            st["done"] = False
            st["ok"] = None
            st["log"] = []
            try:
                st["log"].append(f"内置内核: {'已随包携带' if bundled_browser_available() else '需要下载'}")
                env = dict(os.environ)
                from rangers.core.frozen import browsers_dir

                if is_frozen():
                    env.setdefault("PLAYWRIGHT_BROWSERS_PATH", str(browsers_dir()))
                proc = subprocess.Popen(
                    _install_cmd(),
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                    encoding="utf-8", errors="replace", env=env,
                    creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
                for line in proc.stdout:
                    st["log"].append(line.rstrip())
                    if len(st["log"]) > 60:
                        st["log"] = st["log"][-60:]
                code = proc.wait()
                st["ok"] = code == 0
            except Exception as exc:
                st["ok"] = False
                st["log"].append(f"安装异常: {exc}")
            finally:
                st["running"] = False
                st["done"] = True

        threading.Thread(target=worker, daemon=True).start()
        return {"ok": True}

    # ---- UI ----

    @app.get("/", response_class=FileResponse)
    def index():
        return FileResponse(UI_DIR / "index.html", headers=_UI_CACHE_HEADERS)

    @app.get("/{asset}", response_class=FileResponse)
    def asset(asset: str):
        f = UI_DIR / asset
        if not f.is_file():
            raise HTTPException(404)
        return FileResponse(f, headers=_UI_CACHE_HEADERS)

    return app
