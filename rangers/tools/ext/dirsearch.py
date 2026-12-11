from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlparse

from rangers.config import RangersConfig
from rangers.core.scope import ScopeGuard
from rangers.core.state import StateRepo
from rangers.tools.ext.runner import ApprovalRequired, run_tool
from rangers.tools.http_client import build_client, send

PURPOSE = "content discovery"


def parse_dirsearch_json(text: str) -> list[dict]:
    """容忍多种 dirsearch JSON 形态: [{path,status}] 或 {path: {status}}。"""
    if not text.strip():
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    hits: list[dict] = []
    if isinstance(data, list):
        for row in data:
            if isinstance(row, dict) and row.get("path"):
                hits.append({"path": row["path"], "status": int(row.get("status") or 0)})
    elif isinstance(data, dict) and isinstance(data.get("results"), list):
        # 新版/改版 dirsearch: {"results": [{"path": ..., "status": ...}, ...]}
        for row in data["results"]:
            if isinstance(row, dict) and row.get("path"):
                hits.append({"path": row["path"], "status": int(row.get("status") or 0)})
    elif isinstance(data, dict):
        for path, info in data.items():
            status = info.get("status") if isinstance(info, dict) else info
            hits.append({"path": path, "status": int(status or 0)})
    return hits


def discover(repo: StateRepo, ws: Path, cfg: RangersConfig, url: str, *,
             guard: ScopeGuard | None = None, extensions: str = "php,html,js,json,txt",
             threads: int = 10, timeout: int = 600, exclude_status: str = "400,404,500") -> dict:
    """dirsearch 目录扫描 (P3 审批);命中经 send() 重探回灌为可重放流量 + surface 节点。"""
    if not cfg.ext.dirsearch:
        raise ApprovalRequired("dirsearch 未配置 (rangers.toml [ext] dirsearch)")
    approval = repo.find_valid_approval("P3", PURPOSE)
    if approval is None:
        raise ApprovalRequired(
            "P3 审批缺失 — rangers approvals grant <workspace> P3 --purpose 'content discovery'")

    out_file = ws / "traffic" / "dirsearch.json"
    out_file.parent.mkdir(parents=True, exist_ok=True)
    argv = ["-u", url, "-o", str(out_file), "--format", "json", "-t", str(threads),
            "-x", exclude_status, "-e", extensions, "--quiet", "--no-color"]
    res = run_tool(cfg.ext.dirsearch, argv, timeout=timeout)
    repo.consume_approval(approval["id"])
    if not res["ok"]:
        return {"ok": False, "error": res.get("error") or res["stderr"][:300] or
                f"exit {res['code']}", "hits": 0}
    hits = parse_dirsearch_json(out_file.read_text(encoding="utf-8", errors="replace")
                                if out_file.is_file() else res["stdout"])
    # 只留真实页面: 去掉 4xx/5xx 和扫描器自带的穿越 payload (路径含 .. 或反斜杠,
    # 服务端统一 301, 会污染结果并把重探 URL 弄坏)。
    hits = [h for h in hits if h["status"] and h["status"] < 400
            and ".." not in h["path"] and "\\" not in h["path"]]

    client = build_client(cfg)
    guard = guard or ScopeGuard(repo, cfg.runtime.dangerous_path_regex,
                                                enforce=cfg.runtime.scope_enforce)
    base = urlparse(url)
    new_nodes = 0
    reprobed = 0
    try:
        for hit in hits[:200]:
            # dirsearch 输出的是 "admin/" 这种相对形态, 必须补前导斜杠, 否则拼出的
            # URL 会变成 host:portadmin/ (整轮重探全被 ValueError 跳过)。
            hit_path = hit["path"] if hit["path"].startswith("/") else "/" + hit["path"]
            hit_url = f"{base.scheme}://{base.netloc}{hit_path}"
            try:
                probe = send(repo, ws, cfg, "GET", hit_url, purpose=PURPOSE,
                             guard=guard, client=client)
            except ValueError:
                continue          # 非法 URL (穿越/畸形路径), 跳过而不是整轮崩
            if probe.get("blocked") or probe.get("error"):
                continue
            reprobed += 1
            host = (urlparse(hit_url).hostname or "").lower()
            node_id = f"route:{host}:GET:{urlparse(hit_url).path}"
            if repo.add_surface_node(node_id, "route", method="GET", url=hit_url,
                                     attrs={"path": urlparse(hit_url).path,
                                            "discovered_by": "dirsearch",
                                            "status": probe.get("status")}):
                if repo.get_coverage(node_id) is None:
                    repo.set_coverage(node_id, "untested")
                new_nodes += 1
    finally:
        client.close()
    repo.add_event("dirsearch.done", {"url": url, "hits": len(hits),
                                      "reprobed": reprobed, "new_nodes": new_nodes})
    return {"ok": True, "hits": len(hits), "reprobed": reprobed, "new_nodes": new_nodes}
