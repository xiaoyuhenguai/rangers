from __future__ import annotations

import xml.etree.ElementTree as ET

from rangers.config import RangersConfig
from rangers.core.state import StateRepo
from rangers.tools.ext.runner import ApprovalRequired, run_tool

PURPOSE = "port scan"


def parse_nmap_xml(text: str) -> list[dict]:
    """nmap -oX 输出 → [{port, protocol, service}];解析失败返回空。"""
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return []
    out: list[dict] = []
    for port in root.iter("port"):
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue
        service = port.find("service")
        out.append({
            "port": int(port.get("portid") or 0),
            "protocol": port.get("protocol") or "tcp",
            "service": (service.get("name") if service is not None else "") or "",
        })
    return sorted(out, key=lambda p: p["port"])


def scan_ports(repo: StateRepo, cfg: RangersConfig, host: str, *,
               ports: str = "F", timeout: int = 600) -> dict:
    """nmap 端口扫描 (P4 审批);开放端口建 port surface 节点。"""
    if not cfg.ext.nmap:
        raise ApprovalRequired("nmap 未配置 (rangers.toml [ext] nmap)")
    approval = repo.find_valid_approval("P4", PURPOSE)
    if approval is None:
        raise ApprovalRequired(
            "P4 审批缺失 — rangers approvals grant <workspace> P4 --purpose 'port scan'")

    res = run_tool(cfg.ext.nmap, [host, "-p", ports, "--open", "-oX", "-", "-Pn"],
                   timeout=timeout)
    repo.consume_approval(approval["id"])
    if not res["ok"]:
        return {"ok": False, "error": res.get("error") or res["stderr"][:300] or
                f"exit {res['code']}", "ports": []}
    found = parse_nmap_xml(res["stdout"])
    added = 0
    for p in found:
        if p["port"] and repo.add_surface_node(
                f"port:{host}:{p['port']}", "port", url=None,
                attrs={"port": p["port"], "protocol": p["protocol"],
                       "service": p["service"], "state": "open"}):
            added += 1
    repo.add_event("nmap.done", {"host": host, "open_ports": len(found), "added": added,
                                 "detail": found[:50]})
    return {"ok": True, "ports": found, "added": added}
