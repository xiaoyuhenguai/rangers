"""案件归档类工具: 流量检索/备注/绑定 + 聊天卡片 + 自动送重发器。

给"漏洞流量展示"这类收尾 agent 用: 它不需要发包, 只需要把已有证据整理成
"哪条漏洞 → 哪几条流量 → 在重发器里叫什么", 并用卡片推到聊天里。
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from urllib.parse import urlsplit

from langchain_core.tools import tool
from langchain_core.tools import StructuredTool

MAX_ROWS = 50


def _ensure_tables(repo) -> None:
    repo.db.executescript("""
        CREATE TABLE IF NOT EXISTS traffic_note (
            traffic_id TEXT PRIMARY KEY,
            note TEXT,
            updated_at REAL
        );
        CREATE TABLE IF NOT EXISTS finding_traffic (
            finding_id TEXT,
            traffic_id TEXT,
            step INTEGER,
            note TEXT,
            PRIMARY KEY (finding_id, traffic_id)
        );
    """)
    repo.db.commit()


def _raw_request(snapshot_row) -> str:
    """把抓到的请求还原成重发器里的 raw 文本。"""
    try:
        req = json.loads(snapshot_row["request_json"])
    except (TypeError, ValueError):
        return ""
    url = str(req.get("url") or "")
    parts = urlsplit(url)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    headers = req.get("headers") or {}
    lines = [f"{req.get('method') or 'GET'} {path} HTTP/1.1"]
    if not any(str(k).lower() == "host" for k in headers):
        lines.append(f"Host: {parts.netloc}")
    for key, value in headers.items():
        if str(key).lower() in ("content-length",):
            continue
        lines.append(f"{key}: {value}")
    body = req.get("body") or ""
    if body:
        lines.append(f"Content-Length: {len(str(body).encode('utf-8'))}")
    return "\r\n".join(lines) + "\r\n\r\n" + (str(body) if body else "")


def make_case_tools(repo, ws, cfg) -> list:
    ws = Path(ws)
    _ensure_tables(repo)

    def traffic_list(query: str = "", host: str = "", method: str = "",
                     status: int = 0, limit: int = 20) -> dict:
        """列已抓到的流量 (按 URL/主机/方法/状态码过滤), 返回 id + 一行摘要。

        用于"这个漏洞对应哪几条流量"的检索; 只读, 不发新包。
        """
        sql = ("SELECT t.id, t.method, t.url, t.status, t.created_at, n.note "
               "FROM traffic t LEFT JOIN traffic_note n ON n.traffic_id=t.id WHERE 1=1")
        args: list = []
        if query:
            sql += " AND t.url LIKE ?"
            args.append(f"%{query}%")
        if host:
            sql += " AND t.host LIKE ?"
            args.append(f"%{host}%")
        if method:
            sql += " AND t.method = ?"
            args.append(method.upper())
        if status:
            sql += " AND t.status = ?"
            args.append(int(status))
        sql += " ORDER BY t.created_at DESC LIMIT ?"
        args.append(max(1, min(int(limit or 20), MAX_ROWS)))
        rows = [dict(r) for r in repo.db.execute(sql, args)]
        for row in rows:
            row["url"] = str(row["url"])[:200]
            try:
                row["created_at"] = time.strftime("%H:%M:%S",
                                                  time.localtime(float(row["created_at"])))
            except (TypeError, ValueError):
                row["created_at"] = ""
        return {"ok": True, "count": len(rows), "traffic": rows}

    def traffic_annotate(traffic_id: str, note: str) -> dict:
        """给一条流量写备注 (重发器标签标题与报告引用都用它)。"""
        tid = str(traffic_id or "").strip()
        if not tid:
            return {"ok": False, "error": "traffic_id 不能为空"}
        if not repo.db.execute("SELECT 1 FROM traffic WHERE id=?", (tid,)).fetchone():
            return {"ok": False, "error": f"流量不存在: {tid}"}
        _ensure_tables(repo)
        repo.db.execute("INSERT INTO traffic_note(traffic_id,note,updated_at) VALUES (?,?,?) "
                        "ON CONFLICT(traffic_id) DO UPDATE SET note=excluded.note, updated_at=excluded.updated_at",
                        (tid, str(note)[:500], time.time()))
        repo.db.commit()
        return {"ok": True, "traffic_id": tid, "note": str(note)[:500]}

    def finding_traffic_link(finding_id: str, links: list[dict]) -> dict:
        """把漏洞与它对应的流量绑定 (step 从 1 开始, 可带备注)。"""
        fid = str(finding_id or "").strip()
        if not fid:
            return {"ok": False, "error": "finding_id 不能为空"}
        if not any(f["id"] == fid for f in repo.list_findings()):
            return {"ok": False, "error": f"finding 不存在: {fid}"}
        _ensure_tables(repo)
        saved = []
        for item in (links or [])[:20]:
            tid = str((item or {}).get("traffic_id") or "").strip()
            if not tid:
                continue
            if not repo.db.execute("SELECT 1 FROM traffic WHERE id=?", (tid,)).fetchone():
                continue
            repo.db.execute("INSERT INTO finding_traffic(finding_id,traffic_id,step,note) "
                            "VALUES (?,?,?,?) ON CONFLICT(finding_id,traffic_id) DO UPDATE SET "
                            "step=excluded.step, note=excluded.note",
                            (fid, tid, int(item.get("step") or 1), str(item.get("note") or "")[:300]))
            saved.append(tid)
        repo.db.commit()
        return {"ok": True, "finding_id": fid, "linked": saved}

    def repeater_open(traffic_id: str, name: str = "") -> dict:
        """把某条流量自动送进重发器 (写好标签名), 不需要人工点击。"""
        tid = str(traffic_id or "").strip()
        row = repo.db.execute("SELECT * FROM request_snapshot WHERE traffic_id=?", (tid,)).fetchone()
        if row is None:
            return {"ok": False, "error": f"流量不存在或没有请求快照: {tid}"}
        raw = _raw_request(row)
        if not raw:
            return {"ok": False, "error": "无法还原请求原文"}
        from rangers.desktop import http_api
        note = ""
        try:
            found = repo.db.execute("SELECT note FROM traffic_note WHERE traffic_id=?", (tid,)).fetchone()
            note = (found["note"] if found else "") or ""
        except Exception:
            pass
        tabs = http_api.load_tabs(ws)
        tab_id = f"r{int(time.time() * 1000):x}"
        tabs.append({"id": tab_id, "name": (name or note or http_api.default_name_for(raw))[:60],
                     "raw": raw, "updated": time.time()})
        http_api.save_tabs(ws, tabs[-40:])
        return {"ok": True, "traffic_id": tid, "repeater_tab": tab_id,
                "name": (name or note or "")[:60]}

    def present_card(kind: str, title: str, ref: str = "", subtitle: str = "",
                     to_repeater: bool = True) -> dict:
        """在聊天里推一张卡片 (kind: traffic/file/finding/report/table)。

        traffic 卡片默认会把该流量自动送进重发器 (to_repeater=True), 用户点卡片
        在右侧抽屉预览。返回的 card 字段由运行时广播成聊天事件。
        """
        kind = str(kind or "traffic").strip().lower()
        if kind not in ("traffic", "file", "finding", "report", "table"):
            return {"ok": False, "error": f"未知卡片类型: {kind}"}
        card = {"kind": kind, "title": str(title or "")[:120],
                "subtitle": str(subtitle or "")[:200], "ref": str(ref or "")[:400]}
        if kind == "traffic":
            tid = str(ref or "").strip()
            row = repo.db.execute("SELECT method,url,status FROM traffic WHERE id=?", (tid,)).fetchone()
            if row is None:
                return {"ok": False, "error": f"流量不存在: {tid}"}
            card["subtitle"] = card["subtitle"] or f"{row['method']} {row['url'][:120]} · {row['status']}"
            if to_repeater:
                result = repeater_open(tid, title)
                if result.get("ok"):
                    card["repeater_tab"] = result["repeater_tab"]
                    card["sent_to_repeater"] = True
        return {"ok": True, "card": card,
                "hint": "卡片已推送; 用户点击会在右侧抽屉打开预览"}

    return [
        StructuredTool.from_function(traffic_list),
        StructuredTool.from_function(traffic_annotate),
        StructuredTool.from_function(finding_traffic_link),
        StructuredTool.from_function(repeater_open),
        StructuredTool.from_function(present_card),
    ]
