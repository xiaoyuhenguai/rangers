"""HTTP 历史 + 重发器 后端逻辑 (Burp/Yakit 式, 任务工作区级)。

数据来源全部是任务工作区已落盘的 traffic + request_snapshot (完整请求/响应快照与
原始字节), 不额外采集; 重发走 raw 保真通道 (rangers.tools.raw_replay), 发出后
作为新 traffic 回落到同一历史, 共用 scope/审批/证据纪律。
"""
from __future__ import annotations

import base64
import json
import time
from pathlib import Path
from urllib.parse import urlsplit

from rangers.core.requests import Request, render_raw
from rangers.core.state import StateRepo
from rangers.core.traffic import load_request

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


TEXT_SCAN_CAP = 50_000        # 正文检索最多翻这么多行 (没有索引, 给个上限防止卡死)


def _request_text(request_json: str) -> str:
    """请求可搜索文本: 尽量还原成原始报文 (方法/URL/头/正文)。

    正文在 request_json 里是 base64, 直接对 JSON 做 LIKE 搜不到正文里的中文,
    所以这里解码后渲染; 解码失败就退回原始 JSON (URL/头仍然可搜)。
    """
    try:
        return render_raw(Request.from_dict(json.loads(request_json))).decode("utf-8", "replace")
    except Exception:
        return request_json or ""


def _response_text(body) -> str:
    return bytes(body).decode("utf-8", "replace") if body is not None else ""


def list_entries(repo: StateRepo, *, url: str = "", method: str = "", status: str = "",
                 req: str = "", resp: str = "", label: str = "", severity: str = "",
                 limit: int = 500) -> dict:
    """列表 + 过滤, 搜索能翻到 500 条以前的全部历史。

    以前先取最新 400 条再在内存里筛: 列表只有 400 条, 搜索也只在最新这 400 条里找,
    更早的流量根本搜不到。现在:
    - 结构条件 (URL/方法/状态/备注/严重度) 下推到 SQL;
    - 正文条件 (请求/响应原文) 按 rowid 倒序分页翻库, 解 base64 后匹配 ——
      语义和以前一致, 只是不再被"最新 400 条"截断;
    - 列表默认只显示最近 `limit` 条 (界面 500); 排序用 rowid, 因为 traffic.id
      是随机 uuid, 按 id 排等于乱序。
    """
    where: list[str] = []
    params: list = []
    if url:
        where.append("t.url LIKE ?")
        params.append(f"%{url}%")
    if method:
        where.append("UPPER(t.method) = ?")
        params.append(method.strip().upper())
    if status:
        where.append("CAST(t.status AS TEXT) = ?")
        params.append(str(status).strip())
    if label:
        where.append("EXISTS (SELECT 1 FROM passive_hit p WHERE p.traffic_id=t.id"
                     " AND (p.name LIKE ? OR p.category LIKE ?))")
        params.extend([f"%{label}%", f"%{label}%"])
    if severity == "any":
        where.append("EXISTS (SELECT 1 FROM passive_hit p WHERE p.traffic_id=t.id)")
    elif severity:
        floor = SEVERITY_ORDER.get(severity.lower())
        if floor is not None:
            names = [k for k, v in SEVERITY_ORDER.items() if v >= floor]
            where.append("EXISTS (SELECT 1 FROM passive_hit p WHERE p.traffic_id=t.id"
                         f" AND lower(p.severity) IN ({','.join('?' for _ in names)}))")
            params.extend(names)
    base_sql = ("SELECT t.rowid AS rid, t.id, t.method, t.url, t.host, t.path, t.status,"
                "       t.source, t.created_at, s.response_body, s.request_json "
                "FROM traffic t LEFT JOIN request_snapshot s ON s.traffic_id = t.id")
    cap = max(1, min(int(limit or 500), 5000))
    needle_req = req.lower()
    needle_resp = resp.lower()
    out: list[dict] = []
    scanned = 0
    cursor_rowid: int | None = None
    page_size = cap if not (needle_req or needle_resp) else 2000
    while len(out) < cap and scanned < TEXT_SCAN_CAP:
        sql = base_sql
        query = list(params)
        clauses = list(where)
        if cursor_rowid is not None:
            clauses.append("t.rowid < ?")
            query.append(cursor_rowid)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY t.rowid DESC LIMIT ?"
        query.append(page_size)
        rows = repo.db.execute(sql, tuple(query)).fetchall()
        if not rows:
            break
        for r in rows:
            scanned += 1
            cursor_rowid = r["rid"]
            if needle_req and needle_req not in _request_text(r["request_json"] or "{}").lower():
                continue
            if needle_resp and needle_resp not in _response_text(r["response_body"]).lower():
                continue
            out.append({
                "tid": r["id"], "method": r["method"], "url": r["url"], "host": r["host"],
                "path": r["path"], "status": r["status"], "source": r["source"],
                "created_at": r["created_at"],
                "resp_len": len(r["response_body"]) if r["response_body"] is not None else None,
            })
            if len(out) >= cap:
                break
        if len(rows) < page_size:
            break
    from rangers.core import passive
    labels = passive.labels_for(repo, [item["tid"] for item in out])
    for item in out:
        item["labels"] = labels.get(item["tid"], [])
    return {"items": out, "count": len(out), "filtered": bool(where or needle_req or needle_resp),
            "scanned": scanned}


def _read_raw_file(ws: Path, evidence_dir: str | None, name: str) -> bytes | None:
    if not evidence_dir:
        return None
    try:
        path = (Path(ws) / evidence_dir / name).resolve()
        if path.is_relative_to(Path(ws)) and path.is_file():
            return path.read_bytes()[:2_000_000]
    except OSError:
        pass
    return None


def _decode_body(body: bytes, headers, status: int) -> tuple[str, str | None]:
    """响应正文 → 可读文本: 先按 content-encoding 解压, 再按 charset/内容探测解码。

    返回 (text, used_encoding); 二进制内容给提示不硬解。
    """
    import gzip
    import zlib
    from urllib.parse import parse_qsl  # noqa: F401
    hdrs = {k.lower(): v for k, v in (headers or [])}
    encoding = (hdrs.get("content-encoding") or "").strip().lower()
    payload = body or b""
    # 1) 解压 (httpx iter_raw 存的是未解压字节)
    try:
        if encoding == "gzip" or payload[:2] == b"\x1f\x8b":
            payload = gzip.decompress(payload)
        elif encoding == "deflate":
            payload = zlib.decompress(payload)
        elif encoding == "br":
            try:
                import brotli
                payload = brotli.decompress(payload)
            except Exception:
                return ("[br 压缩正文, 环境未装 brotli — 用 raw 视图/b64 查看]\n", "br")
    except Exception:
        pass  # 头声明但解压失败 → 按原始字节走文本解码
    # 1.5) 二进制嗅探: 明确二进制 content-type 或字节特征 → 不硬解文本
    ctype = hdrs.get("content-type") or ""
    binary_ct = ctype.split(";")[0].strip().lower() in (
        "image/png", "image/jpeg", "image/gif", "image/webp", "image/x-icon",
        "image/svg+xml", "application/octet-stream", "application/zip",
        "application/x-gzip", "application/pdf", "application/x-www-form-urlencoded",
        "font/woff2", "video/mp4", "audio/mpeg", "multipart/form-data")
    binary_byte = bool(payload) and (
        b"\x00" in payload[:512]
        or sum(1 for b in payload[:512] if b < 9 or 13 < b < 32) > 8)
    if binary_ct or binary_byte:
        import base64
        return (f"[二进制正文 {len(payload)} 字节 (已解压) — 原始字节见 Hex 视图]\n"
                + base64.b64encode(payload[:4000]).decode("ascii") if payload else
                f"[空正文 {len(payload)} 字节]", "base64")
    # 2) charset 优先
    charset = None
    for part in ctype.split(";"):
        part = part.strip()
        if part.lower().startswith("charset="):
            charset = part.split("=", 1)[1].strip().strip('"')
            break
    candidates = []
    if charset:
        candidates.append(charset)
    candidates += ["utf-8", "utf-8-sig", "gb18030", "latin-1"]
    for cs in candidates:
        try:
            return payload.decode(cs), cs
        except (UnicodeDecodeError, LookupError):
            continue
    # 兜底: 极少见字节, 给 b64
    import base64
    return (f"[无法按文本解码 {len(payload)} 字节 — 见 Hex 视图]\n"
            + base64.b64encode(payload[:4000]).decode("ascii"), "base64")


def _split_head_body(raw: bytes) -> tuple[bytes, bytes]:
    """按首个 CRLFCRLF 拆 response.raw: (头部字节, 正文字节)。无分隔时整体当正文。"""
    idx = raw.find(b"\r\n\r\n")
    if idx == -1:
        return b"", raw
    return raw[:idx], raw[idx + 4:]


def _headers_from_raw(head_raw: bytes) -> tuple[list[tuple[str, str]], str]:
    """头部字节 → [(k,v), ...] + 起始行 (如 HTTP/1.1 200 OK)。"""
    lines = head_raw.decode("latin-1", "replace").split("\r\n")
    status_line = lines[0] if lines else ""
    headers = []
    for line in lines[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            headers.append((k.strip(), v.strip()))
    return headers, status_line


def entry_detail(ws: Path, tid: str) -> dict | None:
    repo = StateRepo(Path(ws) / "pentest-state.sqlite")
    try:
        row = repo.db.execute(
            "SELECT t.*, s.request_json, s.response_body, s.response_headers_json, "
            "s.elapsed_ms, s.raw_request_path, s.raw_response_path "
            "FROM traffic t LEFT JOIN request_snapshot s ON s.traffic_id=t.id WHERE t.id=?",
            (tid,)).fetchone()
        from rangers.core import passive
        passive_hits = passive.hits_for(repo, tid) if row is not None else []
        # 「被动扫描」分类视图: 用同一套规则重新收集**全部命中值**（不只第一条证据），
        # 与 Burp 被动插件的"分类 + #/信息 表格"结构对齐。按需对单个包计算, 不进采集路径。
        passive_groups: list[dict] = []
        if row is not None:
            try:
                from rangers.core.traffic import load_request
                request = load_request(repo, tid)
            except (ValueError, OSError):
                request = None
            if request is not None:
                try:
                    headers = json.loads(row["response_headers_json"] or "[]")
                except (ValueError, TypeError):
                    headers = []
                body = bytes(row["response_body"]) if row["response_body"] is not None else b""
                passive_groups = passive.group_hits(
                    passive.scan_entry(request, row["status"], headers, body, collect=True))
    finally:
        repo.close()
    if row is None:
        return None
    request_raw = None
    raw_file = _read_raw_file(ws, row["evidence_dir"], "request.raw")
    if raw_file is not None:
        request_raw = raw_file
    elif row["raw_request_path"]:
        try:
            request_raw = (Path(ws) / row["raw_request_path"]).read_bytes()[:2_000_000]
        except OSError:
            request_raw = None
    if request_raw is None and row["request_json"]:
        try:
            request_raw = render_raw(Request.from_dict(json.loads(row["request_json"])))
        except Exception:
            pass
    response_raw = None
    raw_file = _read_raw_file(ws, row["evidence_dir"], "response.raw")
    if raw_file is not None:
        response_raw = raw_file
    elif row["raw_response_path"]:
        try:
            response_raw = (Path(ws) / row["raw_response_path"]).read_bytes()[:2_000_000]
        except OSError:
            response_raw = None
    body = bytes(row["response_body"]) if row["response_body"] is not None else b""
    if response_raw is None:
        head = f"HTTP/1.1 {row['status'] or 0}\r\n"
        try:
            headers = json.loads(row["response_headers_json"] or "[]")
            head += "\r\n".join(f"{k}: {v}" for k, v in headers) + "\r\n"
        except Exception:
            pass
        response_raw = (head + "\r\n").encode("utf-8", "replace") + body
    def _b64(b):
        return base64.b64encode(b).decode("ascii") if b else ""
    # 解码视图: 请求/响应按编码解成可读文本 (响应需先解 content-encoding)
    resp_headers, _status_line = _headers_from_raw(
        _split_head_body(response_raw or b"")[0]) if response_raw else ([], "")
    resp_head, resp_payload = _split_head_body(response_raw or b"")
    resp_text, resp_enc = _decode_body(resp_payload, resp_headers, row["status"])
    resp_head_txt = resp_head.decode("utf-8", "replace") if resp_head else ""
    resp_view = (resp_head_txt + "\r\n\r\n" + resp_text) if resp_head else resp_text
    req_view = (request_raw or b"").decode("utf-8", "replace")
    return {
        "tid": tid,
        "method": row["method"], "url": row["url"], "status": row["status"],
        "source": row["source"], "created_at": row["created_at"],
        "elapsed_ms": row["elapsed_ms"],
        "req_raw": (request_raw or b"").decode("latin-1", "replace"),
        "req_b64": _b64(request_raw or b""),
        "req_view": req_view,
        "resp_raw": (response_raw or b"").decode("latin-1", "replace"),
        "resp_b64": _b64(response_raw or b""),
        "resp_view": resp_view,
        "resp_encoding": resp_enc,
        "resp_len": len(response_raw or b""),
        "passive_hits": passive_hits,
        "passive_groups": passive_groups,
    }


def send_raw(repo, ws: Path, cfg, raw_text: str, *, purpose: str = "domain testing",
             force: bool = False) -> dict:
    """重发器发送: 文本 → raw 字节(优先 latin-1, 回退 utf-8) → raw replay。

    force=True (重发器默认): 手动调试通道, 不做 scope/审批/危险路径拦截 —
    像 Burp Repeater 一样可发任意目标; 发送仍落 traffic+证据(来源 repeater) 供审计。
    """
    raw = _to_bytes(raw_text)
    from rangers.tools.raw_replay import replay
    from rangers.core.requests import parse_raw
    try:
        req = parse_raw(raw)  # origin-form 需 Host
    except Exception as exc:
        return {"blocked": True, "reason": f"请求格式无法解析: {exc}"}
    guard = None
    if force:
        class _Allow:
            def check(self, method, url, **kw):
                from types import SimpleNamespace
                return SimpleNamespace(allowed=True, reason="repeater manual send")
        guard = _Allow()
    return replay(repo, ws, cfg, req, raw=raw, purpose=purpose, guard=guard)


def _to_bytes(raw_text: str) -> bytes:
    try:
        return raw_text.encode("latin-1")
    except UnicodeEncodeError:
        return raw_text.encode("utf-8")


# ---- 重发器页签持久化 (ws/repeaters.json) ----

def load_tabs(ws: Path) -> list[dict]:
    try:
        data = json.loads((Path(ws) / "repeaters.json").read_text(encoding="utf-8"))
        if isinstance(data, list):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return []


def save_tabs(ws: Path, tabs: list[dict]) -> None:
    clean = []
    for t in (tabs or []):
        if not isinstance(t, dict) or not t.get("id"):
            continue
        clean.append({"id": str(t["id"]), "name": str(t.get("name") or "")[:60],
                      "raw": str(t.get("raw") or "")[:200_000],
                      "updated": t.get("updated") or time.time()})
    (Path(ws) / "repeaters.json").write_text(
        json.dumps(clean, ensure_ascii=False), encoding="utf-8")


def default_name_for(raw_text: str) -> str:
    line = (raw_text or "").splitlines()[0] if raw_text else ""
    parts = line.split()
    if len(parts) >= 2:
        return f"{parts[0]} {parts[1]}"
    return "新请求"
