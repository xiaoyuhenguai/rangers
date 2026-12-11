"""JS 审计: 对已落盘的前端 bundle 做"机械筛块 + 弱模型判定"。

为什么不是"把整包丢给模型":
- 1MB bundle 美化后几万行, 整读超上下文, 结论还全是"疑似";
- 结论必须是**带文件/行号/片段的假设**, 否则没法复核, 也没法转成验证动作。

纪律:
- 只在规则预命中的块上花模型调用 (secrets/dom sink/postMessage/权限字段/可逆加密);
- 同一文件 (hash 相同) 只审一次; 同一 (文件, 类型, 片段) 只落一条;
- 模型输出必须带行号, 解析不出来就丢弃 —— 不猜。
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path

MODEL = None            # 测试可注入
MAX_FILE_BYTES = 4_000_000
CHUNK_LINES = 200
MAX_CHUNK_CHARS = 24_000
SNIPPET_CAP = 300

ISSUE_TYPES = {
    "hardcoded-secret", "dom-sink", "postmessage", "authz-hint",
    "crypto-weak", "internal-url", "debug-leak",
}

# 规则预筛: 命中任一才把这一块送模型 (纯 JS 工具函数没有审计价值)
CANDIDATE_RULES: tuple[tuple[str, re.Pattern], ...] = (
    ("secret", re.compile(r"(api[_-]?key|secret|token|passwd|password|pwd)\s*[:=]\s*['\"][^'\"]{6,}['\"]", re.I)),
    ("dom-sink", re.compile(r"\.innerHTML\s*=|\.outerHTML\s*=|document\.write\s*\(|\beval\s*\(|new\s+Function\s*\(")),
    ("postmessage", re.compile(r"addEventListener\s*\(\s*['\"]message|\.postMessage\s*\(")),
    ("authz", re.compile(r"\b(roleId|tenantId|siteId|orgId|deptId|userId|userType)\b\s*[:=]", re.I)),
    ("crypto", re.compile(r"\batob\s*\(|\bbtoa\s*\(|\bmd5\b|\bencrypt\b|\bsign\s*[:=]", re.I)),
    ("internal-url", re.compile(r"https?://(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|127\.0\.0\.1)")),
    ("debug", re.compile(r"\bdebugger\b|console\.log\s*\([^)]*(token|password|secret)", re.I)),
)

PROMPT = """你是前端 JavaScript 安全审计员。只判断"这段代码本身能确定的问题", 不要推测后端。

文件: {name}
范围: 第 {start}-{end} 行
规则预命中的线索: {hits}

代码：
{code}

只输出 JSON 数组 (没有问题就输出 []), 每个元素:
{"type": "hardcoded-secret|dom-sink|postmessage|authz-hint|crypto-weak|internal-url|debug-leak",
 "severity": "high|medium|low",
 "line": 本块内相对行号(从 1 开始),
 "snippet": "对应代码, 不超过 200 字",
 "why": "一句话: 为什么是问题, 以及需要到哪个接口/参数上验证",
 "confidence": 0 到 1 之间的小数}

要求:
- 没有具体行号和代码片段就不要输出;
- 前端"隐藏按钮/菜单"不算问题, 除非决定了后端行为;
- 硬编码密钥要指出用途 (登录/签名/第三方 API)。"""


def _hash_bytes(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()[:16]


def _id_for(*parts: str) -> str:
    return hashlib.sha1("|".join(parts).encode("utf-8", "replace")).hexdigest()[:16]


def split_lines(code: str) -> str:
    """把压缩成一行的 bundle 拆成可切块的行 (引号感知, 不切坏字符串)。

    只是为了让行号有意义、切块不改语义; 不做真正的美化 (不依赖外部库)。
    """
    out: list[str] = []
    quote = ""
    escape = False
    for char in code:
        out.append(char)
        if quote:
            if escape:
                escape = False
            elif char == "\\":
                escape = True
            elif char == quote:
                quote = ""
            continue
        if char in "\"'`":
            quote = char
            continue
        if char in ";}":
            out.append("\n")
    return "".join(out)


def chunks_of(text: str, size: int = CHUNK_LINES):
    lines = text.splitlines()
    for start in range(0, len(lines), size):
        block = lines[start:start + size]
        body = "\n".join(block)
        if len(body) > MAX_CHUNK_CHARS:
            body = body[:MAX_CHUNK_CHARS]
        yield start + 1, start + len(block), body


def rule_hits(text: str) -> list[str]:
    return [name for name, pattern in CANDIDATE_RULES if pattern.search(text)]


def _parse_json_array(text: str) -> list[dict]:
    text = (text or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?|```$", "", text, flags=re.M).strip()
    start, end = text.find("["), text.rfind("]")
    if start < 0 or end <= start:
        return []
    try:
        data = json.loads(text[start:end + 1])
    except (TypeError, ValueError):
        return []
    return [item for item in data if isinstance(item, dict)]


def _clean(item: dict, start: int, end: int, span: int) -> dict | None:
    kind = str(item.get("type") or "").strip()
    if kind not in ISSUE_TYPES:
        return None
    try:
        rel = int(item.get("line"))
    except (TypeError, ValueError):
        return None
    if rel < 1 or rel > span:
        return None
    snippet = str(item.get("snippet") or "").strip()[:SNIPPET_CAP]
    if not snippet:
        return None
    try:
        confidence = float(item.get("confidence"))
    except (TypeError, ValueError):
        confidence = 0.5
    severity = str(item.get("severity") or "medium").lower()
    return {"type": kind, "line": start + rel - 1,
            "snippet": snippet, "why": str(item.get("why") or "")[:300],
            "severity": severity if severity in ("high", "medium", "low") else "medium",
            "confidence": max(0.0, min(1.0, confidence))}


def _ask(model, name: str, start: int, end: int, body: str, hits: list[str]) -> list[dict]:
    from langchain_core.messages import HumanMessage, SystemMessage
    prompt = (PROMPT.replace("{name}", name).replace("{start}", str(start))
              .replace("{end}", str(end)).replace("{hits}", ", ".join(hits))
              .replace("{code}", body))
    reply = model.invoke([SystemMessage(content="Only output JSON."),
                          HumanMessage(content=prompt)])
    return _parse_json_array(str(getattr(reply, "content", "") or ""))


def audit_workspace(repo, ws: Path, cfg=None, *, model=None, max_files: int = 10,
                    budget_chunks: int = 12, max_seconds: float = 120.0) -> dict:
    """审 `<ws>/evidence/js/*.js`; 返回统计与本次新落库的假设。"""
    model = model or MODEL
    if model is None and cfg is not None:
        try:
            from rangers.llm.factory import get_fast_model
            model = get_fast_model(cfg)
        except Exception:
            model = None
    directory = Path(ws) / "evidence" / "js"
    files = sorted(directory.glob("*.js")) if directory.is_dir() else []
    # 审计产物 (*.pretty.js) 也是 .js, 不排除的话下一轮会审自己的产物, 越滚越多。
    files = [f for f in files if not f.name.endswith(".pretty.js")
             and f.stat().st_size <= MAX_FILE_BYTES][:max_files]

    stats = {"files": len(files), "chunks": 0, "findings": 0, "skipped_cached": 0,
             "no_model": model is None, "by_type": {}, "items": []}
    deadline = time.monotonic() + max_seconds
    for path in files:
        raw = path.read_bytes()
        digest = _hash_bytes(raw)
        cached = repo.db.execute(
            "SELECT file_hash FROM js_audit_cache WHERE file=?", (path.name,)).fetchone()
        if cached is not None and cached["file_hash"] == digest:
            stats["skipped_cached"] += 1
            continue
        text = raw.decode("utf-8", "replace")
        pretty = split_lines(text)
        pretty_path = path.with_suffix(".pretty.js")
        try:
            pretty_path.write_text(pretty, encoding="utf-8")
        except OSError:
            pretty_path = path
        for start, end, body in chunks_of(pretty):
            if stats["chunks"] >= budget_chunks or time.monotonic() > deadline:
                break
            hits = rule_hits(body)
            if not hits:
                continue
            stats["chunks"] += 1
            if model is None:
                continue
            try:
                raw_items = _ask(model, path.name, start, end, body, hits)
            except Exception:
                continue
            for item in raw_items:
                clean = _clean(item, start, end, end - start + 1)
                if clean is None:
                    continue
                audit_file = (str(pretty_path.relative_to(Path(ws)))
                              if pretty_path.is_relative_to(Path(ws)) else str(pretty_path))
                evidence = f"{audit_file}#L{clean['line']}"
                row_id = _id_for(path.name, clean["type"], clean["snippet"])
                cur = repo.db.execute(
                    "INSERT OR IGNORE INTO js_audit(id,file,url,file_hash,audit_file,line,"
                    "issue_type,severity,confidence,snippet,note,evidence,status,created_at)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,'hypothesis',?)",
                    (row_id, path.name, None, digest, audit_file, clean["line"],
                     clean["type"], clean["severity"], clean["confidence"],
                     clean["snippet"], clean["why"], evidence, time.strftime("%Y-%m-%dT%H:%M:%S")))
                if cur.rowcount:
                    stats["findings"] += 1
                    stats["by_type"][clean["type"]] = stats["by_type"].get(clean["type"], 0) + 1
                    stats["items"].append({"id": row_id, "type": clean["type"],
                                           "severity": clean["severity"],
                                           "line": clean["line"], "evidence": evidence,
                                           "why": clean["why"][:120]})
        repo.db.execute(
            "INSERT INTO js_audit_cache(file,file_hash,audit_file,chunks,audited_at)"
            " VALUES (?,?,?,?,?) ON CONFLICT(file) DO UPDATE SET"
            " file_hash=excluded.file_hash, audit_file=excluded.audit_file,"
            " chunks=excluded.chunks, audited_at=excluded.audited_at",
            (path.name, digest, str(pretty_path.name), stats["chunks"],
             time.strftime("%Y-%m-%dT%H:%M:%S")))
        repo.db.commit()
    repo.add_event("js.audit", {k: v for k, v in stats.items() if k != "items"})
    stats["items"] = stats["items"][:10]
    return stats


def pending(ws, repo=None) -> list[dict]:
    """还没处理过的 bundle (既没审计、也没明确跳过)。只回名字和大小。"""
    directory = Path(ws) / "evidence" / "js"
    if not directory.is_dir():
        return []
    done = set()
    if repo is not None:
        try:
            done = {row[0] for row in repo.db.execute("SELECT file FROM js_audit_cache")}
        except Exception:
            done = set()
    else:
        import sqlite3
        db_path = Path(ws) / "pentest-state.sqlite"
        if db_path.is_file():
            try:
                conn = sqlite3.connect(str(db_path))
                try:
                    done = {row[0] for row in conn.execute("SELECT file FROM js_audit_cache")}
                finally:
                    conn.close()
            except sqlite3.Error:
                done = set()
    out = []
    for path in sorted(directory.glob("*.js")):
        if path.name.endswith(".pretty.js") or path.name in done:
            continue
        out.append({"file": path.name, "bytes": path.stat().st_size})
    return out


def skip_file(repo, ws, file: str, reason: str) -> dict:
    """"这个 bundle 不值得审" —— 要写理由, 否则下次还被提示。"""
    file = Path(str(file)).name
    reason = str(reason or "").strip()
    if not reason:
        return {"ok": False, "error": "跳过需要理由 (会进审计记录)"}
    path = Path(ws) / "evidence" / "js" / file
    if not path.is_file():
        return {"ok": False, "error": f"文件不存在: {file}"}
    repo.db.execute(
        "INSERT INTO js_audit_cache(file,file_hash,audit_file,chunks,audited_at,note)"
        " VALUES (?,?,?,?,?,?) ON CONFLICT(file) DO UPDATE SET"
        " note=excluded.note, audited_at=excluded.audited_at",
        (file, _hash_bytes(path.read_bytes()), None, 0,
         time.strftime("%Y-%m-%dT%H:%M:%S"), reason[:200]))
    repo.db.commit()
    repo.add_event("js.audit_skipped", {"file": file, "reason": reason[:200]})
    return {"ok": True, "file": file, "skipped": True}


def list_findings(repo, *, status: str = "hypothesis", limit: int = 30) -> list[dict]:
    rows = repo.db.execute(
        "SELECT * FROM js_audit WHERE status=? ORDER BY"
        " CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, line LIMIT ?",
        (status, limit)).fetchall()
    return [dict(r) for r in rows]
