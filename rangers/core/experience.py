"""跨工作区经验库: 只沉淀"结论型"判断, 按目标指纹召回, 默认只注入 top-3。

为什么不是"把对话都存下来":
- 上下文会被撑爆, 且会把 A 站的结论带进 B 站;
- 真正的收益来自少量高信号条目 (某产品的默认口令位置、某 WAF 的拦截特征),
  不是语料量。

纪律:
- 写入必须带可核查证据 (traffic/finding/task id), 不收"模型觉得";
- 一条 ≤ 200 字, 固定字段 (condition/lesson/tags/evidence);
- 召回按标签+关键词打分, 只回 top-N, 且带 hits/misses;
- 被反证两次 (misses-hits>=2) 或长期没命中 → 归档, 不删, 可人工恢复。
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
from pathlib import Path

from rangers.core.paths import rangers_home

MAX_CONDITION = 200
MAX_LESSON = 300
ARCHIVE_MISS_MARGIN = 2
ARCHIVE_IDLE_DAYS = 90


def store_path() -> Path:
    """全局经验库 (跨工作区); 测试可用 RANGERS_HOME 指到临时目录。"""
    return rangers_home() / "experience.sqlite"


def _connect() -> sqlite3.Connection:
    path = store_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    # 多个工作区可能同时读写这个全局库: 给等待时间 + WAL, 避免 "database is locked"
    conn = sqlite3.connect(str(path), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS experience (
            id TEXT PRIMARY KEY,
            condition TEXT NOT NULL,
            lesson TEXT NOT NULL,
            tags TEXT,
            evidence TEXT,
            source_ws TEXT,
            hits INTEGER DEFAULT 0,
            misses INTEGER DEFAULT 0,
            status TEXT DEFAULT 'active',
            created_at TEXT,
            updated_at TEXT,
            last_hit_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_experience_status ON experience(status);
    """)
    conn.commit()
    return conn


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip().lower()


def _key(condition: str, lesson: str) -> str:
    return hashlib.sha1((_norm(condition) + "|" + _norm(lesson)).encode("utf-8")).hexdigest()[:16]


def _row_out(row) -> dict:
    def _json(value, default):
        try:
            return json.loads(value or default)
        except (TypeError, ValueError):
            return default

    return {"id": row["id"], "condition": row["condition"], "lesson": row["lesson"],
            "tags": _json(row["tags"], []), "evidence": _json(row["evidence"], []),
            "source_ws": row["source_ws"], "hits": row["hits"], "misses": row["misses"],
            "status": row["status"], "created_at": row["created_at"],
            "last_hit_at": row["last_hit_at"]}


def add(condition: str, lesson: str, *, tags: list[str] | None = None,
        evidence: list[str] | None = None, source_ws: str = "") -> dict:
    """写入一条经验; 同 (condition, lesson) 去重, 返回已有条目。"""
    condition = str(condition or "").strip()[:MAX_CONDITION]
    lesson = str(lesson or "").strip()[:MAX_LESSON]
    evidence = [str(e).strip() for e in (evidence or []) if str(e).strip()]
    if not condition or not lesson:
        return {"ok": False, "error": "condition 与 lesson 都必须填写"}
    if not evidence:
        return {"ok": False, "error": "必须带可核查证据 (traffic_id / finding id / task id)"}
    ident = _key(condition, lesson)
    clean_tags = sorted({_norm(t) for t in (tags or []) if _norm(t)})
    conn = _connect()
    try:
        existing = conn.execute("SELECT * FROM experience WHERE id=?", (ident,)).fetchone()
        if existing is not None:
            return {"ok": True, "id": ident, "duplicate": True,
                    "experience": _row_out(existing)}
        now = _now()
        conn.execute(
            "INSERT INTO experience(id,condition,lesson,tags,evidence,source_ws,status,"
            "created_at,updated_at) VALUES (?,?,?,?,?,?,'active',?,?)",
            (ident, condition, lesson, json.dumps(clean_tags, ensure_ascii=False),
             json.dumps(evidence, ensure_ascii=False), source_ws, now, now))
        conn.commit()
        row = conn.execute("SELECT * FROM experience WHERE id=?", (ident,)).fetchone()
        return {"ok": True, "id": ident, "experience": _row_out(row)}
    finally:
        conn.close()


def _score(item: dict, tags: set[str], words: list[str]) -> float:
    hit_tags = len(set(item["tags"]) & tags)
    text = _norm(item["condition"] + " " + item["lesson"] + " " + " ".join(item["tags"]))
    hit_words = sum(1 for w in words if w and w in text)
    return hit_tags * 3 + hit_words * 2 + min(item["hits"], 5) * 0.2 - item["misses"] * 0.5


def search(query: str = "", *, tags: list[str] | None = None, limit: int = 8,
           include_archived: bool = False) -> list[dict]:
    """按关键词/标签检索; 中文用子串匹配 (FTS 对中文分词不可靠)。"""
    words = [w.lower() for w in re.split(r"[\s,，]+", str(query or "")) if w.strip()]
    tag_set = {_norm(t) for t in (tags or []) if _norm(t)}
    sql = "SELECT * FROM experience"
    if not include_archived:
        sql += " WHERE status='active'"
    conn = _connect()
    try:
        rows = [_row_out(r) for r in conn.execute(sql)]
    finally:
        conn.close()
    scored = []
    for item in rows:
        if words or tag_set:
            if _score(item, tag_set, words) <= 0:
                continue
        scored.append((_score(item, tag_set, words), item))
    scored.sort(key=lambda pair: pair[0], reverse=True)
    return [item for _score_value, item in scored[:max(1, int(limit))]]


def technologies_of(repo) -> list[str]:
    """当前工作区的技术指纹 (作为召回标签)。"""
    out = []
    try:
        for node in repo.list_surface_nodes(kind="technology"):
            try:
                attrs = json.loads(node["attrs_json"] or "{}")
            except (TypeError, ValueError):
                attrs = {}
            name = str(attrs.get("name") or node["id"] or "").strip()
            if name:
                out.append(name.lower())
    except Exception:
        return []
    return sorted(set(out))


def recall(repo, *, limit: int = 3) -> list[dict]:
    """当前目标可用的 top-N 经验 (给提示词用, 必须短)。"""
    tags = technologies_of(repo)
    if not tags:
        return []
    return search(tags=tags, limit=limit)


def record_hit(experience_id: str) -> bool:
    conn = _connect()
    try:
        cur = conn.execute(
            "UPDATE experience SET hits=hits+1, last_hit_at=?, updated_at=? WHERE id=?",
            (_now(), _now(), experience_id))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def record_miss(experience_id: str, *, note: str = "") -> dict:
    """被反证: 计数 +1; 差值到阈值就归档 (不删, 可人工恢复)。"""
    conn = _connect()
    try:
        row = conn.execute("SELECT * FROM experience WHERE id=?", (experience_id,)).fetchone()
        if row is None:
            return {"ok": False, "error": "经验不存在"}
        misses = int(row["misses"] or 0) + 1
        hits = int(row["hits"] or 0)
        archive = (misses - hits) >= ARCHIVE_MISS_MARGIN
        conn.execute(
            "UPDATE experience SET misses=?, status=?, updated_at=? WHERE id=?",
            (misses, "archived" if archive else row["status"], _now(), experience_id))
        conn.commit()
        return {"ok": True, "misses": misses, "archived": archive}
    finally:
        conn.close()


def prune(idle_days: int = ARCHIVE_IDLE_DAYS) -> dict:
    """归档两类: 被反证两次以上的; 长期没人用且从未命中过的。"""
    cutoff = time.strftime("%Y-%m-%dT%H:%M:%S",
                           time.localtime(time.time() - idle_days * 86400))
    conn = _connect()
    try:
        by_miss = conn.execute(
            "UPDATE experience SET status='archived', updated_at=?"
            " WHERE status='active' AND (misses - hits) >= ?", (_now(), ARCHIVE_MISS_MARGIN))
        by_idle = conn.execute(
            "UPDATE experience SET status='archived', updated_at=?"
            " WHERE status='active' AND hits=0 AND COALESCE(last_hit_at, created_at) < ?",
            (_now(), cutoff))
        conn.commit()
        return {"archived_by_miss": by_miss.rowcount, "archived_by_idle": by_idle.rowcount}
    finally:
        conn.close()


def format_block(entries: list[dict]) -> str:
    """拼成提示词里的一小段 (硬上限: 3 条 × 100 字)。"""
    lines = []
    for item in entries[:3]:
        lesson = item["lesson"][:100]
        cond = item["condition"][:60]
        lines.append(f"- [{cond}] {lesson}")
    return "\n".join(lines)


def stats() -> dict:
    conn = _connect()
    try:
        row = conn.execute(
            "SELECT COUNT(*) AS total,"
            " SUM(CASE WHEN status='active' THEN 1 ELSE 0 END) AS active"
            " FROM experience").fetchone()
        return {"total": row["total"] or 0, "active": row["active"] or 0,
                "store": str(store_path())}
    finally:
        conn.close()


def prompt_block(repo) -> str:
    """提示词里那一小段 (≤3 条); 没有匹配经验时返回空串。"""
    try:
        entries = recall(repo, limit=3)
        if not entries:
            return ""
        total = int(stats().get("active") or 0)
    except Exception:
        return ""
    block = ("\n\n# 过往经验 (跨项目, 仅供参考; 与本目标实测冲突时以实测为准)\n"
             + format_block(entries))
    rest = total - len(entries)
    if rest > 0:
        block += f"\n(另有 {rest} 条同类经验, 用 experience_search 按需查)"
    return block
