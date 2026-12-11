from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

SCHEMA_PATH = Path(__file__).parent / "schema.sql"

# 加权覆盖: plan 项终态 → 结论强度权重 (口径与 core/completion 对齐)。
ITEM_WEIGHTS: dict[str, float] = {
    "tested": 1.0,        # 有 positive/negative 判定
    "inapplicable": 0.6,  # 有证据的不适用 (合法终态, 结论强度较弱)
    "waived": 0.6,        # 用户显式豁免
}
WEAK_ASSET_THRESHOLD = 0.6  # 资产分数低于此值即标注"弱覆盖" (仅呈现, 不阻断)

# 触发器的挂载点: 只对终态/高价值事件查表, 避免每个 event 都多一次 DB 连接。
_TRIGGER_EVENT_KINDS = {
    "finding.created", "finding.confirmed", "finding.verification",
    "task.done", "task.timeout", "task.rework", "tool.finished",
}


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_id(prefix: str = "") -> str:
    raw = uuid.uuid4().hex[:12]
    return f"{prefix}-{raw}" if prefix else raw


class _SnapshotCursor:
    """Eagerly materialized cursor: rows are fetched while the lock is held,
    so later fetchone/fetchall/iteration never races another thread's write."""

    def __init__(self, cur: sqlite3.Cursor):
        self._rows = cur.fetchall()
        self._pos = 0
        self.rowcount = cur.rowcount
        self.lastrowid = cur.lastrowid
        self.description = cur.description

    def fetchone(self):
        if self._pos >= len(self._rows):
            return None
        row = self._rows[self._pos]
        self._pos += 1
        return row

    def fetchall(self):
        rest = self._rows[self._pos:]
        self._pos = len(self._rows)
        return rest

    def __iter__(self):
        return iter(self.fetchall())


class _LockedConnection:
    """Per-call locking proxy so one connection can serve domain-parallel threads.

    execute() holds the lock through fetchall (snapshot), commit/executescript
    hold it for the whole call — no statement-cache or cursor-lifetime races.
    """

    def __init__(self, conn: sqlite3.Connection):
        self._conn = conn
        self._lock = threading.RLock()

    def execute(self, sql: str, params: Any = ()) -> _SnapshotCursor:
        with self._lock:
            return _SnapshotCursor(self._conn.execute(sql, params))

    def executescript(self, script: str) -> None:
        with self._lock:
            self._conn.executescript(script)

    def commit(self) -> None:
        with self._lock:
            self._conn.commit()

    def rollback(self) -> None:
        with self._lock:
            self._conn.rollback()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __getattr__(self, name: str):
        return getattr(self._conn, name)

    def __setattr__(self, name: str, value):
        if name.startswith("_"):
            super().__setattr__(name, value)
        else:
            setattr(self._conn, name, value)


class StateRepo:
    def __init__(self, db_path: Path | str):
        self.db_path = Path(db_path)
        self.db = _LockedConnection(
            sqlite3.connect(str(db_path), check_same_thread=False))
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self._migrate()

    def _migrate(self) -> None:
        from rangers.core.migrations import migrate
        migrate(self.db._conn, self.db_path, SCHEMA_PATH.read_text(encoding="utf-8"))

    def close(self) -> None:
        self.db.close()

    # ---- run ----

    def create_run(self, target_url: str, platform: str = "web") -> str:
        run_id = new_id("run")
        now = utcnow()
        self.db.execute(
            "INSERT INTO run (id, target_url, platform, created_at, updated_at) VALUES (?,?,?,?,?)",
            (run_id, target_url, platform, now, now),
        )
        self.db.commit()
        return run_id

    def get_run(self) -> sqlite3.Row | None:
        return self.db.execute("SELECT * FROM run LIMIT 1").fetchone()

    # ---- scope ----

    def add_scope_origin(self, scheme: str, host: str, port: int, note: str | None = None) -> bool:
        cur = self.db.execute(
            "INSERT OR IGNORE INTO scope_origin (scheme, host, port, note, added_at) VALUES (?,?,?,?,?)",
            (scheme, host.lower(), port, note, utcnow()),
        )
        self.db.commit()
        return cur.rowcount > 0

    def list_scope_origins(self) -> list[sqlite3.Row]:
        return self.db.execute("SELECT * FROM scope_origin ORDER BY id").fetchall()

    # ---- task ----

    def seed_stage_tasks(self, specs: list[tuple[str, str, str, str]]) -> None:
        for task_id, stage, role, title in specs:
            self.add_task(task_id, stage, role, title)

    def list_tasks(self) -> list[sqlite3.Row]:
        return self.db.execute("SELECT * FROM task ORDER BY rowid").fetchall()

    # ---- traffic ----

    def record_traffic(
        self,
        *,
        method: str,
        url: str,
        host: str,
        path: str,
        status: int | None,
        source: str = "http",
        trusted: int = 1,
        req_headers: dict | None = None,
        resp_headers: dict | None = None,
        evidence_dir: str | None = None,
    ) -> str:
        tid = new_id("t")
        self.db.execute(
            "INSERT INTO traffic (id, source, trusted, method, url, host, path, status,"
            " req_headers_json, resp_headers_json, evidence_dir, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                tid, source, trusted, method.upper(), url, host, path, status,
                json.dumps(req_headers or {}), json.dumps(resp_headers or {}),
                evidence_dir, utcnow(),
            ),
        )
        self.db.commit()
        return tid

    def count_traffic(self, trusted: bool | None = None) -> int:
        if trusted is None:
            row = self.db.execute("SELECT COUNT(*) AS n FROM traffic").fetchone()
        else:
            row = self.db.execute(
                "SELECT COUNT(*) AS n FROM traffic WHERE trusted=?", (int(trusted),)
            ).fetchone()
        return row["n"]

    # ---- approval ----

    def grant_approval(self, risk: str, purpose: str, uses: int = 1, ttl_minutes: int = 30) -> int:
        now = datetime.now(timezone.utc)
        rows = self.db.execute(
            "SELECT * FROM approval WHERE risk=? AND purpose=? AND status='granted' ORDER BY id DESC",
            (risk, purpose),
        ).fetchall()
        for row in rows:
            expires = datetime.fromisoformat(row["expires_at"])
            if expires > now and row["uses_used"] < row["uses_granted"]:
                new_expiry = (now + timedelta(minutes=ttl_minutes)).isoformat(timespec="seconds")
                self.db.execute(
                    "UPDATE approval SET uses_granted=uses_granted+?, expires_at=? WHERE id=?",
                    (uses, new_expiry, row["id"]),
                )
                self.db.commit()
                return int(row["id"])
        cur = self.db.execute(
            "INSERT INTO approval (risk, purpose, uses_granted, uses_used, status, created_at, expires_at)"
            " VALUES (?,?,?,0,'granted',?,?)",
            (
                risk, purpose, uses, utcnow(),
                (now + timedelta(minutes=ttl_minutes)).isoformat(timespec="seconds"),
            ),
        )
        self.db.commit()
        return int(cur.lastrowid or 0)

    def find_valid_approval(self, risk: str, purpose: str) -> sqlite3.Row | None:
        now = datetime.now(timezone.utc)
        rows = self.db.execute(
            "SELECT * FROM approval WHERE risk=? AND purpose=? AND status='granted' ORDER BY id DESC",
            (risk, purpose),
        ).fetchall()
        for row in rows:
            expires = datetime.fromisoformat(row["expires_at"])
            if expires > now and row["uses_used"] < row["uses_granted"]:
                return row
        return None

    def consume_approval(self, approval_id: int) -> None:
        row = self.db.execute("SELECT * FROM approval WHERE id=?", (approval_id,)).fetchone()
        if row is None:
            return
        used = row["uses_used"] + 1
        status = "expended" if used >= row["uses_granted"] else "granted"
        self.db.execute(
            "UPDATE approval SET uses_used=?, status=? WHERE id=?", (used, status, approval_id)
        )
        self.db.commit()

    def list_approvals(self) -> list[sqlite3.Row]:
        return self.db.execute("SELECT * FROM approval ORDER BY id DESC").fetchall()

    # ---- event ----

    def add_event(self, kind: str, payload: dict[str, Any] | None = None) -> None:
        self.db.execute(
            "INSERT INTO event (kind, payload_json, created_at) VALUES (?,?,?)",
            (kind, json.dumps(payload or {}, ensure_ascii=False), utcnow()),
        )
        self.db.commit()
        # 事件触发器: 只对少数终态/高价值事件查表, 避免每个事件都多一次连接。
        if kind in _TRIGGER_EVENT_KINDS:
            try:
                from rangers.core.triggers import fire
                fire(self.db_path, kind, dict(payload or {}))
            except Exception:
                pass

    def count_events(self) -> int:
        return self.db.execute("SELECT COUNT(*) AS n FROM event").fetchone()["n"]

    def max_event_id(self) -> int:
        """当前最新事件 id (0 = 还没有任何事件)。

        用于"某段工作期间产生了哪些事件"的切片: 先取 max_event_id 记水位,
        干完活再 events_since(水位) 取新增 —— 播报/审计都靠这个。
        """
        row = self.db.execute("SELECT COALESCE(MAX(id), 0) AS n FROM event").fetchone()
        return int(row["n"])

    def events_since(self, event_id: int, *, limit: int = 500) -> list[sqlite3.Row]:
        """按 id 升序返回 id > event_id 的事件 (新→旧存储, 返回时倒过来)。"""
        rows = self.db.execute(
            "SELECT * FROM event WHERE id > ? ORDER BY id ASC LIMIT ?",
            (int(event_id), int(limit)),
        ).fetchall()
        return list(rows)

    def list_events(self, limit: int = 50, kind: str | None = None) -> list[sqlite3.Row]:
        if kind:
            return self.db.execute(
                "SELECT * FROM event WHERE kind=? ORDER BY id DESC LIMIT ?",
                (kind, limit),
            ).fetchall()
        return self.db.execute(
            "SELECT * FROM event ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()

    # ---- surface ----

    def add_surface_node(self, node_id: str, kind: str, method: str | None = None,
                         url: str | None = None, attrs: dict | None = None) -> bool:
        cur = self.db.execute(
            "INSERT OR IGNORE INTO surface_node (id, kind, method, url, attrs_json, created_at)"
            " VALUES (?,?,?,?,?,?)",
            (node_id, kind, method, url, json.dumps(attrs or {}, ensure_ascii=False), utcnow()),
        )
        self.db.commit()
        return cur.rowcount > 0

    def add_surface_edge(self, src: str, dst: str, rel: str) -> bool:
        cur = self.db.execute(
            "INSERT OR IGNORE INTO surface_edge (src, dst, rel) VALUES (?,?,?)", (src, dst, rel)
        )
        self.db.commit()
        return cur.rowcount > 0

    def list_surface_nodes(self, kind: str | None = None) -> list[sqlite3.Row]:
        if kind is None:
            return self.db.execute("SELECT * FROM surface_node ORDER BY kind, id").fetchall()
        return self.db.execute(
            "SELECT * FROM surface_node WHERE kind=? ORDER BY id", (kind,)
        ).fetchall()

    def get_surface_node(self, node_id: str) -> sqlite3.Row | None:
        return self.db.execute("SELECT * FROM surface_node WHERE id=?", (node_id,)).fetchone()

    def surface_stats(self) -> dict[str, int]:
        rows = self.db.execute(
            "SELECT kind, COUNT(*) AS n FROM surface_node GROUP BY kind"
        ).fetchall()
        return {r["kind"]: r["n"] for r in rows}

    # ---- tasks ----

    def claim_task(self, task_id: str, role: str) -> bool:
        """原子认领: 已被**其他** owner 认领的任务不会被抢占 (同 owner 幂等,便于中断后续跑)。

        只加 status 条件是不够的 —— 两个不同 actor 并发认领同一个 pending 任务会同时
        成功并各插一条 running attempt; 这里用 claimed_by 作为第二道闸。
        """
        cur = self.db.execute(
            "UPDATE task SET status='claimed', claimed_by=?, updated_at=?"
            " WHERE id=? AND status NOT IN ('done','skipped')"
            "   AND (claimed_by IS NULL OR claimed_by = ?)",
            (role, utcnow(), task_id, role),
        )
        self.db.commit()
        if cur.rowcount > 0:
            self.db.execute("INSERT INTO task_execution (id,task_id,owner,status,started_at) VALUES (?,?,?,'running',?)",
                            (new_id("attempt"), task_id, role, utcnow()))
            self.db.commit()
        return cur.rowcount > 0

    def complete_task(self, task_id: str, status: str = "done", summary: str | None = None) -> bool:
        cur = self.db.execute(
            "UPDATE task SET status=?, summary=COALESCE(?, summary), updated_at=? WHERE id=?",
            (status, summary, utcnow(), task_id),
        )
        self.db.commit()
        self.db.execute("UPDATE task_execution SET status=?,finished_at=? WHERE task_id=? AND status='running'", (status, utcnow(), task_id))
        self.db.commit()
        return cur.rowcount > 0

    def reopen_task(self, task_id: str, role: str | None = None) -> bool:
        cur = self.db.execute(
            "UPDATE task SET status='reopened', claimed_by=NULL, updated_at=?"
            " WHERE id=? AND status != 'pending'",
            (utcnow(), task_id),
        )
        self.db.commit()
        return cur.rowcount > 0

    def add_task(self, task_id: str, stage: str, role: str | None, title: str,
                 *, capability: str | None = None) -> bool:
        from rangers.core.dag import TASK_CAPABILITIES, STAGES
        capability = capability or TASK_CAPABILITIES.get(task_id)
        if capability is None and stage != "domain" and stage in STAGES:
            capability = stage
        now = utcnow()
        cur = self.db.execute(
            "INSERT OR IGNORE INTO task (id, stage, role, title, capability, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?)",
            (task_id, stage, role, title, capability, now, now),
        )
        self.db.commit()
        return cur.rowcount > 0

    def get_task(self, task_id: str) -> sqlite3.Row | None:
        return self.db.execute("SELECT * FROM task WHERE id=?", (task_id,)).fetchone()

    # ---- findings ----

    def add_finding(self, title: str, vuln_class: str, *, severity: str | None = None,
                    node_id: str | None = None, evidence: list | None = None,
                    status: str = "candidate", detail: str | None = None,
                    role: str | None = None,
                    merge_same_node: bool = True) -> str:
        """新增发现; 同一个 node×class 的**复测**发现合并进已有那条。

        为什么合并: completeness 会为重测创建任务, 复测再报一次同一个参数的同一种漏洞
        —— 那**是同一个漏洞**, 在报告里出现两遍是噪声 (真实踩到: 靶机上同一条
        `/search?q=` SQL 注入被渲染成"漏洞1/漏洞2")。合并策略: 保留最早的 id 与最强状态,
        把新证据追加进去 (证据不丢), detail 用更长的那个。
        被 `rejected` 的旧发现不参与合并 —— 那是证伪记录, 新证据应当重新立案。
        """
        if merge_same_node and node_id:
            existing = self.db.execute(
                "SELECT * FROM finding WHERE node_id=? AND vuln_class=?"
                " AND status != 'rejected' ORDER BY created_at LIMIT 1",
                (node_id, vuln_class)).fetchone()
            if existing is not None:
                data = json.loads(existing["evidence_json"])
                items = list(data.get("items") or [])
                known = {json.dumps(item, sort_keys=True, ensure_ascii=False)
                         for item in items}
                for item in evidence or []:
                    key = json.dumps(item, sort_keys=True, ensure_ascii=False)
                    if key not in known:
                        items.append(item)
                        known.add(key)
                merged_detail = (detail or "") if len(detail or "") > len(data.get("detail") or "") \
                    else data.get("detail")
                self.db.execute(
                    "UPDATE finding SET evidence_json=?, status=?, updated_at=? WHERE id=?",
                    (json.dumps({"items": items, "detail": merged_detail}, ensure_ascii=False),
                     self._stronger_status(existing["status"], status),
                     utcnow(), existing["id"]))
                self.db.commit()
                self.add_event("finding.merged", {
                    "finding": existing["id"], "node": node_id, "class": vuln_class,
                    "added_items": max(0, len(items) - len(data.get("items") or []))})
                return existing["id"]
        fid = new_id("f")
        now = utcnow()
        self.db.execute(
            "INSERT INTO finding (id, title, vuln_class, severity, status, node_id, role, evidence_json, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (fid, title, vuln_class, severity, status, node_id, role,
             json.dumps({"items": evidence or [], "detail": detail}, ensure_ascii=False), now, now),
        )
        self.db.commit()
        # 新发现落事件: 既是审计轨迹, 也让驾驶过程能播报"发现了什么"
        # (agents 通过 domain.submit_finding 立案时也在走这里)。
        self.add_event("finding.added", {
            "finding": fid, "class": vuln_class, "severity": severity,
            "status": status, "node": node_id, "title": title[:160]})
        return fid

    @staticmethod
    def _stronger_status(current: str, incoming: str) -> str:
        """合并时保留更强的状态 (confirmed > reproduced > candidate > rejected)。"""
        rank = {"rejected": 0, "candidate": 1, "reproduced": 2, "confirmed": 3}
        return current if rank.get(current, 0) >= rank.get(incoming, 0) else incoming

    def update_finding(self, fid: str, *, status: str | None = None,
                       severity: str | None = None, evidence: list | None = None) -> bool:
        row = self.get_finding(fid)
        if row is None:
            return False
        data = json.loads(row["evidence_json"])
        if evidence is not None:
            data["items"] = evidence
        self.db.execute(
            "UPDATE finding SET status=COALESCE(?,status), severity=COALESCE(?,severity),"
            " evidence_json=?, updated_at=? WHERE id=?",
            (status, severity, json.dumps(data, ensure_ascii=False), utcnow(), fid),
        )
        self.db.commit()
        return True

    def get_finding(self, fid: str) -> sqlite3.Row | None:
        return self.db.execute("SELECT * FROM finding WHERE id=?", (fid,)).fetchone()

    def list_findings(self, status: str | None = None) -> list[sqlite3.Row]:
        if status is None:
            return self.db.execute("SELECT * FROM finding ORDER BY created_at").fetchall()
        return self.db.execute(
            "SELECT * FROM finding WHERE status=? ORDER BY created_at", (status,)
        ).fetchall()

    def finding_evidence(self, fid: str) -> list[dict]:
        row = self.get_finding(fid)
        if row is None:
            return []
        return json.loads(row["evidence_json"]).get("items", [])

    def finding_detail(self, fid: str) -> str:
        row = self.get_finding(fid)
        if row is None:
            return ""
        return json.loads(row["evidence_json"]).get("detail") or ""

    def list_verification_results(self, finding_id: str) -> list[sqlite3.Row]:
        return self.db.execute(
            "SELECT * FROM verification_result WHERE finding_id=? ORDER BY id", (finding_id,)
        ).fetchall()

    def record_verification(self, finding_id: str, technique: str, status: str,
                            reason: str, *, evaluator: str = "agent",
                            evidence: dict | None = None) -> None:
        """记录一次验证结论 (结构化引擎之外的通道也走这里, 保证报告门禁可核查)。"""
        self.db.execute(
            "INSERT INTO verification_result (finding_id,technique,status,evidence_json,reason,evaluator)"
            " VALUES (?,?,?,?,?,?)",
            (finding_id, technique, status, json.dumps(evidence or {}), reason, evaluator))
        self.db.commit()
        self.add_event("finding.verification", {"finding": finding_id, "technique": technique,
                                                "status": status, "evaluator": evaluator,
                                                "reason": reason[:300]})

    # ---- coverage ----

    def set_coverage(self, node_id: str, status: str, reason: str | None = None) -> None:
        self.db.execute(
            "INSERT INTO coverage (node_id, status, reason, updated_at) VALUES (?,?,?,?)"
            " ON CONFLICT(node_id) DO UPDATE SET status=excluded.status,"
            " reason=excluded.reason, updated_at=excluded.updated_at",
            (node_id, status, reason, utcnow()),
        )
        self.db.commit()

    def get_coverage(self, node_id: str) -> sqlite3.Row | None:
        return self.db.execute("SELECT * FROM coverage WHERE node_id=?", (node_id,)).fetchone()

    def coverage_summary(self) -> dict[str, int]:
        summary: dict[str, int] = {}
        for row in self.list_coverage():
            summary[row["status"]] = summary.get(row["status"], 0) + 1
        return summary

    def coverage_weighted(self) -> dict:
        """加权覆盖: 把"结论强度"折成分数, 而不是只数 tested/untested 个数。

        权重口径与 completion 的终态语义对齐 (见 ITEM_WEIGHTS): 有 positive/negative
        判定的项 = 1.0; 有证据的不适用/用户豁免 = 0.6 (合法终态, 但结论强度较弱);
        未闭合/被阻塞 = 0.0。分数 = Σ(项权重)/项数, overall = 各资产分数均值。

        这是**呈现/分析**信号, 不替代门禁: completion 已经要求每个 plan 项都有终态判定
        (比"加权覆盖率 >= 阈值"更严), 所以这里不再叠加阻断, 只把"哪块资产靠不适用/
        豁免堆出来的覆盖"暴露出来供复核。
        """
        from rangers.core.completion import item_result

        assets: list[dict] = []
        for node in sorted({i["node_id"] for i in self.list_plan_items()}):
            items = self.list_plan_items(node_id=node)
            weights = [ITEM_WEIGHTS.get(item_result(self, i)["status"], 0.0) for i in items]
            score = sum(weights) / len(weights) if weights else 0.0
            assets.append({
                "node_id": node,
                "score": round(score, 3),
                "items": len(items),
                "complete_items": sum(1 for w in weights if w > 0),
            })
        assets.sort(key=lambda a: a["score"])
        overall = sum(a["score"] for a in assets) / len(assets) if assets else 0.0
        return {
            "overall": round(overall, 3),
            "assets": assets,
            "weak": [a for a in assets if a["score"] < WEAK_ASSET_THRESHOLD],
        }

    def list_coverage(self, status: str | None = None) -> list[sqlite3.Row]:
        from rangers.core.completion import item_result, complete
        nodes = {r["node_id"] for r in self.db.execute("SELECT node_id FROM coverage").fetchall()}
        nodes.update(i["node_id"] for i in self.list_plan_items())
        rows = []
        for node in sorted(nodes):
            results = [item_result(self, i) for i in self.list_plan_items(node_id=node)]
            unresolved = [r for r in results if not complete(r)]
            if not results or unresolved:
                result = {"status": "untested", "reason": "; ".join(r["reason"] for r in unresolved) or "No attack plan"}
            elif all(r["status"] == "waived" for r in results):
                result = {"status": "waived", "reason": "Audited user waiver"}
            elif all(r["status"] == "inapplicable" for r in results):
                result = {"status": "inapplicable", "reason": "Documented applicability"}
            else:
                result = {"status": "tested", "reason": "Plan and ledger coverage"}
            if status is None or result["status"] == status:
                rows.append({"node_id": node, **result})
        return rows

    # ---- test ledger ----

    def record_ledger(self, node_id: str, vuln_class: str, technique: str, result: str,
                      param: str | None = None, note: str | None = None,
                      traffic_id: str | None = None, scope: str = "local") -> None:
        """记一条测试台账。

        scope='local' (默认): 逐端点/参数记账, 参与该 node×class 的闭合判定。
        scope='wide' : 整个 deployment 属性 (JWT/TLS/安全头/CORS) 按 origin 只测一次,
                       "存在即已测" —— 不绑定具体 node, 供 wide_covered 跨端点复用。
        """
        if scope not in ("local", "wide"):
            raise ValueError("scope must be 'local' or 'wide'")
        self.db.execute(
            "INSERT INTO test_ledger (node_id, param, vuln_class, technique, result, note, traffic_id, scope, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (node_id, param, vuln_class, technique, result, note, traffic_id, scope, utcnow()),
        )
        self.db.commit()

    def wide_covered(self, vuln_class: str, technique: str | None = None) -> bool:
        """该 deployment 级属性是否已在任一 origin 上测过 (存在即已测)。

        与逐端点台账互补: JWT/TLS/安全头这类属性与具体端点无关, 测一次即可,
        规划/执行据此跳过重复测试 (见 OPTIMIZATION_ROADMAP.md §6.4)。
        """
        sql = "SELECT 1 FROM test_ledger WHERE scope='wide' AND vuln_class=?"
        args: list = [vuln_class]
        if technique is not None:
            sql += " AND technique=?"
            args.append(technique)
        return self.db.execute(sql + " LIMIT 1", args).fetchone() is not None

    def ledger_traffic_exists(self, traffic_id: str | None) -> bool:
        """账本声称的请求证据是否真实存在于流量库 (防空口记账)。"""
        if not traffic_id:
            return False
        return self.db.execute("SELECT 1 FROM traffic WHERE id=?", (traffic_id,)).fetchone() is not None

    def list_ledger(self, node_id: str | None = None, vuln_class: str | None = None,
                    scope: str | None = None) -> list[sqlite3.Row]:
        sql = "SELECT * FROM test_ledger WHERE 1=1"
        args: list = []
        if node_id is not None:
            sql += " AND node_id=?"
            args.append(node_id)
        if vuln_class is not None:
            sql += " AND vuln_class=?"
            args.append(vuln_class)
        if scope is not None:
            sql += " AND scope=?"
            args.append(scope)
        sql += " ORDER BY id"
        return self.db.execute(sql, args).fetchall()

    def ledger_techniques(self, node_id: str, vuln_class: str) -> set[str]:
        rows = self.db.execute(
            "SELECT DISTINCT technique FROM test_ledger WHERE node_id=? AND vuln_class=?",
            (node_id, vuln_class),
        ).fetchall()
        return {r["technique"] for r in rows}

    # ---- PoC 注册/执行 ----

    def list_poc_records(self) -> list[sqlite3.Row]:
        return self.db.execute("SELECT * FROM poc_record ORDER BY rowid").fetchall()

    def get_poc_record(self, poc_id: str) -> sqlite3.Row | None:
        return self.db.execute("SELECT * FROM poc_record WHERE id=?", (poc_id,)).fetchone()

    def record_poc_execution(self, poc_id: str, result: dict) -> str:
        identifier = new_id("poc-exec")
        self.db.execute("INSERT INTO poc_execution (id,poc_id,result_json) VALUES (?,?,?)",
                        (identifier, poc_id, json.dumps(result, ensure_ascii=False)))
        self.db.commit()
        return identifier

    # ---- attack plan ----

    def add_plan_item(self, item_id: str, node_id: str, vuln_class: str,
                      depth: list | None = None) -> bool:
        cur = self.db.execute(
            "INSERT OR IGNORE INTO plan_item (id, node_id, vuln_class, depth_json, updated_at)"
            " VALUES (?,?,?,?,?)",
            (item_id, node_id, vuln_class, json.dumps(depth or [], ensure_ascii=False), utcnow()),
        )
        self.db.commit()
        return cur.rowcount > 0

    def list_plan_items(self, node_id: str | None = None, status: str | None = None) -> list[sqlite3.Row]:
        sql = "SELECT * FROM plan_item WHERE 1=1"
        args: list = []
        if node_id is not None:
            sql += " AND node_id=?"
            args.append(node_id)
        if status is not None:
            sql += " AND status=?"
            args.append(status)
        sql += " ORDER BY node_id, vuln_class"
        return self.db.execute(sql, args).fetchall()

    def get_plan_item(self, item_id: str) -> sqlite3.Row | None:
        return self.db.execute("SELECT * FROM plan_item WHERE id=?", (item_id,)).fetchone()

    def update_plan_item(self, item_id: str, *, status: str | None = None,
                         note: str | None = None) -> bool:
        if status == "waived" and self.db.execute(
                "SELECT 1 FROM user_waiver WHERE item_id=?", (item_id,)).fetchone() is None:
            raise ValueError("Waiver requires an explicit audited user action")
        cur = self.db.execute(
            "UPDATE plan_item SET status=COALESCE(?,status), note=COALESCE(?,note), updated_at=?"
            " WHERE id=?",
            (status, note, utcnow(), item_id),
        )
        self.db.commit()
        return cur.rowcount > 0

    # ---- blackboard ----

    def waive_plan_item(self, item_id: str, *, actor: str, reason: str, action_id: str) -> bool:
        if not all(v.strip() for v in (actor, reason, action_id)):
            raise ValueError("User identity, reason and action ID required")
        if self.get_plan_item(item_id) is None:
            return False
        self.db.execute("INSERT OR REPLACE INTO user_waiver VALUES (?,?,?,?,?)",
                        (item_id, actor, reason, action_id, utcnow()))
        # 该攻击点已被用户豁免 → 为它生成的复测任务也该收口, 否则 blocked/pending 会
        # 把当前阶段永远卡在 domain (阶段推进只认 done/skipped)。
        self.db.execute(
            "UPDATE task SET status='skipped', claimed_by=NULL, updated_at=?"
            " WHERE id=? AND status NOT IN ('done','skipped')",
            (utcnow(), f"coverage-{item_id}"))
        self.add_event("user.waiver", {"item": item_id, "actor": actor, "reason": reason, "action_id": action_id})
        return self.update_plan_item(item_id, status="waived", note=reason)

    def record_applicability(self, item_id: str, *, reason: str, evidence: list[str]) -> bool:
        if not reason.strip() or not evidence or not all(isinstance(e, str) and e.strip() for e in evidence):
            raise ValueError("Applicability requires a specific reason and evidence references")
        if self.get_plan_item(item_id) is None:
            return False
        self.db.execute("INSERT OR REPLACE INTO applicability VALUES (?,?,?,?)",
                        (item_id, reason, json.dumps(evidence), utcnow()))
        return self.update_plan_item(item_id, status="inapplicable", note=reason)

    def add_blackboard(self, kind: str, content: str, author: str | None = None) -> str:
        normalized = " ".join(content.split()).casefold()
        for existing in self.list_blackboard():
            if existing["kind"] == kind and " ".join(existing["content"].split()).casefold() == normalized:
                return existing["id"]
        bid = new_id("bb")
        now = utcnow()
        self.db.execute(
            "INSERT INTO blackboard (id, kind, content, status, author, created_at, updated_at)"
            " VALUES (?,?,?,'active',?,?,?)",
            (bid, kind, content, author, now, now),
        )
        self.db.commit()
        return bid

    def update_blackboard(self, bid: str, status: str) -> bool:
        cur = self.db.execute(
            "UPDATE blackboard SET status=?, updated_at=? WHERE id=?", (status, utcnow(), bid)
        )
        self.db.commit()
        return cur.rowcount > 0

    def list_blackboard(self, status: str | None = None) -> list[sqlite3.Row]:
        if status is None:
            return self.db.execute("SELECT * FROM blackboard ORDER BY created_at").fetchall()
        return self.db.execute(
            "SELECT * FROM blackboard WHERE status=? ORDER BY created_at", (status,)
        ).fetchall()

    # ---- attack paths ----

    def add_attack_path(self, title: str, steps: list, status: str = "candidate") -> str:
        pid = new_id("ap")
        self.db.execute(
            "INSERT INTO attack_path (id, title, status, steps_json, created_at) VALUES (?,?,?,?,?)",
            (pid, title, status, json.dumps(steps, ensure_ascii=False), utcnow()),
        )
        self.db.commit()
        return pid

    def update_attack_path(self, pid: str, status: str) -> bool:
        cur = self.db.execute("UPDATE attack_path SET status=? WHERE id=?", (status, pid))
        self.db.commit()
        return cur.rowcount > 0

    def list_attack_paths(self, status: str | None = None) -> list[sqlite3.Row]:
        if status is None:
            return self.db.execute("SELECT * FROM attack_path ORDER BY created_at").fetchall()
        return self.db.execute(
            "SELECT * FROM attack_path WHERE status=? ORDER BY created_at", (status,)
        ).fetchall()

    # ---- knowledge notes ----

    def add_knowledge_note(self, role: str, title: str, body: str) -> str:
        nid = new_id("kn")
        self.db.execute(
            "INSERT INTO knowledge_note (id, role, title, body, created_at) VALUES (?,?,?,?,?)",
            (nid, role, title, body, utcnow()),
        )
        self.db.commit()
        return nid

    def list_knowledge_notes(self, role: str | None = None) -> list[sqlite3.Row]:
        if role is None:
            return self.db.execute("SELECT * FROM knowledge_note ORDER BY created_at").fetchall()
        return self.db.execute(
            "SELECT * FROM knowledge_note WHERE role=? ORDER BY created_at", (role,)
        ).fetchall()

    # ---- assets ----

    def add_asset(self, kind: str, value: str, *, source_finding: str | None = None,
                  status: str = "untested", note: str | None = None,
                  evidence: str | None = None) -> str:
        aid = new_id("as")
        now = utcnow()
        self.db.execute(
            "INSERT INTO asset (id, kind, value, source_finding, status, note, evidence, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (aid, kind, value, source_finding, status, note, evidence, now, now),
        )
        self.db.commit()
        return aid

    def update_asset(self, aid: str, *, status: str | None = None, note: str | None = None,
                     evidence: str | None = None) -> bool:
        cur = self.db.execute(
            "UPDATE asset SET status=COALESCE(?,status), note=COALESCE(?,note),"
            " evidence=COALESCE(?,evidence), updated_at=? WHERE id=?",
            (status, note, evidence, utcnow(), aid),
        )
        self.db.commit()
        return cur.rowcount > 0

    def get_asset(self, aid: str) -> sqlite3.Row | None:
        return self.db.execute("SELECT * FROM asset WHERE id=?", (aid,)).fetchone()

    def list_assets(self, status: str | None = None) -> list[sqlite3.Row]:
        if status is None:
            return self.db.execute("SELECT * FROM asset ORDER BY created_at").fetchall()
        return self.db.execute("SELECT * FROM asset WHERE status=? ORDER BY created_at", (status,)).fetchall()

    # ---- 角色知识 readiness (参考上游实现 的门禁记录) ----

    def record_knowledge_readiness(self, role: str, sources: list[tuple[str, str]],
                                   *, result: str = "ready",
                                   evidence: dict | None = None) -> None:
        """记录"该角色要求的知识已加载"(逐篇 sha256) + 本次检查结论。"""
        now = utcnow()
        for source_path, digest in sources:
            self.db.execute(
                "INSERT INTO knowledge_readiness (role, source_path, sha256, loaded_at)"
                " VALUES (?,?,?,?) ON CONFLICT(role, source_path) DO UPDATE SET"
                " sha256=excluded.sha256, loaded_at=excluded.loaded_at",
                (role, source_path, digest, now))
        self.db.execute(
            "INSERT INTO knowledge_check (role, checked_at, result, evidence_json)"
            " VALUES (?,?,?,?) ON CONFLICT(role) DO UPDATE SET checked_at=excluded.checked_at,"
            " result=excluded.result, evidence_json=excluded.evidence_json",
            (role, now, result, json.dumps(evidence or {}, ensure_ascii=False)))
        self.db.commit()

    def knowledge_readiness(self, role: str | None = None) -> list[sqlite3.Row]:
        if role is None:
            return self.db.execute(
                "SELECT * FROM knowledge_readiness ORDER BY role, source_path").fetchall()
        return self.db.execute(
            "SELECT * FROM knowledge_readiness WHERE role=? ORDER BY source_path",
            (role,)).fetchall()

    def knowledge_checks(self) -> list[sqlite3.Row]:
        return self.db.execute("SELECT * FROM knowledge_check ORDER BY role").fetchall()
