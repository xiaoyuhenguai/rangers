from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from rangers.core.dag import STAGES, TASK_CAPABILITIES

VERSION = 21

STAGE_LABELS = {
    "surface": "攻击面", "cve": "CVE 分析", "recon": "信息收集", "plan": "攻击计划",
    "domain": "漏洞测试", "completeness": "完整性", "verification": "验证",
    "correlation": "攻击链", "freeattack": "自由迭代", "report": "报告",
}


def _add_column(conn: sqlite3.Connection, table: str, column: str, decl: str) -> None:
    """给已存在的表补列 (表不存在时静默跳过 — 由随后的 CREATE 负责)。"""
    if not conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?",
                        (table,)).fetchone():
        return
    columns = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
    if column not in columns:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")


def migrate(conn: sqlite3.Connection, path: Path, schema: str) -> None:
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if version > VERSION:
        raise RuntimeError(f"Unsupported database version: {version}")
    if version == VERSION:
        return
    existing = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    if existing and str(path) != ":memory:":
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        backup = path.with_name(f"{path.name}.pre-v{VERSION}.{stamp}.bak")
        with sqlite3.connect(str(backup)) as destination:
            conn.backup(destination)
    # Schema and data changes share one transaction; backup precedes all changes.
    try:
        conn.executescript("BEGIN IMMEDIATE;\n" + schema)
        for table, column in (("finding", "role"), ("task", "capability"),
                              ("test_ledger", "traffic_id")):
            columns = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
            if column not in columns:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} TEXT")
        for task_id, capability in TASK_CAPABILITIES.items():
            conn.execute("UPDATE task SET capability=? WHERE id=? AND capability IS NULL",
                         (capability, task_id))
        conn.execute("CREATE TABLE IF NOT EXISTS user_waiver (item_id TEXT PRIMARY KEY, actor TEXT NOT NULL, reason TEXT NOT NULL, action_id TEXT NOT NULL, created_at TEXT NOT NULL)")
        conn.execute("CREATE TABLE IF NOT EXISTS applicability (item_id TEXT PRIMARY KEY, reason TEXT NOT NULL, evidence_json TEXT NOT NULL, created_at TEXT NOT NULL)")
        conn.execute("CREATE TABLE IF NOT EXISTS finding_review (finding_id TEXT PRIMARY KEY, original_status TEXT NOT NULL, review_required INTEGER NOT NULL DEFAULT 1)")
        if version < 2:
            conn.execute("INSERT OR IGNORE INTO finding_review (finding_id, original_status) SELECT id, status FROM finding")
        conn.execute("CREATE TABLE IF NOT EXISTS request_snapshot (traffic_id TEXT PRIMARY KEY REFERENCES traffic(id), request_json TEXT NOT NULL, response_headers_json TEXT NOT NULL, response_body BLOB, elapsed_ms INTEGER, raw_request_path TEXT, raw_response_path TEXT)")
        conn.execute("CREATE TABLE IF NOT EXISTS http_session (name TEXT PRIMARY KEY, identity TEXT, cookies_json TEXT NOT NULL DEFAULT '[]', valid INTEGER NOT NULL DEFAULT 1, validity_reason TEXT)")
        conn.execute("CREATE TABLE IF NOT EXISTS request_flow (id TEXT PRIMARY KEY, definition_json TEXT NOT NULL, variables_json TEXT NOT NULL DEFAULT '{}')")
        conn.execute("CREATE TABLE IF NOT EXISTS request_flow_step (flow_id TEXT NOT NULL, step_id TEXT NOT NULL, status TEXT NOT NULL, traffic_id TEXT, reason TEXT, PRIMARY KEY(flow_id,step_id))")
        conn.execute("CREATE TABLE IF NOT EXISTS verification_result (id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id TEXT NOT NULL REFERENCES finding(id), technique TEXT NOT NULL, status TEXT NOT NULL, evidence_json TEXT NOT NULL, reason TEXT NOT NULL, evaluator TEXT NOT NULL DEFAULT 'agent')")
        # 旧库的 verification_result 没有 evaluator: 独立重放与自证必须可区分, 否则
        # "同一调用既宣布结论又满足报告门禁"的自证路径无法被检出。
        _add_column(conn, "verification_result", "evaluator", "TEXT NOT NULL DEFAULT 'agent'")
        conn.execute("CREATE TABLE IF NOT EXISTS workspace_lease (id INTEGER PRIMARY KEY CHECK(id=1), owner TEXT NOT NULL, expires REAL NOT NULL)")
        conn.execute("CREATE TABLE IF NOT EXISTS tool_execution (id TEXT PRIMARY KEY, name TEXT NOT NULL, arguments_json TEXT NOT NULL, status TEXT NOT NULL, result_json TEXT)")
        conn.execute("CREATE TABLE IF NOT EXISTS agent_checkpoint (id INTEGER PRIMARY KEY CHECK(id=1), messages_json TEXT NOT NULL)")
        conn.execute("CREATE TABLE IF NOT EXISTS model_usage (id TEXT PRIMARY KEY, role TEXT NOT NULL, reserved INTEGER NOT NULL, actual INTEGER, status TEXT NOT NULL)")
        conn.execute("CREATE TABLE IF NOT EXISTS task_execution (id TEXT PRIMARY KEY, task_id TEXT NOT NULL, owner TEXT NOT NULL, status TEXT NOT NULL, started_at TEXT NOT NULL, finished_at TEXT)")
        conn.execute("CREATE TABLE IF NOT EXISTS hypothesis_refutation (hypothesis_id TEXT NOT NULL, traffic_id TEXT NOT NULL, reason TEXT NOT NULL, PRIMARY KEY(hypothesis_id,traffic_id))")
        conn.execute("CREATE TABLE IF NOT EXISTS poc_record (id TEXT PRIMARY KEY, source TEXT NOT NULL, content TEXT NOT NULL, applicability_json TEXT NOT NULL, steps_json TEXT NOT NULL)")
        conn.execute("CREATE TABLE IF NOT EXISTS poc_execution (id TEXT PRIMARY KEY, poc_id TEXT NOT NULL, result_json TEXT NOT NULL, verification_id INTEGER)")
        conn.execute("CREATE TABLE IF NOT EXISTS oast_request (token TEXT PRIMARY KEY, traffic_id TEXT, callback_url TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending')")
        conn.execute("CREATE TABLE IF NOT EXISTS oast_callback (id INTEGER PRIMARY KEY AUTOINCREMENT, token TEXT NOT NULL, evidence_path TEXT NOT NULL, received_at TEXT NOT NULL)")
        conn.execute("CREATE TABLE IF NOT EXISTS task_plan_link (task_id TEXT NOT NULL REFERENCES task(id), item_id TEXT NOT NULL REFERENCES plan_item(id), PRIMARY KEY(task_id,item_id))")
        conn.execute("CREATE TABLE IF NOT EXISTS browser_receipt (id TEXT PRIMARY KEY, finding_id TEXT NOT NULL, marker TEXT NOT NULL, url TEXT NOT NULL, context TEXT NOT NULL, evidence_path TEXT NOT NULL)")
        # 密钥验证线索: "看到密钥" 不等于 "验证过密钥" —— 每条都要有动作和结论。
        conn.execute("CREATE TABLE IF NOT EXISTS secret_lead ("
                     "id TEXT PRIMARY KEY, kind TEXT NOT NULL, label TEXT, file TEXT,"
                     "context TEXT, action TEXT, risk TEXT, status TEXT NOT NULL DEFAULT 'open',"
                     "evidence TEXT, source TEXT, created_at TEXT NOT NULL, updated_at TEXT)")
        conn.execute("CREATE INDEX IF NOT EXISTS secret_lead_status ON secret_lead(status)")
        # 路线账本: 记录"机理"而不是"参数", 避免十次浅测同一个机理。
        conn.execute("CREATE TABLE IF NOT EXISTS route ("
                     "id TEXT PRIMARY KEY, mechanism TEXT NOT NULL, value TEXT,"
                     "reachability TEXT, status TEXT NOT NULL DEFAULT 'active',"
                     "block_reason TEXT, note TEXT, created_at TEXT NOT NULL, updated_at TEXT)")
        conn.execute("CREATE INDEX IF NOT EXISTS route_status ON route(status)")
        # JS 审计 (前端 bundle 的 AI 复核): 结论是**假设**, 必须带文件/行号/片段才能落库。
        conn.execute("CREATE TABLE IF NOT EXISTS js_audit ("
                     "id TEXT PRIMARY KEY, file TEXT NOT NULL, url TEXT, file_hash TEXT NOT NULL,"
                     "audit_file TEXT, line INTEGER, issue_type TEXT NOT NULL, severity TEXT,"
                     "confidence REAL, snippet TEXT, note TEXT, evidence TEXT,"
                     "status TEXT NOT NULL DEFAULT 'hypothesis', created_at TEXT NOT NULL)")
        conn.execute("CREATE INDEX IF NOT EXISTS js_audit_file ON js_audit(file, file_hash)")
        # 同一份文件 (hash 相同) 只审一次: 大 bundle 重审既慢又费 token。
        conn.execute("CREATE TABLE IF NOT EXISTS js_audit_cache ("
                     "file TEXT PRIMARY KEY, file_hash TEXT NOT NULL, audit_file TEXT,"
                     "chunks INTEGER, audited_at TEXT NOT NULL)")
        _add_column(conn, "js_audit_cache", "note", "TEXT")
        conn.execute("CREATE TABLE IF NOT EXISTS session_event (seq INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, payload_json TEXT NOT NULL, created REAL NOT NULL)")
        conn.execute("CREATE INDEX IF NOT EXISTS session_event_kind ON session_event(kind,seq)")
        conn.execute("CREATE TABLE IF NOT EXISTS session_message (position INTEGER PRIMARY KEY, message_json TEXT NOT NULL)")
        conn.execute("CREATE TABLE IF NOT EXISTS session_blob (hash TEXT PRIMARY KEY, content_json TEXT NOT NULL)")
        # 被动检测命中（Burp 被动插件式"流量右侧备注"）: PK = traffic × rule, 重复扫描幂等。
        conn.execute("CREATE TABLE IF NOT EXISTS passive_hit (traffic_id TEXT NOT NULL, rule_id TEXT NOT NULL, name TEXT NOT NULL, category TEXT NOT NULL, severity TEXT NOT NULL, scope TEXT NOT NULL, evidence TEXT, created_at TEXT NOT NULL, PRIMARY KEY(traffic_id, rule_id))")
        conn.execute("CREATE INDEX IF NOT EXISTS passive_hit_rule ON passive_hit(rule_id)")
        conn.execute("CREATE TABLE IF NOT EXISTS model_usage_detail (id TEXT PRIMARY KEY REFERENCES model_usage(id), input_bytes INTEGER NOT NULL, estimated_input INTEGER NOT NULL, estimated_output INTEGER NOT NULL, estimator TEXT NOT NULL, started REAL NOT NULL, finished REAL, error TEXT)")
        # 角色知识 readiness (参考上游实现): 该角色要求的每篇知识都记 sha256, 没准备
        # 就不许开始主动测试。
        conn.execute("CREATE TABLE IF NOT EXISTS knowledge_readiness (role TEXT NOT NULL, source_path TEXT NOT NULL, sha256 TEXT NOT NULL, loaded_at TEXT NOT NULL, PRIMARY KEY(role, source_path))")
        conn.execute("CREATE TABLE IF NOT EXISTS knowledge_check (role TEXT PRIMARY KEY, checked_at TEXT NOT NULL, result TEXT NOT NULL, evidence_json TEXT NOT NULL DEFAULT '{}')")
        # 多 Agent 并发协作: 意图是并发执行单元, 租约负责互斥, 父子关系支持委派树。
        conn.execute(
            "CREATE TABLE IF NOT EXISTS agent_intent ("
            " id TEXT PRIMARY KEY, task_id TEXT, parent_id TEXT, kind TEXT NOT NULL,"
            " summary TEXT NOT NULL, detail TEXT, scope_json TEXT NOT NULL DEFAULT '{}',"
            " priority INTEGER NOT NULL DEFAULT 50, status TEXT NOT NULL DEFAULT 'pending',"
            " dedupe_key TEXT, claimed_by TEXT, lease_until REAL,"
            " attempts INTEGER NOT NULL DEFAULT 0, max_attempts INTEGER NOT NULL DEFAULT 3,"
            " result_json TEXT, error TEXT, created_by TEXT,"
            " created_at TEXT NOT NULL, updated_at TEXT NOT NULL,"
            " started_at TEXT, finished_at TEXT)")
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS agent_intent_dedupe ON agent_intent(dedupe_key)"
            " WHERE dedupe_key IS NOT NULL AND status IN ('pending','claimed','running')")
        conn.execute(
            "CREATE INDEX IF NOT EXISTS agent_intent_queue ON agent_intent(status, priority DESC, created_at)")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS agent_run ("
            " id TEXT PRIMARY KEY, intent_id TEXT NOT NULL, agent_id TEXT NOT NULL,"
            " status TEXT NOT NULL, worker TEXT, session_key TEXT, heartbeat REAL,"
            " tokens_in INTEGER NOT NULL DEFAULT 0, tokens_out INTEGER NOT NULL DEFAULT 0,"
            " error TEXT, started_at TEXT NOT NULL, finished_at TEXT)")
        conn.execute("CREATE INDEX IF NOT EXISTS agent_run_intent ON agent_run(intent_id, started_at)")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS agent_trigger ("
            " id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, event_kind TEXT NOT NULL,"
            " filter_json TEXT NOT NULL DEFAULT '{}', template TEXT NOT NULL,"
            " policy TEXT NOT NULL DEFAULT 'queue', enabled INTEGER NOT NULL DEFAULT 1,"
            " created_at TEXT NOT NULL)")
        conn.execute("CREATE INDEX IF NOT EXISTS agent_trigger_event ON agent_trigger(event_kind, enabled)")
        # 事实失效语义: 旧库的事实表没有 status/reason, 失效只能靠删除, 导致
        # "过期身份"重新被当成有效前提。补列后默认 active, 既有数据语义不变。
        _add_column(conn, "project_fact", "status", "TEXT NOT NULL DEFAULT 'active'")
        _add_column(conn, "project_fact", "reason", "TEXT")
        _add_column(conn, "project_fact_edge", "status", "TEXT NOT NULL DEFAULT 'active'")
        _add_column(conn, "project_fact_edge", "reason", "TEXT")
        # 覆盖度 wide/local 两级: 旧库台账只有逐端点记录, 补 scope 后默认 local, 语义不变。
        _add_column(conn, "test_ledger", "scope", "TEXT NOT NULL DEFAULT 'local'")
        # 可插拔阶段: 阶段顺序/自定义阶段 + 阶段上的 Agent 指派 (task 表仍是执行单元)。
        conn.execute(
            "CREATE TABLE IF NOT EXISTS pipeline_stage ("
            " key TEXT PRIMARY KEY, label TEXT NOT NULL, position INTEGER NOT NULL,"
            " builtin INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL)")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS pipeline_assignment ("
            " id TEXT PRIMARY KEY, stage TEXT NOT NULL, agent_id TEXT NOT NULL,"
            " title TEXT, task_id TEXT NOT NULL, created_at TEXT NOT NULL)")
        conn.execute(
            "CREATE INDEX IF NOT EXISTS pipeline_assignment_stage"
            " ON pipeline_assignment(stage, created_at)")
        if conn.execute("SELECT COUNT(*) FROM pipeline_stage").fetchone()[0] == 0:
            now = datetime.now(timezone.utc).isoformat(timespec="seconds")
            for pos, key in enumerate(STAGES):
                conn.execute(
                    "INSERT INTO pipeline_stage(key,label,position,builtin,created_at)"
                    " VALUES (?,?,?,?,?)",
                    (key, STAGE_LABELS.get(key, key), pos, 1, now))
        conn.execute(f"PRAGMA user_version={VERSION}")
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
