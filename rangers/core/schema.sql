PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS run (
    id          TEXT PRIMARY KEY,
    target_url  TEXT NOT NULL,
    platform    TEXT NOT NULL DEFAULT 'web',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scope_origin (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    scheme    TEXT NOT NULL,
    host      TEXT NOT NULL,
    port      INTEGER NOT NULL,
    note      TEXT,
    added_at  TEXT NOT NULL,
    UNIQUE(scheme, host, port)
);

CREATE TABLE IF NOT EXISTS surface_node (
    id          TEXT PRIMARY KEY,
    kind        TEXT NOT NULL,
    method      TEXT,
    url         TEXT,
    attrs_json  TEXT NOT NULL DEFAULT '{}',
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS surface_edge (
    src        TEXT NOT NULL,
    dst        TEXT NOT NULL,
    rel        TEXT NOT NULL,
    PRIMARY KEY (src, dst, rel)
);

CREATE TABLE IF NOT EXISTS traffic (
    id                 TEXT PRIMARY KEY,
    source             TEXT NOT NULL,
    trusted            INTEGER NOT NULL DEFAULT 0,
    method             TEXT NOT NULL,
    url                TEXT NOT NULL,
    host               TEXT NOT NULL,
    path               TEXT NOT NULL,
    status             INTEGER,
    req_headers_json   TEXT,
    resp_headers_json  TEXT,
    evidence_dir       TEXT,
    created_at         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS task (
    id          TEXT PRIMARY KEY,
    stage       TEXT NOT NULL,
    role        TEXT,
    title       TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'pending',
    claimed_by  TEXT,
    summary     TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS finding (
    id             TEXT PRIMARY KEY,
    title          TEXT NOT NULL,
    vuln_class     TEXT NOT NULL,
    severity       TEXT,
    status         TEXT NOT NULL DEFAULT 'candidate',
    node_id        TEXT,
    role           TEXT,
    evidence_json  TEXT NOT NULL DEFAULT '[]',
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS event (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    kind         TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    created_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS coverage (
    node_id     TEXT PRIMARY KEY,
    status      TEXT NOT NULL DEFAULT 'untested',
    reason      TEXT,
    updated_at  TEXT NOT NULL
);

-- scope: local = 逐端点/参数记账 (默认); wide = 整个 deployment 属性按 origin 只测一次
-- (JWT/TLS/安全头/CORS 这类与具体端点无关的检查)。wide 台账"存在即已测", 避免大目标上
-- 对同一属性在每个端点上重复劳动 (见 OPTIMIZATION_ROADMAP.md §6.4 覆盖度 wide/local 两级)。
CREATE TABLE IF NOT EXISTS test_ledger (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id     TEXT NOT NULL,
    param       TEXT,
    vuln_class  TEXT NOT NULL,
    technique   TEXT NOT NULL,
    result      TEXT NOT NULL,
    note        TEXT,
    traffic_id  TEXT,
    scope       TEXT NOT NULL DEFAULT 'local',
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS plan_item (
    id          TEXT PRIMARY KEY,
    node_id     TEXT NOT NULL,
    vuln_class  TEXT NOT NULL,
    depth_json  TEXT NOT NULL DEFAULT '[]',
    status      TEXT NOT NULL DEFAULT 'pending',
    note        TEXT,
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS blackboard (
    id          TEXT PRIMARY KEY,
    kind        TEXT NOT NULL,
    content     TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'active',
    author      TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS attack_path (
    id          TEXT PRIMARY KEY,
    title       TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'candidate',
    steps_json  TEXT NOT NULL DEFAULT '[]',
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approval (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    risk          TEXT NOT NULL,
    purpose       TEXT NOT NULL,
    uses_granted  INTEGER NOT NULL DEFAULT 1,
    uses_used     INTEGER NOT NULL DEFAULT 0,
    status        TEXT NOT NULL DEFAULT 'granted',
    created_at    TEXT NOT NULL,
    expires_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS knowledge_note (
    id          TEXT PRIMARY KEY,
    role        TEXT NOT NULL,
    title       TEXT NOT NULL,
    body        TEXT NOT NULL,
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS asset (
    id              TEXT PRIMARY KEY,
    kind            TEXT NOT NULL,
    value           TEXT NOT NULL,
    source_finding  TEXT,
    status          TEXT NOT NULL DEFAULT 'untested',
    note            TEXT,
    evidence        TEXT,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_traffic_host ON traffic(host);
CREATE INDEX IF NOT EXISTS idx_task_stage ON task(stage);
CREATE INDEX IF NOT EXISTS idx_ledger_node ON test_ledger(node_id);
CREATE INDEX IF NOT EXISTS idx_plan_node ON plan_item(node_id);

-- 结构化事实黑板: 与自由文本 blackboard 并存, 这里是机读的"已知事实 + 关系"。
-- UNIQUE(kind,key,value) 让重复探测自然去重 (相同事实只落一条), 供 agent 跨阶段复用。
-- status: active | deprecated。失效不是删除 —— 失效的身份/凭证若直接消失, agent 会
-- 把它当作"从没测过"而重新当有效前提使用; 保留 reason 才能解释"为什么不能再用"。
CREATE TABLE IF NOT EXISTS project_fact (
    id          TEXT PRIMARY KEY,
    kind        TEXT NOT NULL,
    key         TEXT NOT NULL,
    value       TEXT NOT NULL,
    source      TEXT,
    confidence  REAL NOT NULL DEFAULT 0.5,
    status      TEXT NOT NULL DEFAULT 'active',
    reason      TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    UNIQUE(kind, key, value)
);

CREATE TABLE IF NOT EXISTS project_fact_edge (
    src         TEXT NOT NULL,
    dst         TEXT NOT NULL,
    rel         TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'active',
    reason      TEXT,
    created_at  TEXT NOT NULL,
    PRIMARY KEY (src, dst, rel)
);

CREATE INDEX IF NOT EXISTS idx_fact_kind ON project_fact(kind);
CREATE INDEX IF NOT EXISTS idx_fact_status ON project_fact(status);
CREATE INDEX IF NOT EXISTS idx_fact_edge_src ON project_fact_edge(src);
