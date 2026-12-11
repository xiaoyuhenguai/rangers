"""密钥不是结论, 是待验证的动作。

看到硬编码 appsecret / AK / JWT 只说明"包里写了这个字符串"; 它有效无效、能换到什么,
必须自己试一次。这里把"类型 → 怎么验"写死, 免得每次都靠 agent 临场想。
"""
from __future__ import annotations

import hashlib
import time

# kind → (风险, 动作, 用什么)
ACTIONS: dict[str, tuple[str, str, str]] = {
    "wx-appid": ("low", "AppID 本身不是密钥; 找同文件的 appsecret/签名逻辑配合看", "—"),
    "named-key": ("medium", "看字段名: secret/appsecret → 试换 token; token → 直接放 Authorization 重放",
                  "http_request"),
    "jwt": ("medium", "把该 JWT 直接放 Authorization/Cookie 重放一个需登录接口, 看是否被接受; 顺手看 exp",
            "http_request"),
    "aliyun-accesskey": ("high", "AccessKeyId 调 STS GetCallerIdentity; 有 Secret 再列 OSS bucket",
                         "run_script"),
    "aws-accesskey": ("high", "sts:GetCallerIdentity 验活; 只读列 bucket, 不下载数据", "run_script"),
    "google-api-key": ("medium", "只验有效性与配额归属, 不批量调用", "http_request"),
    "firebase-url": ("high", "试 `<url>/.json` 未授权读; 能读就评估数据面, 不写入", "http_request"),
    "amap-key": ("medium", "高德逆地理/POI 试一次, 只确认 key 有效", "http_request"),
    "baidu-map-key": ("medium", "调一次地点检索确认有效性", "http_request"),
    "tencent-map-key": ("medium", "调一次地点检索确认有效性", "http_request"),
    "private-key-block": ("high", "确认私钥用途 (SSH/JWT 签名); **不要**直接登录生产", "—"),
    "mongodb-uri": ("high", "连库只读: listDatabases + 前 5 个集合名, 不读业务数据", "run_script"),
    "mysql-uri": ("high", "连库只读: `SELECT version()` + 库名列表", "run_script"),
    "redis-uri": ("high", "只读 `INFO`/`DBSIZE`, 绝不 FLUSH", "run_script"),
    "jdbc-url": ("high", "优先用对应 CLI 只读验活 (version/库名)", "run_script"),
}

DEFAULT = ("medium", "先确认这个字符串是不是密钥 (看上下文与使用处), 再决定怎么验", "—")


def plan(secret: dict) -> dict:
    kind = str(secret.get("kind") or "")
    risk, action, tool = ACTIONS.get(kind, DEFAULT)
    return {"kind": kind, "label": secret.get("label") or kind, "risk": risk,
            "action": action, "tool": tool}


def _id(kind: str, value: str) -> str:
    return "sl-" + hashlib.sha1(f"{kind}|{value}".encode("utf-8")).hexdigest()[:10]


def record(repo, secrets: list[dict], *, source: str = "") -> int:
    """把发现的密钥写成"待验证线索" (同一条只落一次)。"""
    now = time.strftime("%Y-%m-%dT%H:%M:%S")
    added = 0
    for secret in secrets or []:
        item = plan(secret)
        lead_id = _id(item["kind"], str(secret.get("value") or secret.get("context") or ""))
        cur = repo.db.execute(
            "INSERT OR IGNORE INTO secret_lead(id,kind,label,file,context,action,risk,"
            "status,source,created_at,updated_at) VALUES (?,?,?,?,?,?,?,'open',?,?,?)",
            (lead_id, item["kind"], item["label"], str(secret.get("file") or ""),
             str(secret.get("context") or "")[:300], item["action"], item["risk"],
             source, now, now))
        if cur.rowcount:
            added += 1
    repo.db.commit()
    return added


def list_leads(repo, status: str = "open", limit: int = 50) -> list[dict]:
    rows = repo.db.execute(
        "SELECT * FROM secret_lead WHERE status=? ORDER BY"
        " CASE risk WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, created_at LIMIT ?",
        (status, limit)).fetchall()
    return [dict(r) for r in rows]


def close(repo, lead_id: str, *, status: str = "verified", evidence: str = "") -> dict:
    if status not in ("verified", "invalid", "dismissed"):
        return {"ok": False, "error": "status 只能是 verified/invalid/dismissed"}
    if not str(evidence or "").strip():
        return {"ok": False, "error": "关闭线索必须写证据 (traffic id / 错误码 / 文件路径)"}
    cur = repo.db.execute("UPDATE secret_lead SET status=?, evidence=?, updated_at=? WHERE id=?",
                          (status, str(evidence)[:300], time.strftime("%Y-%m-%dT%H:%M:%S"), lead_id))
    repo.db.commit()
    if cur.rowcount == 0:
        return {"ok": False, "error": f"线索不存在: {lead_id}"}
    return {"ok": True, "id": lead_id, "status": status}


def summary(repo) -> dict:
    rows = repo.db.execute("SELECT status, COUNT(*) n FROM secret_lead GROUP BY status")
    counts = {row["status"]: row["n"] for row in rows}
    return {"total": sum(counts.values()), "open": counts.get("open", 0),
            "verified": counts.get("verified", 0), "invalid": counts.get("invalid", 0)}
