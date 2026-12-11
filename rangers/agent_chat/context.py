from __future__ import annotations

from langchain_core.messages import HumanMessage

# 上下文不设字节上限: 历史消息原样发给模型 (超出模型窗口由厂商 API 直接报错,
# 不做本地裁剪/丢弃, 避免"看着继续了其实历史被吃掉"的隐性状态损坏)。


def remember_context(repo, messages):
    from rangers.core.sessions import SessionLog
    instructions = [{"position": i, "content": m.content} for i, m in enumerate(messages)
                    if isinstance(m, HumanMessage)]
    facts = [dict(r) for r in repo.db.execute(
        "SELECT f.id,substr(f.title,1,240) AS title FROM finding f WHERE f.status='confirmed' AND "
        "EXISTS (SELECT 1 FROM verification_result v WHERE v.finding_id=f.id AND v.status='confirmed') "
        "ORDER BY f.id LIMIT 30")]
    todos = [dict(r) for r in repo.db.execute(
        "SELECT id,substr(title,1,240) AS title,status FROM task WHERE status NOT IN ('done','skipped') ORDER BY id LIMIT 30")]
    candidates = [dict(r) for r in repo.db.execute(
        "SELECT id,substr(title,1,240) AS title,status FROM finding WHERE status='candidate' ORDER BY updated_at DESC,id LIMIT 20")]
    attempts = [dict(r) for r in repo.db.execute(
        "SELECT id,node_id,param,vuln_class,technique,result,traffic_id,substr(note,1,240) AS note "
        "FROM test_ledger ORDER BY id DESC LIMIT 20")]
    refutations = [dict(r) for r in repo.db.execute(
        "SELECT hypothesis_id,traffic_id,substr(reason,1,240) AS reason "
        "FROM hypothesis_refutation ORDER BY rowid DESC LIMIT 20")]
    identities = [dict(r) for r in repo.db.execute(
        "SELECT name,substr(identity,1,120) AS identity,valid,substr(validity_reason,1,240) AS validity_reason "
        "FROM http_session ORDER BY name LIMIT 20")]
    memory = {"goal": instructions[0] if instructions else None,
              "user_requirements": instructions[1:], "verified_facts": facts, "pending_tasks": todos,
              "candidate_findings": candidates, "recent_attempts": attempts,
              "refuted_hypotheses": refutations, "identity_refs": identities}
    SessionLog(repo.db_path).remember(memory)
    # User instructions remain role=user in the live history; repository facts are
    # quoted data, never promoted to system instructions.
    return memory
