"""可插拔流水线: 阶段顺序 / 自定义阶段 / 阶段上的 Agent 指派。

- `pipeline_stage`: 每个工作区自己的阶段顺序（内置 10 阶段 + 自定义阶段）；
- `pipeline_assignment`: 在某个阶段额外挂一个执行型 Agent（新增，不替代内置任务）；
  指派会创建一个 `task`（role=agent_id），协作 planner 会像普通阶段任务一样调度它。
"""
from __future__ import annotations

import re

from rangers.core import agents as agents_mod
from rangers.core import dag
from rangers.core.state import new_id, utcnow

STAGE_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,39}$")
ASSIGNABLE_TYPES = ("worker", "reporter", "retester")


def list_stages(repo) -> list[dict]:
    rows = repo.db.execute(
        "SELECT key,label,position,builtin FROM pipeline_stage ORDER BY position,key"
    ).fetchall()
    return [dict(r) for r in rows]


def stage_label(repo, key: str) -> str:
    row = repo.db.execute("SELECT label FROM pipeline_stage WHERE key=?", (key,)).fetchone()
    return row["label"] if row else key


def add_stage(repo, key: str, label: str, *, after: str | None = None,
              before: str | None = None) -> dict:
    key = str(key or "").strip().lower()
    label = str(label or "").strip()
    if not STAGE_KEY_RE.match(key):
        raise ValueError("阶段 key 只能是小写字母/数字/-/_, 2-40 位")
    if key in dag.STAGES:
        raise ValueError(f"内置阶段已存在: {key}")
    if not label:
        raise ValueError("阶段名称不能为空")
    if len(label) > 40:
        raise ValueError("阶段名称最多 40 字")
    stages = list_stages(repo)
    by_key = {row["key"]: row for row in stages}
    if key in by_key:
        raise ValueError(f"阶段已存在: {key}")
    if after and after not in by_key:
        raise ValueError(f"after 阶段不存在: {after}")
    if before and before not in by_key:
        raise ValueError(f"before 阶段不存在: {before}")
    if after:
        position = by_key[after]["position"] + 1
    elif before:
        position = by_key[before]["position"]
    else:
        position = (max((row["position"] for row in stages), default=-1) + 1)
    repo.db.execute("UPDATE pipeline_stage SET position=position+1 WHERE position>=?",
                    (position,))
    repo.db.execute(
        "INSERT INTO pipeline_stage(key,label,position,builtin,created_at) VALUES (?,?,?,0,?)",
        (key, label, position, utcnow()))
    repo.db.commit()
    return {"key": key, "label": label, "position": position, "builtin": False}


def delete_stage(repo, key: str) -> bool:
    row = repo.db.execute("SELECT builtin FROM pipeline_stage WHERE key=?", (key,)).fetchone()
    if row is None:
        return False
    if row["builtin"]:
        raise ValueError("内置阶段不能删除")
    active = repo.db.execute(
        "SELECT COUNT(*) AS n FROM task WHERE stage=? AND status NOT IN ('done','skipped')",
        (key,)).fetchone()
    if active and active["n"]:
        raise ValueError("该阶段还有未闭合任务, 先处理或删除这些任务")
    repo.db.execute("DELETE FROM pipeline_assignment WHERE stage=?", (key,))
    repo.db.execute("DELETE FROM pipeline_stage WHERE key=?", (key,))
    repo.db.commit()
    return True


def list_assignments(repo, stage: str | None = None) -> list[dict]:
    sql = ("SELECT a.id,a.stage,a.agent_id,a.title,a.task_id,a.created_at,"
           " t.status AS task_status FROM pipeline_assignment a"
           " LEFT JOIN task t ON t.id=a.task_id")
    args: list = []
    if stage:
        sql += " WHERE a.stage=?"
        args.append(stage)
    sql += " ORDER BY a.created_at, a.id"
    out = []
    for row in repo.db.execute(sql, args).fetchall():
        item = dict(row)
        spec = agents_mod.get_agent(item["agent_id"])
        item["agent_name"] = spec["name"] if spec else item["agent_id"]
        out.append(item)
    return out


def add_assignment(repo, stage: str, agent_id: str, title: str | None = None) -> dict:
    stage = str(stage or "").strip()
    if repo.db.execute("SELECT 1 FROM pipeline_stage WHERE key=?", (stage,)).fetchone() is None:
        raise ValueError(f"阶段不存在: {stage}")
    agent_id = str(agent_id or "").strip()
    spec = agents_mod.get_agent(agent_id)
    if spec is None or not spec.get("enabled", True):
        raise ValueError(f"Agent 不存在或已禁用: {agent_id}")
    if spec.get("kind") == "role":
        raise ValueError("流程角色模板不能直接指派; 先克隆成自定义 Agent")
    if spec.get("agent_type") not in ASSIGNABLE_TYPES:
        raise ValueError("只有 worker / reporter / retester 类型的 Agent 能绑定阶段任务")
    title = (title or f"{spec['name']} · {stage_label(repo, stage)}").strip()[:80]
    base = f"pipe-{stage}-{agent_id}"
    task_id, index = base, 2
    while repo.get_task(task_id) is not None:
        task_id = f"{base}-{index}"
        index += 1
    repo.add_task(task_id, stage, agent_id, title, capability=agent_id)
    assignment_id = new_id("assign")
    repo.db.execute(
        "INSERT INTO pipeline_assignment(id,stage,agent_id,title,task_id,created_at)"
        " VALUES (?,?,?,?,?,?)",
        (assignment_id, stage, agent_id, title, task_id, utcnow()))
    repo.db.commit()
    return {"id": assignment_id, "stage": stage, "agent_id": agent_id,
            "agent_name": spec["name"], "title": title, "task_id": task_id}


def delete_assignment(repo, assignment_id: str) -> bool:
    row = repo.db.execute(
        "SELECT a.*, t.status AS task_status FROM pipeline_assignment a"
        " LEFT JOIN task t ON t.id=a.task_id WHERE a.id=?", (assignment_id,)).fetchone()
    if row is None:
        return False
    status = row["task_status"]
    if status == "claimed":
        raise ValueError("该任务正在执行; 先停止对应意图再删除")
    active = repo.db.execute(
        "SELECT 1 FROM agent_intent WHERE task_id=? AND status IN ('pending','claimed','running') LIMIT 1",
        (row["task_id"],)).fetchone()
    if active is not None:
        raise ValueError("该任务还有活跃意图; 先停止意图再删除")
    if status in ("pending", "reopened", "error"):
        repo.db.execute("DELETE FROM task WHERE id=?", (row["task_id"],))
    repo.db.execute("DELETE FROM pipeline_assignment WHERE id=?", (assignment_id,))
    repo.db.commit()
    return True


def pipeline_view(repo) -> dict:
    stages = list_stages(repo)
    assignments = list_assignments(repo)
    grouped: dict[str, list] = {}
    for item in assignments:
        grouped.setdefault(item["stage"], []).append(item)
    current = dag.current_stage(repo)
    return {
        "current": current,
        "stages": [{**row, "current": row["key"] == current,
                    "assignments": grouped.get(row["key"], [])} for row in stages],
    }
