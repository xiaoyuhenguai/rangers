"""意图队列: 原子认领、租约回收、去重、父子/取消、run 记录。"""
from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from rangers.core import intents
from rangers.core.state import StateRepo


@pytest.fixture()
def db(tmp_path: Path) -> Path:
    path = tmp_path / "state.sqlite"
    StateRepo(path).close()      # 建表/迁移
    return path


def test_enqueue_dedup_and_parent_child(db):
    parent = intents.enqueue(db, kind="role", summary="测 /search", dedupe_key="plan:1")
    again = intents.enqueue(db, kind="role", summary="重复", dedupe_key="plan:1")
    assert again["deduped"] is True and again["id"] == parent["id"]

    child = intents.enqueue(db, kind="subagent", summary="子任务", parent_id=parent["id"])
    assert child["deduped"] is False
    assert [c["id"] for c in intents.children(db, parent["id"])] == [child["id"]]
    assert intents.stats(db)["by_status"] == {"pending": 2}
    assert intents.stats(db)["by_kind"] == {"role": 1, "subagent": 1}

    # 终态后 dedupe 键可以再次使用
    assert intents.stop(db, parent["id"])
    again2 = intents.enqueue(db, kind="role", summary="再测", dedupe_key="plan:1")
    assert again2["deduped"] is False and again2["id"] != parent["id"]


def test_priority_order_and_claim_one(db):
    low = intents.enqueue(db, kind="role", summary="低", priority=10)["id"]
    high = intents.enqueue(db, kind="role", summary="高", priority=90)["id"]
    claimed = intents.claim_next(db, "w1")
    assert claimed["id"] == high
    assert claimed["status"] == "claimed" and claimed["claimed_by"] == "w1"
    assert intents.claim_next(db, "w2")["id"] == low
    assert intents.claim_next(db, "w3") is None


def test_claim_is_atomic_under_concurrency(db):
    intent_id = intents.enqueue(db, kind="role", summary="只许一个人领")["id"]
    barrier = threading.Barrier(8)

    def claim(i):
        barrier.wait(timeout=5)
        return intents.claim_next(db, f"w{i}")

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(claim, range(8)))
    winners = [r for r in results if r is not None]
    assert len(winners) == 1 and winners[0]["id"] == intent_id
    assert intents.get(db, intent_id)["attempts"] == 1


def test_many_intents_are_claimed_exactly_once(db):
    ids = {intents.enqueue(db, kind="role", summary=f"t{i}", priority=i)["id"]
           for i in range(40)}
    seen: list[str] = []
    lock = threading.Lock()

    def worker(name):
        while True:
            item = intents.claim_next(db, name)
            if item is None:
                return
            with lock:
                seen.append(item["id"])

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(worker, [f"w{i}" for i in range(8)]))
    assert len(seen) == 40 and len(set(seen)) == 40 and set(seen) == ids


def test_lease_expiry_requeues_then_fails_at_retry_limit(db):
    intent_id = intents.enqueue(db, kind="role", summary="会过期", max_attempts=2)["id"]
    first = intents.claim_next(db, "w1", lease_seconds=0.01)
    assert first["id"] == intent_id
    assert intents.reap_expired(db, now=9999999999) == 1
    row = intents.get(db, intent_id)
    assert row["status"] == "pending" and row["claimed_by"] is None and row["attempts"] == 1

    second = intents.claim_next(db, "w2", lease_seconds=0.01)
    assert second["id"] == intent_id and second["attempts"] == 2
    assert intents.reap_expired(db, now=9999999999) == 1
    row = intents.get(db, intent_id)
    assert row["status"] == "failed" and "retries exhausted" in row["error"]


def test_complete_fail_stop_tree_and_runs(db):
    root = intents.enqueue(db, kind="role", summary="根")["id"]
    child = intents.enqueue(db, kind="subagent", summary="子", parent_id=root)["id"]
    grand = intents.enqueue(db, kind="subagent", summary="孙", parent_id=child)["id"]
    claimed = intents.claim_next(db, "w1")
    assert intents.start(db, claimed["id"], "w1")
    run_id = intents.start_run(db, claimed["id"], "auto", worker="w1")
    assert intents.finish_run(db, run_id, status="done", tokens_in=10, tokens_out=5)
    runs = intents.list_runs(db, intent_id=claimed["id"])
    assert runs[0]["status"] == "done" and runs[0]["tokens_in"] == 10

    assert intents.stop_tree(db, root, "用户停止") >= 2
    assert intents.get(db, child)["status"] == "stopped"
    assert intents.get(db, grand)["status"] == "stopped"

    other = intents.enqueue(db, kind="role", summary="可重试")["id"]
    intents.claim_next(db, "w2")
    assert intents.fail(db, other, "boom", retry=True)
    assert intents.get(db, other)["status"] == "pending"
    assert intents.complete(db, other, {"ok": True}) is False   # pending 不能直接完成


def test_heartbeat_keeps_lease_alive(db):
    intent_id = intents.enqueue(db, kind="role", summary="心跳")["id"]
    intents.claim_next(db, "w1", lease_seconds=0.01)
    assert intents.heartbeat(db, intent_id, "w1", lease_seconds=60)
    assert intents.heartbeat(db, intent_id, "w2", lease_seconds=60) is False
    assert intents.reap_expired(db) == 0
