from rangers.core import dag
from rangers.core.state import StateRepo


def test_run_lifecycle(tmp_path):
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.create_run("https://example.com")
    run = repo.get_run()
    assert run is not None and run["target_url"] == "https://example.com"
    repo.close()


def test_scope_origin_idempotent(tmp_path):
    repo = StateRepo(tmp_path / "s.sqlite")
    assert repo.add_scope_origin("https", "example.com", 443) is True
    assert repo.add_scope_origin("https", "example.com", 443) is False
    assert len(repo.list_scope_origins()) == 1


def test_seed_tasks_idempotent(tmp_path):
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.seed_stage_tasks(dag.TASK_SPECS)
    assert len(repo.list_tasks()) == len(dag.TASK_SPECS)
    repo.seed_stage_tasks(dag.TASK_SPECS)
    assert len(repo.list_tasks()) == len(dag.TASK_SPECS)


def test_current_stage_progress(tmp_path):
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.seed_stage_tasks(dag.TASK_SPECS)
    assert dag.current_stage(repo) == "surface"

    repo.db.execute("UPDATE task SET status='done' WHERE stage='surface'")
    repo.db.commit()
    assert dag.current_stage(repo) == "cve"

    repo.db.execute("UPDATE task SET status='skipped' WHERE stage IN ('cve','recon','plan')")
    repo.db.commit()
    assert dag.current_stage(repo) == "domain"

    repo.db.execute("UPDATE task SET status='done'")
    repo.db.commit()
    assert dag.current_stage(repo) is None


def test_concurrent_read_write_thread_safety(tmp_path):
    """domain 并行下多线程共享用一 repo: 读写交错不得抛错/串行损坏。"""
    import threading

    repo = StateRepo(tmp_path / "s.sqlite")
    repo.seed_stage_tasks(dag.TASK_SPECS)
    errors: list[str] = []
    barrier = threading.Barrier(6)

    def reader():
        try:
            barrier.wait()
            for _ in range(200):
                task = repo.get_task("file-001")
                assert task is not None and task["role"] == "file-agent"
                repo.list_tasks()
                repo.coverage_summary()
        except Exception as exc:
            errors.append(f"reader: {exc!r}")

    def writer(n):
        try:
            barrier.wait()
            for i in range(200):
                repo.add_event("stress", {"w": n, "i": i})
                repo.claim_task("file-001", "file-agent")
                repo.record_traffic(method="GET", url=f"http://x/{n}/{i}",
                                    host="x", path=f"/{n}/{i}", status=200)
        except Exception as exc:
            errors.append(f"writer: {exc!r}")

    threads = [threading.Thread(target=reader) for _ in range(3)]
    threads += [threading.Thread(target=writer, args=(n,)) for n in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors, errors
    assert repo.count_events() >= 600
    assert repo.count_traffic() >= 600
    task = repo.get_task("file-001")
    assert task["role"] == "file-agent"


def test_traffic_count_by_trust(tmp_path):
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.record_traffic(method="GET", url="https://example.com/", host="example.com", path="/", status=200)
    repo.record_traffic(
        method="GET", url="https://example.com/a", host="example.com", path="/a",
        status=404, source="imported", trusted=0,
    )
    assert repo.count_traffic() == 2
    assert repo.count_traffic(trusted=True) == 1
    assert repo.count_traffic(trusted=False) == 1


def test_event_log(tmp_path):
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.add_event("run.init", {"target": "https://example.com"})
    assert repo.count_events() == 1
