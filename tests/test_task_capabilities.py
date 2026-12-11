import json
import sqlite3
from types import SimpleNamespace

from rangers.agents import CAPABILITY_EXECUTORS
from rangers.agents.base import Outcome
from rangers.config import RangersConfig
from rangers.core import dag
from rangers.core.state import StateRepo
from rangers.graph.nodes import RangersApp


def test_cve_executes_analysis_not_surface(tmp_path, monkeypatch):
    from rangers.agents import surface
    repo = StateRepo(tmp_path / "state.sqlite")
    repo.seed_stage_tasks(dag.TASK_SPECS)
    repo.add_surface_node("tech", "technology", attrs={"name": "example", "version": "1"})
    calls = []
    # 新契约: CveDb() 无参 (本地快照缺失时自动走联网后端, 这里注入假库避免联网)
    monkeypatch.setattr(surface, "CveDb", lambda *a, **kw: SimpleNamespace(
        mode="local",
        analyze_product=lambda name, version, limit: calls.append((name, version)) or [],
        close=lambda: None))
    monkeypatch.setitem(CAPABILITY_EXECUTORS, "surface", lambda ctx: (_ for _ in ()).throw(AssertionError("surface executed")))
    app = RangersApp(repo, tmp_path, RangersConfig())
    monkeypatch.setattr(app, "_build_llm", lambda role: None)
    assert app._run_one_task("cve-001")["done"] == "done"
    assert calls == [("example", "1")]
    assert repo.list_events(kind="cve.hits")
    repo.close()


def test_chat_builtin_uses_capability_with_changed_role(tmp_path, monkeypatch):
    from rangers.agent_chat.workflow import make_workflow_tools
    repo = StateRepo(tmp_path / "state.sqlite")
    repo.add_task("cve-001", "cve", "custom-prompt-role", "CVE")
    repo.claim_task("cve-001", "test")
    calls = []
    monkeypatch.setitem(CAPABILITY_EXECUTORS, "cve", lambda ctx: calls.append(ctx.role) or Outcome("done"))
    tool = next(t for t in make_workflow_tools(repo, tmp_path, RangersConfig()) if t.name == "run_builtin")
    assert json.loads(tool.invoke({"task_id": "cve-001"}))["ok"]
    assert calls == ["custom-prompt-role"]
    repo.close()


def test_domain_dispatch_is_serial_and_ordered(tmp_path, monkeypatch):
    import rangers.graph.nodes as nodes
    repo = StateRepo(tmp_path / "state.sqlite")
    for capability in reversed(dag.DOMAIN_ORDER):
        repo.add_task(capability + "-001", "domain", "unrelated", capability)
    monkeypatch.setattr(nodes, "check_entry_gates", lambda *args: None)
    app = RangersApp(repo, tmp_path, RangersConfig())
    for capability in dag.DOMAIN_ORDER:
        state = app.supervisor({})
        assert state["task_id"] == capability + "-001"
        assert state["task_ids"] == []
        repo.complete_task(state["task_id"])
    repo.close()


def test_unknown_capability_never_falls_back_to_role(tmp_path):
    repo = StateRepo(tmp_path / "state.sqlite")
    repo.add_task("custom", "domain", "surface-agent", "custom")
    app = RangersApp(repo, tmp_path, RangersConfig())
    assert "no executor" in app._run_one_task("custom")["halted"]
    repo.close()


def test_legacy_migration_backup_and_idempotence(tmp_path):
    path = tmp_path / "state.sqlite"
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE task (id TEXT PRIMARY KEY, stage TEXT, role TEXT, title TEXT, status TEXT, claimed_by TEXT, summary TEXT, created_at TEXT, updated_at TEXT)")
        conn.execute("INSERT INTO task VALUES ('cve-001','cve','surface-agent','CVE','done',NULL,'legacy','x','x')")
    repo = StateRepo(path)
    assert repo.get_task("cve-001")["capability"] == "cve"
    assert repo.get_task("cve-001")["summary"] == "legacy"
    repo.close()
    backups = list(tmp_path.glob("*.bak"))
    assert len(backups) == 1
    with sqlite3.connect(backups[0]) as conn:
        assert "capability" not in {r[1] for r in conn.execute("PRAGMA table_info(task)")}
    StateRepo(path).close()
    assert list(tmp_path.glob("*.bak")) == backups


def test_domain_order_is_low_risk_first():
    """注入放最后: SQL 元字符最容易触发 WAF 封 IP, 提前封了就什么都测不了。"""
    assert dag.DOMAIN_ORDER[0] == "auth"
    assert dag.DOMAIN_ORDER[-1] == "injection"
