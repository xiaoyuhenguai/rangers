"""sweep 模块: candidates 加载/过滤 → 批量 workspace → 执行汇总 + CLI。"""
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from rangers.core.paths import DB_NAME
from rangers.core.state import StateRepo
from rangers.modules.sweep import service
from rangers.modules.sweep.cli import app as sweep_cli


def _write_candidates(path: Path, domain="example.com") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "domain": domain, "counts": {"high": 2, "medium": 1, "low": 1},
        "candidates": [
            {"host": "a.example.com", "priority": "high",
             "reasons": ["硬编码密钥 x1"], "techs": [],
             "origins": [{"scheme": "https", "status": 200, "title": "A",
                          "url": "https://a.example.com/"}]},
            {"host": "b.example.com", "priority": "medium",
             "reasons": ["高危技术栈: ThinkPHP"], "techs": ["ThinkPHP"],
             "origins": [{"scheme": "http", "status": 200, "title": "B",
                          "url": "http://b.example.com/"}]},
            {"host": "c.example.com", "priority": "low", "reasons": ["存活"],
             "techs": [], "origins": []},
            {"host": "d.example.com", "priority": "high", "reasons": ["git 仓库泄露"],
             "techs": [], "origins": [{"scheme": "https", "status": 200, "title": "D",
                                       "url": "https://d.example.com/"}]},
        ],
    }, ensure_ascii=False), encoding="utf-8")
    return path


def _assert_workspace_ready(ws: Path, target: str) -> None:
    assert (ws / DB_NAME).is_file()
    repo = StateRepo(ws / DB_NAME)
    try:
        run = repo.get_run()
        assert run is not None and run["target_url"] == target
        assert repo.list_tasks()  # 阶段任务已种子
        assert repo.list_scope_origins()
        kinds = [e["kind"] for e in repo.list_events(limit=10)]
        assert "run.init" in kinds and "sweep.planned" in kinds
    finally:
        repo.close()


def test_plan_sweep_filters_and_inits(tmp_path):
    cands = _write_candidates(tmp_path / "explore" / "example.com" / "candidates.json")
    ws_root = tmp_path / "ws"

    result = service.plan_sweep([str(cands)], tmp_path / "sweep",
                                priorities=("high", "medium"), max_targets=2,
                                ws_root=ws_root)

    plan = result["plan"]
    assert result["selected"] == 2 and result["created"] == 2
    # high 优先, 同级按 host: a < d; b/c 被过滤或截断
    assert [e["host"] for e in plan["targets"]] == ["a.example.com", "d.example.com"]
    assert plan["candidates_total"] == 4 and plan["filtered_out"] == 1

    _assert_workspace_ready(ws_root / "a.example.com", "https://a.example.com")
    _assert_workspace_ready(ws_root / "d.example.com", "https://d.example.com")
    assert not (ws_root / "b.example.com").exists()
    assert not (ws_root / "c.example.com").exists()

    out = tmp_path / "sweep" / "example.com"
    saved = json.loads((out / "sweep-plan.json").read_text(encoding="utf-8"))
    assert [e["host"] for e in saved["targets"]] == ["a.example.com", "d.example.com"]
    summary = (out / "summary.md").read_text(encoding="utf-8")
    assert "a.example.com" in summary and "仅初始化" in summary

    # 幂等: 重跑不重复建
    result2 = service.plan_sweep([str(cands)], tmp_path / "sweep",
                                 priorities=("high", "medium"), max_targets=2,
                                 ws_root=ws_root)
    assert result2["created"] == 0 and result2["selected"] == 2


def test_plan_sweep_progress(tmp_path):
    """progress 回调按阶段回报 (桌面端总览据此点亮联动流程)。"""
    cands = _write_candidates(tmp_path / "explore" / "example.com" / "candidates.json")
    seen: list[str] = []
    service.plan_sweep([str(cands)], tmp_path / "sweep", max_targets=2,
                       ws_root=tmp_path / "ws", progress=seen.append)
    assert seen == ["load", "filter", "init", "plan"]


def test_plan_sweep_domain_input_inline_explore(tmp_path):
    # 内联 explore: 域名输入 → explore_fn 产出 candidates.json
    def fake_explore(domains, out_base):
        assert domains == ["example.com"]
        out = Path(out_base) / "example.com"
        _write_candidates(out / "candidates.json")
        return [{"domain": "example.com", "out_dir": str(out)}]

    result = service.plan_sweep(["example.com"], tmp_path / "sweep",
                                ws_root=tmp_path / "ws",
                                explore_fn=fake_explore,
                                explore_out=tmp_path / "explore")
    assert result["selected"] == 3  # 默认 high+medium: a/b/d
    assert (tmp_path / "ws" / "a.example.com" / DB_NAME).is_file()


def test_plan_sweep_invalid_input(tmp_path):
    with pytest.raises(ValueError):
        service.plan_sweep(["notafileordomain"], tmp_path / "sweep",
                           ws_root=tmp_path / "ws")


def test_execute_sweep_with_injected_runner(tmp_path):
    cands = _write_candidates(tmp_path / "c" / "candidates.json")
    service.plan_sweep([str(cands)], tmp_path / "sweep", max_targets=10,
                       priorities=("high", "medium", "low"), ws_root=tmp_path / "ws")
    plan_path = tmp_path / "sweep" / "example.com" / "sweep-plan.json"

    calls: list[str] = []

    def fake_run_one(entry, cfg):
        calls.append(entry["host"])
        repo = StateRepo(Path(entry["workspace"]) / DB_NAME)
        try:
            repo.add_finding("SQL注入", "sqli", severity="high", status="confirmed")
        finally:
            repo.close()
        return {"done": True}

    def broken_run_one(entry, cfg):
        if entry["host"] == "c.example.com":
            raise RuntimeError("LLM not configured")
        return fake_run_one(entry, cfg)

    result = service.execute_sweep(plan_path, run_one=broken_run_one)

    # c 走 broken 分支, 在 append 前抛异常 → calls 只含 a/b/d
    assert sorted(calls) == ["a.example.com", "b.example.com", "d.example.com"]
    by_ws = {Path(s["workspace"]).name: s for s in result["stats"]}
    assert by_ws["a.example.com"]["findings"] == {"high": 1}
    assert by_ws["c.example.com"]["exec_ok"] is False
    assert "LLM not configured" in by_ws["c.example.com"]["exec_error"]
    assert by_ws["a.example.com"]["exec_ok"] is True

    updated = json.loads(plan_path.read_text(encoding="utf-8"))
    status = {e["host"]: e["status"] for e in updated["targets"]}
    assert status["c.example.com"] == "error"
    assert status["a.example.com"] == "executed"
    summary = (tmp_path / "sweep" / "example.com" / "summary.md").read_text(encoding="utf-8")
    assert "执行结果" in summary and "✗" in summary


def test_cli_plan_and_execute(tmp_path, monkeypatch):
    runner = CliRunner()
    cands = _write_candidates(tmp_path / "c" / "candidates.json")

    r = runner.invoke(sweep_cli,
                      ["plan", str(cands), "--out", str(tmp_path / "s"),
                       "--ws-root", str(tmp_path / "ws")])
    assert r.exit_code == 0, r.output
    assert "a.example.com" in r.output

    plan_path = tmp_path / "s" / "example.com" / "sweep-plan.json"

    # execute 无 --yes → 拒绝
    r2 = runner.invoke(sweep_cli, ["execute", str(plan_path)])
    assert r2.exit_code == 1 and "授权" in r2.output

    def fake_execute(plan_path_, **kw):
        return {"out_dir": str(plan_path_.parent), "results": [
            {"host": "a.example.com", "ok": True, "result": {}}],
            "stats": [{"workspace": str(tmp_path / "ws" / "a.example.com"),
                       "stage": "report", "findings": {"high": 1},
                       "exec_ok": True}]}

    monkeypatch.setattr(service, "execute_sweep", fake_execute)
    r3 = runner.invoke(sweep_cli, ["execute", str(plan_path), "--yes"])
    assert r3.exit_code == 0, r3.output
    assert "1/1" in r3.output or "成功" in r3.output


def test_module_mounted_on_main_cli():
    from rangers.modules import get, load_cli_groups

    spec = get("sweep")
    assert spec is not None and spec.installed is True
    groups = {s.name for s, _ in load_cli_groups()}
    assert "sweep" in groups

    import rangers.cli as cli_mod

    mounted = {g.name for g in cli_mod.app.registered_groups}
    assert "sweep" in mounted
