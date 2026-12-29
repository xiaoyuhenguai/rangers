"""End-to-end: 本地靶机上的确定性全流程 (surface → report)。

这一版断言的是**闭合**, 不再是"必然暂停":
- 每个发现都必须由 verification 独立重放得出终态 (confirmed/reproduced/rejected);
- coverage 必须收口 (untested == 0) —— 静态资源不再制造假缺口;
- `final_report_gate` 必须可达通过, 正式报告能被真正导出。

`report-001` 是唯一允许停在未完成的阶段任务: 这是 R01 的设计决定 —— 报告 agent 只出
草稿, **正式导出必须是一个显式动作** (用户 rangers report --final, 或 agent 用
report_export(final=true))。本测试模拟该显式动作, 并断言它之后全流程无未闭合阶段。
"""
import json
import os
from urllib.parse import urlparse

import pytest

from rangers.config import RangersConfig
from rangers.core import dag
from rangers.core.state import StateRepo
from rangers.graph.build import build_app, run_workflow
from rangers.graph.guards import final_report_gate
from rangers.report import vuln_report


@pytest.fixture()
def e2e_env(tmp_path, monkeypatch, target_server):
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    ws = tmp_path / "ws"
    for sub in ("evidence", "reports", "traffic"):
        (ws / sub).mkdir(parents=True, exist_ok=True)
    repo = StateRepo(ws / "state.sqlite")
    repo.create_run(target_server)
    parsed = urlparse(target_server)
    repo.add_scope_origin(parsed.scheme, parsed.hostname, parsed.port, note="e2e")
    repo.seed_stage_tasks(dag.TASK_SPECS)
    # POST 是 P3 (业务写, 自动放行); P2 覆盖 PUT/PATCH/DELETE 类重放
    repo.grant_approval("P2", "domain testing", uses=500)
    yield repo, ws, target_server
    repo.close()


def test_e2e_full_workflow(e2e_env):
    repo, ws, target = e2e_env
    cfg = RangersConfig()
    app = build_app(repo, ws, cfg, max_steps=200, mode="deterministic")

    events: list[tuple[str, dict]] = []

    def on_event(kind, payload):
        events.append((kind, payload))

    final = run_workflow(app, on_event=on_event)

    tasks = {t["id"]: t["status"] for t in repo.list_tasks()}
    # 只允许 report-001 停在未完成 —— 它的闭合需要一个显式导出动作 (见文件头说明)
    unfinished = {tid: status for tid, status in tasks.items()
                  if status != "done" and tid != "report-001"}
    assert not unfinished, (
        f"仍有未闭合任务: {unfinished}\n"
        f"halted={final.get('halted')}\n"
        f"recent_events={events[-12:]}")
    assert "Draft generated" in str(final.get("halted") or ""), final.get("halted")

    # domain 阶段的确定性派发确实发生 (串行, 不假装并行)
    dispatched = [p["task"] for k, p in events if k == "task.dispatch" and p["stage"] == "domain"]
    assert dispatched and dispatched[0].endswith("-001")

    # 发现: 靶机含 sqli/xss/lfi/未授权/硬编码密钥, 每个都必须有独立重放得出的终态
    findings = repo.list_findings()
    classes = {f["vuln_class"] for f in findings}
    assert {"sqli", "xss"} <= classes, classes
    for finding in findings:
        assert finding["status"] in ("confirmed", "reproduced", "rejected"), \
            (finding["id"], finding["status"])
        assert repo.list_verification_results(finding["id"]), \
            f"{finding['id']} 缺少 verification_result 记录"

    # 结构化判定必须真的跑过一次独立重放 (而不是只有启发式)
    replayed = [r for f in findings for r in repo.list_verification_results(f["id"])
                if r["evaluator"] == "independent-replay"]
    assert replayed, "没有任何独立重放记录"
    confirmed = [f for f in findings if f["status"] == "confirmed"]
    assert confirmed, "结构化判定未产出任何 confirmed"
    assert any(r["status"] == "confirmed" and r["evaluator"] == "independent-replay"
               for f in confirmed for r in repo.list_verification_results(f["id"]))

    # coverage 收口: 静态资源不再制造 untested 假缺口
    summary = repo.coverage_summary()
    assert summary.get("untested", 0) == 0, summary

    # 报告门禁必须**可达通过** —— 这是本次修复的核心 (旧版这里恒不可过)
    gate = final_report_gate(repo, ws)
    assert gate is None, f"报告门禁仍不可达: {gate}"

    # 显式正式导出 (模拟用户 `rangers report --final` / agent 的 report_export)
    md, js = vuln_report.generate(repo, ws, draft=False)
    assert md.exists() and js.exists()
    data = json.loads(js.read_text(encoding="utf-8"))
    assert data["assessment_complete"] is True and data["gate_reason"] is None
    assert data["findings"], "正式报告里没有任何已确认发现"

    # 导出后 report-001 才能闭合, 且全流程无未闭合阶段
    repo.complete_task("report-001", "done", "final report exported by operator action")
    assert dag.current_stage(repo) is None

    # 证据目录非空
    assert list((ws / "evidence").iterdir())
