import io
import json

from langchain_core.messages import AIMessage, ToolMessage
from rich.console import Console
from typer.testing import CliRunner

from rangers import cli
from rangers.agent_chat import graph, repl
from rangers.config import RangersConfig
from rangers.core import dag
from rangers.core.paths import DB_NAME
from rangers.core.runtime import load_checkpoint
from rangers.core.state import StateRepo
from rangers.desktop.chat_service import ChatSession
from tests.test_chat_agent import ScriptedModel


def test_cli_repl_desktop_share_claim_and_completion_gate(tmp_path, monkeypatch):
    cfg = RangersConfig()
    original_build = graph.build_chat_agent

    def build(cfg, repo, ws, model=None, workflow=False, **kwargs):
        script = [AIMessage(content="test")]
        for name, arguments in (
            ("task_next", {}),
            ("task_complete", {"task_id": "completeness-001", "summary": "no evidence yet"}),
            ("task_next", {}),
            ("agent_pause", {"reason": "baseline required"}),
        ):
            script.append(AIMessage(content="", tool_calls=[{
                "id": f"call-{len(script)}", "name": name, "args": arguments}]))
        script.append(AIMessage(content="paused; baseline required"))
        return original_build(cfg, repo, ws, model=ScriptedModel(script=script), workflow=workflow)

    monkeypatch.setattr(graph, "build_chat_agent", build)
    monkeypatch.setattr(cli, "load_config", lambda: cfg)
    monkeypatch.setattr(repl, "llm_available", lambda *args: True)
    snapshots = []
    for entry in ("cli", "repl", "desktop"):
        ws = tmp_path / entry
        ws.mkdir()
        repo = StateRepo(ws / DB_NAME)
        try:
            repo.create_run("http://127.0.0.1:1")
            repo.seed_stage_tasks(dag.TASK_SPECS)
            for task_id, stage, _, _ in dag.TASK_SPECS:
                if stage == "completeness":
                    break
                repo.complete_task(task_id, "done", "fixture setup")
            repo.add_surface_node("node:test", "parameter")
            repo.add_plan_item("plan:test", "node:test", "sqli")
            if entry == "cli":
                result = CliRunner().invoke(cli.app, ["run", str(ws)])
                assert result.exit_code == 1 and "Unresolved stage: completeness" in result.output, result.output
            elif entry == "repl":
                console = Console(file=io.StringIO())
                answers = iter(["continue the workflow", "/exit"])
                monkeypatch.setattr(console, "input", lambda *args: next(answers))
                monkeypatch.setattr(repl, "Console", lambda: console)
                repl.run_repl(repo, ws, cfg, workflow=True)
            else:
                session = ChatSession(repo, ws, cfg, workflow=True)
                session._run("continue the workflow")
                assert session.error is None
            messages = load_checkpoint(repo)
            results = [json.loads(m.content) for m in messages if isinstance(m, ToolMessage)]
            assert results[0]["task_id"] == results[2]["task_id"] == "completeness-001"
            assert results[1]["blocked"]
            assert results[3]["paused"]
            assert "baseline required" in messages[-1].content
            assert repo.count_traffic() == 0
            assert dag.current_stage(repo) == "completeness"
            snapshots.append(([(t["id"], t["status"]) for t in repo.list_tasks()], results))
        finally:
            repo.close()
    assert snapshots[0] == snapshots[1] == snapshots[2]
