"""Bounded live-model check: recover evidence beyond a persisted tool preview.

Only synthetic local tools are mounted. No target requests or scanning tools.
Run from the repository root with the project's Python environment.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import secrets
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from langchain_core.messages import HumanMessage
from langchain_core.tools import StructuredTool

from rangers.agent_chat.graph import build_chat_agent
from rangers.agent_chat.research_tools import make_research_tools
from rangers.agent_chat.tools import _cap
from rangers.config import load_config
from rangers.core.sessions import SessionLog
from rangers.core.state import StateRepo
from rangers.llm.factory import get_model, get_model_by_spec


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", help="Optional provider:model from project configuration")
    args = parser.parse_args()
    cfg = load_config()
    cfg.runtime.budget_enabled = True
    cfg.runtime.max_model_calls = 6
    cfg.runtime.max_model_tokens = 100000
    model = get_model_by_spec(cfg, args.model) if args.model else get_model(cfg, "chat")
    model.request_timeout = 60
    model.max_retries = 0
    root = Path(__file__).resolve().parents[1] / "tmp"
    root.mkdir(exist_ok=True)
    ws = Path(tempfile.mkdtemp(prefix="agent-fidelity-", dir=root))
    repo = StateRepo(ws / "state.sqlite")
    answer = secrets.token_hex(12)

    def fixture_read() -> str:
        """Read synthetic evidence containing the requested answer near its end."""
        return _cap({"padding": "fixture data " * 1500, "answer": answer})

    reader = next(t for t in make_research_tools(repo, ws, cfg) if t.name == "tool_result_read")
    mounted = [StructuredTool.from_function(fixture_read), reader]
    report = {"model": model.model_name, "workspace": str(ws), "passed": False}
    print(json.dumps({"started": True, "model": model.model_name, "workspace": str(ws)}), flush=True)
    try:
        with patch("rangers.agent_chat.tools.make_tools", return_value=mounted), patch(
            "rangers.agent_chat.graph.get_fast_model", return_value=model
        ):
            graph = build_chat_agent(cfg, repo, ws, model=model)
            result = await asyncio.wait_for(graph.ainvoke({"messages": [HumanMessage(content=(
                "Execute this local tool test now: call fixture_read, recover the exact value of "
                "the answer field from its complete output, then reply with that value. "
                "If the preview is truncated use tool_result_read with query to locate answer. "
                "Only the two listed tools are available and necessary. Do not guess."))]},
                config={"recursion_limit": 20}), timeout=180)
        report["passed"] = answer in str(result["messages"][-1].content)
    except Exception as exc:
        # Do not dump provider exceptions, which may contain request headers.
        report["error_type"] = type(exc).__name__
    finally:
        calls = [dict(r) for r in repo.db.execute("SELECT name,status FROM tool_execution")]
        usage = repo.db.execute("SELECT COUNT(*), COALESCE(SUM(actual),0) FROM model_usage").fetchone()
        requests = SessionLog(repo.db_path).read(kind="model.request")
        report.update(tool_calls=calls, model_calls=usage[0], reported_tokens=usage[1],
                      reasoning_turns=sum(bool(m["data"].get("additional_kwargs", {}).get("reasoning_content"))
                                          for r in requests for m in r["messages"] if m["type"] == "ai"))
        (ws / "result.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        repo.close()
    print(json.dumps(report), flush=True)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
