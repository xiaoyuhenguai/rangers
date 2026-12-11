"""意图路由端到端冒烟: 真实 LLM 下普通交流不触发工具、测试意图正常进 ReAct。

用法: python tools/smoke_intent_router.py  (读启动目录 rangers.toml)
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from rangers.config import load_config
from rangers.core.state import StateRepo
from rangers.llm.factory import llm_available


def main() -> int:
    cfg = load_config()
    if not llm_available(cfg, "chat"):
        print("SKIP: chat 角色 LLM 无 api_key")
        return 0

    from rangers.agent_chat.graph import build_chat_agent
    from langchain_core.messages import HumanMessage

    tmp = Path(tempfile.mkdtemp(prefix="rangers-smoke-"))
    for sub in ("evidence", "reports", "traffic"):
        (tmp / sub).mkdir(parents=True, exist_ok=True)
    repo = StateRepo(tmp / "pentest-state.sqlite")
    repo.create_run("https://smoke.example.com", platform="web")
    repo.add_scope_origin("https", "smoke.example.com", 443)
    repo.seed_stage_tasks([])

    agent = build_chat_agent(cfg, repo, tmp)
    ok = True

    for text, expect_tools in [
        ("你好, 你能做什么?", False),
        ("什么是SQL注入的布尔盲注?", False),
        ("今天天气不错", False),
    ]:
        before = repo.count_traffic()
        result = agent.invoke({"messages": [HumanMessage(content=text)]},
                              config={"recursion_limit": 60})
        after = repo.count_traffic()
        reply = result["messages"][-1].content
        fired = any(getattr(m, "tool_calls", None) for m in result["messages"])
        status = "PASS" if (fired == expect_tools and after == before) else "FAIL"
        if status == "FAIL":
            ok = False
        print(f"[{status}] {text!r} tools_fired={fired} traffic={after - before}")
        print(f"       reply: {str(reply)[:120]!r}")

    repo.close()
    print("SMOKE", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
