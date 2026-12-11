"""一次性 live smoke: 真实 LLM (rangers.toml) 驱动 workflow 模式走流程。

启动本地靶机 → 建工作区 → workflow agent "走完整流程" → 打印工具轨迹 + 任务终态。
手动运行: .venv\\Scripts\\python.exe tests\\_smoke_workflow_live.py
"""
import json
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from tests.conftest import VulnAppHandler

PORT = 18999
ORIGIN = f"http://localhost:{PORT}"

server = ThreadingHTTPServer(("127.0.0.1", PORT), VulnAppHandler)
threading.Thread(target=server.serve_forever, daemon=True).start()
print(f"[smoke] 靶机就绪 {ORIGIN}")

from langchain_core.messages import AIMessage, HumanMessage

from rangers.agent_chat.graph import build_chat_agent
from rangers.config import load_config
from rangers.core import dag
from rangers.core.paths import DB_NAME, create_workspace
from rangers.core.state import StateRepo

root = Path(__file__).parent.parent
import os

os.chdir(root)
ws = create_workspace("localhost")
repo = StateRepo(ws / DB_NAME)
if repo.get_run() is None:
    repo.create_run(ORIGIN, platform="web")
    repo.add_scope_origin("http", "localhost", PORT)
    repo.add_scope_origin("http", "127.0.0.1", PORT)
    repo.seed_stage_tasks(dag.TASK_SPECS)
    print("[smoke] 工作区已初始化")

cfg = load_config()
provider = cfg.llm.providers[cfg.llm.default_provider]
print(f"[smoke] LLM: {provider.url} model={provider.model} key={'set' if cfg.llm.api_key(provider) else 'MISSING'}")

agent = build_chat_agent(cfg, repo, ws, workflow=True)
print("[smoke] 开始走流程 (recursion_limit=60)...")
result = agent.invoke(
    {"messages": [HumanMessage(
        content="走完整流程: 流程性任务 (recon/plan/verification/correlation/report) 用 run_builtin,"
                " surface/cve 也可用 run_builtin, domain 阶段按 plan_list 逐项测试并 record_ledger")]},
    config={"recursion_limit": 60},
)

print("\n===== 工具轨迹 =====")
for m in result["messages"]:
    if isinstance(m, AIMessage) and m.tool_calls:
        for call in m.tool_calls:
            args = ", ".join(f"{k}={str(v)[:50]}" for k, v in (call.get("args") or {}).items())
            print(f"  -> {call['name']}({args})")

print("\n===== 最终回复 =====")
final = result["messages"][-1].content
print(final[:1500] if final else "(空)")

print("\n===== 任务终态 =====")
for t in repo.list_tasks():
    print(f"  {t['id']:20s} {t['status']:10s} {(t['summary'] or '')[:80]}")

print(f"\ntraffic={repo.count_traffic()} findings={len(repo.list_findings())} "
      f"plan_items={len(repo.list_plan_items())} coverage={repo.coverage_summary()}")
repo.close()
server.shutdown()
print("[smoke] done")
