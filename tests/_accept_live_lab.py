"""一次性 live 验收 runner — V01 (真实模型 + 本地靶场, 预算受限)。

对照 MIGRATION_ACCEPTANCE.md V01:
  离线回归通过后, 使用已配置模型执行一次本地靶场验收:
  最多 50 次模型调用 / 10 万 token, 按调用前预留输入与最大输出控制预算;
  不访问真实业务目标。缺少外部条件时如实记录未验证, 不能宣称全部完成。

用法 (在仓库根目录执行):
  .venv\Scripts\python.exe tests\_accept_live_lab.py [--calls 50] [--tokens 100000]
  --dry-run   仅体检(LLM key / langgraph), 不发模型请求, 退出码 2 表示就绪

退出码:
  0 = 流程在预算内跑完, 全部任务终态(含 blocked/halted 明确列出), 未宣称全覆盖
  2 = 缺少外部条件(未配模型 key 等), 如实输出缺什么
  3 = 流程未在预算/步数内跑完或被门禁卡死, 输出暂停原因
  1 = 其他执行错误
"""
from __future__ import annotations

import argparse
import os
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

# 本地回环直连: 环境代理 (7892/8080) 不得劫持本地靶场
os.environ["NO_PROXY"] = ",".join(filter(None, (os.environ.get("NO_PROXY", ""), "127.0.0.1", "localhost")))
os.environ["no_proxy"] = os.environ["NO_PROXY"]

from tests.conftest import VulnAppHandler  # noqa: E402


def boot_lab() -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), VulnAppHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    return server, f"http://127.0.0.1:{port}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--calls", type=int, default=50, help="模型调用上限 (V01=50)")
    ap.add_argument("--tokens", type=int, default=100_000, help="token 预算 (V01=100000)")
    ap.add_argument("--dry-run", action="store_true", help="只体检, 不发模型请求")
    args = ap.parse_args()

    from rangers.config import load_config
    cfg = load_config()
    provider = cfg.llm.providers[cfg.llm.default_provider]
    key = cfg.llm.api_key(provider)
    print(f"[accept-live] LLM: {provider.url} model={provider.model} weak={provider.weak_model} key={'set' if key else 'MISSING'}")

    import importlib.util
    for mod, why in (("langchain_core", "workflow 模式依赖"), ("langgraph", "图编排依赖")):
        if importlib.util.find_spec(mod) is None:
            print(f"[accept-live] BLOCKED: 缺少 {mod} ({why}); pip install -e '.[graph]'")
            return 2

    if not key:
        print("[accept-live] BLOCKED: rangers.toml 未配置可用 api_key → V01 无法执行真实模型验收 (不静默降级 deterministic)")
        return 2

    if args.dry_run:
        print("[accept-live] dry-run OK: 模型 key 与 graph 依赖就绪, 可执行 live 验收")
        return 2

    server, origin = boot_lab()
    print(f"[accept-live] 本地靶场就绪 {origin}")
    try:
        from rangers.agent_chat.graph import build_chat_agent
        from rangers.core import dag
        from rangers.core.paths import DB_NAME, create_workspace
        from rangers.core.state import StateRepo

        # 预算写死为调用级硬上限 (agent_chat/graph.py call_model reserve 会检查)
        cfg.runtime.max_model_calls = args.calls
        cfg.runtime.max_model_tokens = args.tokens
        cfg.runtime.max_output_tokens = 2048

        ws = create_workspace("accept-live-lab")
        repo = StateRepo(ws / DB_NAME)
        if repo.get_run() is None:
            repo.create_run(origin, platform="web")
            repo.add_scope_origin("http", "127.0.0.1", server.server_address[1], note="local lab")
            repo.seed_stage_tasks(dag.TASK_SPECS)
            print(f"[accept-live] workspace 初始化: {ws}")

        agent = build_chat_agent(cfg, repo, ws, workflow=True)
        from langchain_core.messages import HumanMessage

        import asyncio

        async def drive() -> dict:
            return await agent.ainvoke(
                {"messages": [HumanMessage(content=(
                    "走完整流程: 流程性任务 (recon/plan/verification/correlation/report) 用 run_builtin,"
                    " surface/cve 也可用 run_builtin, domain 阶段按 plan_list 逐项测试并 record_ledger;"
                    " 缺外部条件 (浏览器等) 的任务如实置 blocked, 不要虚构完成"))]},
                config={"recursion_limit": 60},
            )

        print(f"[accept-live] 开始走流程 (calls<={args.calls}, tokens<={args.tokens})...")
        try:
            result = asyncio.run(asyncio.wait_for(drive(), timeout=1200))
        except asyncio.TimeoutError:
            print("[accept-live] 超时 (20min) — 未在预算/时限内跑完, 未通过 V01")
            return 3

        print("\n===== 工具轨迹 =====")
        from langchain_core.messages import AIMessage
        for m in result["messages"]:
            if isinstance(m, AIMessage) and m.tool_calls:
                for call in m.tool_calls:
                    a = ", ".join(f"{k}={str(v)[:60]}" for k, v in (call.get("args") or {}).items())
                    print(f"  -> {call['name']}({a})")

        print("\n===== 任务终态 =====")
        terminal = {"done", "skipped", "blocked"}
        unresolved = []
        for t in repo.list_tasks():
            flag = "" if t["status"] in terminal else "  <-- 未终态"
            print(f"  {t['id']:22s} {t['status']:10s} {(t['summary'] or '')[:90]}{flag}")
            if t["status"] not in terminal:
                unresolved.append(t["id"])

        calls, tokens = repo.db.execute(
            "SELECT COUNT(*), COALESCE(SUM(COALESCE(actual,reserved)),0) FROM model_usage").fetchone()
        print(f"\nmodel_usage: calls={calls} tokens={tokens} (cap {args.calls}/{args.tokens})")
        print(f"traffic={repo.count_traffic()} findings={len(repo.list_findings())} "
              f"coverage={repo.coverage_summary()}")

        if calls > args.calls or tokens > args.tokens:
            print("[accept-live] FAIL: 超出预算 → V01 不通过")
            return 3
        if unresolved:
            print(f"[accept-live] WARN: {len(unresolved)} 个任务未终态 (见上), 缺口如实列出, 未宣称完成")
            return 3
        print("[accept-live] 预算内跑完且全部任务终态 — 记录为 V01 验收运行 (覆盖充分性仍以 coverage/门禁为准)")
        return 0
    finally:
        server.shutdown()


if __name__ == "__main__":
    sys.exit(main())
