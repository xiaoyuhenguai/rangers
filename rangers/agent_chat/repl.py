"""`rangers chat <ws>` 交互循环: 自然语言 ↔ agent (工具过程可见)。

- 会话消息在内存维护, 每轮落 transcript 到 workspace/chat-transcript.md
- token 用量记录为 workspace 事件 (llm.usage)
- /exit /clear /tools /status 斜杠命令
"""
from __future__ import annotations

import asyncio
from pathlib import Path

from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel

from rangers.config import RangersConfig
from rangers.core.state import StateRepo
from rangers.llm.factory import get_model, llm_available

WELCOME = """[bold cyan]Rangers 对话模式[/bold cyan] — 自然语言驱动渗透测试
命令: [yellow]/exit[/yellow] 退出 · [yellow]/clear[/yellow] 清空对话 · [yellow]/tools[/yellow] 工具清单 · [yellow]/status[/yellow] 工作区概览
提示: 描述目标即可, 如 "先摸清攻击面, 重点看登录和支付" — 主动扫描需审批时我会提醒你授权
"""


def run_repl(repo: StateRepo, ws: Path, cfg: RangersConfig, *,
             workflow: bool = False) -> None:
    console = Console()
    if not llm_available(cfg, "chat"):
        console.print("[red]chat 模式需要 LLM api_key[/red] — 在 rangers.toml 的 "
                      "[llm.providers.*] 里填 api_key 后重试 (rangers doctor 验证)")
        return

    from rangers.agent_chat.graph import build_chat_agent
    from rangers.core.runtime import load_checkpoint, checkpoint, WorkspaceLease

    agent = build_chat_agent(cfg, repo, ws, workflow=workflow)
    transcript = ws / "chat-transcript.md"
    messages: list = load_checkpoint(repo)
    console.print(WELCOME)
    if workflow:
        console.print("[bold yellow]workflow 模式[/bold yellow] — 你是流程驾驶员: "
                      "task_next 领任务 → 工具干活 → task_complete 过门禁, 直到报告\n"
                      "直接说 [cyan]\"走完整流程\"[/cyan] 或指定起点 (如 \"从 domain 继续\")")

    while True:
        try:
            text = console.input("[bold green]你>[/bold green] ").strip()
        except (EOFError, KeyboardInterrupt):
            console.print("\n[dim]再见[/dim]")
            return
        if not text:
            continue
        if text == "/exit":
            return
        if text == "/clear":
            with WorkspaceLease(repo.db_path):
                checkpoint(repo, [])
            messages = []
            console.print("[dim]对话已清空 (工作区状态保留)[/dim]")
            continue
        if text == "/tools":
            from rangers.agent_chat.tools import make_tools
            from rangers.agent_chat.workflow import make_workflow_tools

            for t in make_tools(repo, ws, cfg):
                console.print(f"  [cyan]{t.name}[/cyan] — {t.description.splitlines()[0]}")
            if workflow:
                console.print("[dim]-- workflow 工具 --[/dim]")
                for t in make_workflow_tools(repo, ws, cfg):
                    console.print(f"  [cyan]{t.name}[/cyan] — {t.description.splitlines()[0]}")
            continue
        if text == "/status":
            _print_status(console, repo)
            continue

        messages.append(HumanMessage(content=text))
        with console.status("[dim]思考中...[/dim]"):
            try:
                result = asyncio.run(agent.ainvoke(
                    {"messages": messages},
                    config={"recursion_limit": 1500},
                ))
            except Exception as exc:
                messages = load_checkpoint(repo) or messages
                if "RecursionLimit" in type(exc).__name__ or "recursion" in str(exc).lower():
                    console.print("[yellow]本轮步数用完 (流程进度已保存) — "
                                  "发 \"继续\" 从断点接着走[/yellow]")
                    continue
                console.print(f"[red]执行异常:[/red] {exc!r}")
                continue
        new_msgs = result["messages"][len(messages):]
        messages = result["messages"]
        _render_turn(console, new_msgs)
        _append_transcript(transcript, text, new_msgs)
        _record_usage(repo, new_msgs)


def _render_turn(console: Console, msgs: list) -> None:
    for m in msgs:
        if isinstance(m, AIMessage) and m.tool_calls:
            for call in m.tool_calls:
                args = ", ".join(f"{k}={str(v)[:60]}" for k, v in
                                 (call.get("args") or {}).items())
                console.print(f"[dim]  ⚙ {call['name']}({args})[/dim]")
        elif isinstance(m, ToolMessage):
            preview = str(m.content)[:160].replace("\n", " ")
            console.print(f"[dim]  ↳ {preview}[/dim]")
        elif isinstance(m, AIMessage) and m.content:
            console.print(Panel(Markdown(str(m.content)),
                                border_style="cyan", title="Rangers", title_align="left"))


def _append_transcript(path: Path, user_text: str, msgs: list) -> None:
    lines = [f"\n## 你\n\n{user_text}\n"]
    for m in msgs:
        if isinstance(m, AIMessage) and m.tool_calls:
            for call in m.tool_calls:
                lines.append(f"- ⚙ `{call['name']}` {call.get('args', {})}")
        elif isinstance(m, ToolMessage):
            lines.append(f"  - 结果: {str(m.content)[:300]}")
        elif isinstance(m, AIMessage) and m.content:
            lines.append(f"\n## Rangers\n\n{m.content}\n")
    with path.open("a", encoding="utf-8") as f:
        f.write("\n".join(lines))


def _record_usage(repo: StateRepo, msgs: list) -> None:
    total = 0
    for m in msgs:
        meta = getattr(m, "usage_metadata", None) or {}
        total += int(meta.get("total_tokens", 0) or 0)
    if total:
        repo.add_event("llm.usage", {"role": "chat", "tokens": total, "turn": True})


def _print_status(console: Console, repo: StateRepo) -> None:
    run = repo.get_run()
    by_status: dict[str, int] = {}
    for t in repo.list_tasks():
        by_status[t["status"]] = by_status.get(t["status"], 0) + 1
    console.print(Panel(
        f"目标: {run['target_url'] if run else '-'}\n"
        f"流量: {repo.count_traffic()} (trusted {repo.count_traffic(trusted=True)})\n"
        f"发现: {len(repo.list_findings())} · 任务: {by_status}\n"
        f"coverage: {repo.coverage_summary()}", title="工作区", border_style="green"))
