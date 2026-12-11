from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
import time
from contextvars import ContextVar
from contextlib import suppress

from rangers.core.state import new_id

ACTIVE_CANCEL = ContextVar("rangers_cancel", default=None)

# 源头控水: 超过这个字符数的工具输出, 上下文里只留"结构化摘要 + 回读指针"。
# 原文完整写进 tool_execution.result_json (tool_result_read 可分段回读), 不丢证据。
TOOL_CONTEXT_MAX = 4000

# 有些工具的输出**就是**要逐字看的（知识小节、证据原文、报告正文），
# 压成结构摘要等于让它白读一次。给它们单独放宽；其余仍按 4000 控水。
TOOL_CONTEXT_LIMITS = {
    "knowledge_read": 12_000,
    "evidence_read": 8_000,
    "read_report": 12_000,
    "tool_result_read": 6_000,     # 本来就是分页接口, 单页 4K 左右
}


def _digest(value, limit: int = 1200) -> str:
    """把大结果压成"结构看得见、细节可回读"的摘要。

    dsh/Claude Code 的做法是"落盘 + 2KB 预览"; 但对 Agent 更关键的是
    **保留结构信号**(条数/字段名/状态码), 而不是前 2KB 的原始文本 ——
    模型靠它决定下一步, 细节用 tool_result_read 取。
    """
    # 这些字段是"证据正文": 摘要里保留一段可读内容, 而不是只留长度 ——
    # 否则模型连响应长什么样都看不见, 会立刻 tool_result_read 一遍, 反而更贵。
    PAYLOAD_KEYS = ("body", "content", "text", "stdout", "html", "markdown", "snippet", "diff")

    def _list_shape(items, depth=0) -> str:
        """列表: 报条数 + 前 2 条的字段与值样例 —— 只看条数模型没法判断内容。"""
        if not items:
            return ""
        if not isinstance(items[0], dict):
            head = ", ".join(str(x)[:40] for x in items[:3])
            return f" of [{head}{', …' if len(items) > 3 else ''}]"
        keys = ",".join(list(items[0])[:6])
        sample = shape(items[0], min(depth + 1, 1)) if depth < 2 else "{...}"
        return f" of {{{keys}}} e.g. {sample[:220]}"

    def shape(node, depth=0, key=""):
        if isinstance(node, dict):
            if depth >= 2:
                return f"{{...{len(node)} keys}}"
            parts = []
            for name, val in list(node.items())[:12]:
                if isinstance(val, (str, int, float, bool)) or val is None:
                    text = str(val)
                    keep = 800 if name in PAYLOAD_KEYS else 60
                    parts.append(f"{name}={text[:keep]}{'…' if len(text) > keep else ''}")
                elif isinstance(val, list):
                    parts.append(f"{name}=[list {len(val)}{_list_shape(val, depth)}]")
                else:
                    parts.append(f"{name}={shape(val, depth + 1, name)}")
            return "{" + ", ".join(parts) + "}"
        if isinstance(node, list):
            return f"[list {len(node)}{_list_shape(node, depth)}]"
        text = str(node)
        return text[:80] + ("…" if len(text) > 80 else "")

    if not isinstance(value, str):
        text = json.dumps(value, ensure_ascii=False, default=str)
    else:
        text = value
    try:
        parsed = json.loads(text)
        return shape(parsed)[:limit]
    except (TypeError, ValueError):
        pass
    # 非 JSON: 留头 + 尾 (尾部常是结论/错误), 中间省略
    head, tail = text[: int(limit * 0.75)], text[-int(limit * 0.2):]
    return f"{head}\n…（中间省略 {len(text) - len(head) - len(tail):,} 字符）…\n{tail}"


def shrink_tool_content(content: str, execution_id: str, *,
                        max_chars: int = TOOL_CONTEXT_MAX) -> str:
    """超限输出 → 上下文摘要; 未超限原样返回。"""
    if len(content) <= max_chars:
        return content
    return json.dumps({
        "ok": True, "digest": _digest(content), "total_characters": len(content),
        "execution_id": execution_id,
        "next": (f"内容较大已压缩为结构摘要; 需要原文用 "
                 f"tool_result_read(execution_id=\"{execution_id}\", query=...) 分段回读"),
    }, ensure_ascii=False)


def check_cancelled():
    signal = ACTIVE_CANCEL.get()
    if signal is not None and signal.is_set():
        raise RuntimeError("Execution cancelled")


async def await_cancellable(coro):
    task = asyncio.create_task(coro)
    try:
        while not task.done():
            check_cancelled()
            await asyncio.wait({task}, timeout=0.1)
        check_cancelled()
        return task.result()
    finally:
        if not task.done():
            task.cancel()
        with suppress(asyncio.CancelledError, Exception):
            await task


class WorkspaceLease:
    def __init__(self, path, ttl=30):
        self.path, self.ttl = str(path), ttl
        self.owner = new_id("executor")
        self.stop = threading.Event()
        self.cancel = threading.Event()

    def __enter__(self):
        with sqlite3.connect(self.path, timeout=5) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT owner,expires FROM workspace_lease WHERE id=1").fetchone()
            if row and row[1] > time.time():
                raise RuntimeError("Workspace already has an active executor")
            conn.execute("INSERT OR REPLACE INTO workspace_lease VALUES (1,?,?)", (self.owner, time.time() + self.ttl))
        self.thread = threading.Thread(target=self._heartbeat, daemon=True)
        self.thread.start()
        self.token = ACTIVE_CANCEL.set(self.cancel)
        return self

    def _heartbeat(self):
        while not self.stop.wait(self.ttl / 3):
            try:
                with sqlite3.connect(self.path, timeout=5) as conn:
                    changed = conn.execute("UPDATE workspace_lease SET expires=? WHERE id=1 AND owner=?", (time.time() + self.ttl, self.owner)).rowcount
                if not changed:
                    self.cancel.set()
                    return
            except sqlite3.Error:
                self.cancel.set()
                return

    def __exit__(self, *args):
        self.cancel.set()
        self.stop.set()
        self.thread.join(2)
        with sqlite3.connect(self.path, timeout=5) as conn:
            conn.execute("DELETE FROM workspace_lease WHERE id=1 AND owner=?", (self.owner,))
        ACTIVE_CANCEL.reset(self.token)


class LeasedGraph:
    def __init__(self, graph, repo):
        self.graph, self.repo = graph, repo

    def __getattr__(self, name):
        return getattr(self.graph, name)

    def invoke(self, *args, **kwargs):
        with WorkspaceLease(self.repo.db_path):
            return self.graph.invoke(*args, **kwargs)

    async def ainvoke(self, *args, **kwargs):
        with WorkspaceLease(self.repo.db_path):
            return await self.graph.ainvoke(*args, **kwargs)

    async def astream(self, *args, **kwargs):
        with WorkspaceLease(self.repo.db_path):
            stream = self.graph.astream(*args, **kwargs)
            try:
                async for chunk in stream:
                    yield chunk
            finally:
                await stream.aclose()


def checkpoint(repo, messages):
    from langchain_core.messages import messages_to_dict
    from rangers.core.sessions import SessionLog
    encoded = [json.dumps(m, ensure_ascii=False) for m in messages_to_dict(messages)]
    log = SessionLog(repo.db_path)
    with log.connection() as conn:
        conn.execute("BEGIN IMMEDIATE")
        previous = [r[0] for r in conn.execute("SELECT message_json FROM session_message ORDER BY position")]
        start = 0
        while start < min(len(previous), len(encoded)) and previous[start] == encoded[start]:
            start += 1
        if start == len(previous) == len(encoded) and (encoded or conn.execute(
                "SELECT 1 FROM session_event WHERE kind='model.checkpoint' LIMIT 1").fetchone()):
            return
        log.insert(conn, "model.checkpoint", {"start": start, "messages": [json.loads(m) for m in encoded[start:]]})
        conn.execute("DELETE FROM session_message WHERE position>=?", (start,))
        conn.executemany("INSERT INTO session_message VALUES (?,?)", enumerate(encoded[start:], start))


def load_checkpoint(repo):
    from langchain_core.messages import messages_from_dict
    rows = repo.db.execute("SELECT message_json FROM session_message ORDER BY position").fetchall()
    if rows:
        return messages_from_dict([json.loads(r[0]) for r in rows])
    if repo.db.execute("SELECT 1 FROM session_event WHERE kind='model.checkpoint' LIMIT 1").fetchone():
        return []
    row = repo.db.execute("SELECT messages_json FROM agent_checkpoint WHERE id=1").fetchone()
    return messages_from_dict(json.loads(row["messages_json"])) if row else []


async def execute_tool(repo, tool, call):
    from langchain_core.messages import ToolMessage
    check_cancelled()
    args = json.dumps(call["args"], sort_keys=True, ensure_ascii=False)
    previous = repo.db.execute("SELECT * FROM tool_execution WHERE id=?", (call["id"],)).fetchone()
    if previous:
        if previous["arguments_json"] != args or previous["name"] != call["name"]:
            raise ValueError("Tool execution ID reused with different arguments")
        result = json.loads(previous["result_json"]) if previous["result_json"] else {
            "result": "unknown", "execution_id": call["id"], "reason": "Tool may have executed before interruption; not replayed"}
    else:
        repo.db.execute("INSERT INTO tool_execution VALUES (?,?,?,'running',NULL)", (call["id"], call["name"], args))
        repo.db.commit()
        repo.add_event("tool.started", {"execution_id": call["id"], "name": call["name"],
                                        "ts": time.time()})
        cancelled = False
        signal = ACTIVE_CANCEL.get()
        cancel_token = None
        if signal is None:
            signal = threading.Event()
            cancel_token = ACTIVE_CANCEL.set(signal)
        try:
            if getattr(tool, "func", None) is not None and getattr(tool, "coroutine", None) is None:
                worker = asyncio.create_task(tool.ainvoke(call["args"]))
                while True:
                    try:
                        value = await asyncio.shield(worker)
                        break
                    except asyncio.CancelledError:
                        cancelled = True
                        signal.set()
                        if worker.done():
                            value = worker.result()
                            break
                        # Thread cancellation cannot stop the worker. Keep the lease
                        # until cooperative cleanup and evidence persistence finish.
            else:
                value = await await_cancellable(tool.ainvoke(call["args"]))
            result = value if isinstance(value, dict) else {"content": value}
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            reason = str(exc)
            hint = ""
            try:
                from pydantic import ValidationError as _ValidationError
                if isinstance(exc, _ValidationError):
                    bad = []
                    for err in exc.errors()[:4]:
                        field = ".".join(str(x) for x in err.get("loc") or ())
                        bad.append(f"{field}: {err.get('msg')}")
                    hint = ("参数格式不对。期望字段: " + "; ".join(bad)
                            + "。先 tool_search(工具名) 看 args 再调用。")
            except Exception:
                pass
            result = {"result": "unknown" if signal.is_set() else "execution_error",
                      "reason": reason, **({"hint": hint} if hint else {})}
        finally:
            if cancel_token is not None:
                ACTIVE_CANCEL.reset(cancel_token)
        result.setdefault("execution_id", call["id"])
        repo.db.execute("UPDATE tool_execution SET status='finished', result_json=? WHERE id=?", (json.dumps(result, default=str), call["id"]))
        repo.db.commit()
        repo.add_event("tool.finished", {"execution_id": call["id"], "name": call["name"],
                                         "ts": time.time()})
        if cancelled:
            raise asyncio.CancelledError
    # Preserve the existing tool payload shape for model and UI compatibility.
    content = result.get("content") if set(result) <= {"content", "execution_id"} else json.dumps(result, ensure_ascii=False, default=str)
    content = shrink_tool_content(
        content, call["id"],
        max_chars=TOOL_CONTEXT_LIMITS.get(call["name"], TOOL_CONTEXT_MAX))
    return ToolMessage(content=content, tool_call_id=call["id"], name=call["name"])
