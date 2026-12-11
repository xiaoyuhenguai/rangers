"""Turn-local intervention for repeated, explicitly failed tool calls."""
from __future__ import annotations

import json

from langchain_core.messages import AIMessage, HumanMessage, ToolMessage


def decode_result(value):
    for _ in range(3):
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except ValueError:
                return {}
        elif isinstance(value, dict) and set(value) <= {"content", "execution_id"} and "content" in value:
            value = value["content"]
        else:
            break
    return value if isinstance(value, dict) else {}


def failure_key(payload):
    # A list/count of blocked subrequests or an HTTP body's text is not a failed tool.
    if payload.get("ok") is True or payload.get("result") in ("positive", "negative", "confirmed", "rejected"):
        return None
    if payload.get("blocked") is True or payload.get("result") == "blocked":
        kind = "blocked"
    elif payload.get("result") == "execution_error" or payload.get("error"):
        kind = "execution_error"
    else:
        return None
    detail = payload.get("reason") or payload.get("error") or payload.get("result") or "blocked"
    return kind, json.dumps(detail, sort_keys=True, ensure_ascii=False)


def signature(call):
    return call["name"], json.dumps(call["args"], sort_keys=True, ensure_ascii=False)


def intervention(repo, messages, call):
    """Two identical failures permit replan; repeating the rejected call pauses.

    Any different call or changed result resets the streak. This deliberately
    does not infer lack of progress from equal successful/negative responses.
    """
    if call["name"] in {"agent_pause", "tool_search"}:
        return None
    # Already executed calls must retain the runtime's idempotency/recovery semantics.
    if repo.db.execute("SELECT 1 FROM tool_execution WHERE id=?", (call["id"],)).fetchone():
        return None
    start = next((i + 1 for i in range(len(messages) - 1, -1, -1)
                  if isinstance(messages[i], HumanMessage)), 0)
    calls, answers = [], {}
    for message in messages[start:]:
        if isinstance(message, AIMessage):
            calls.extend(message.tool_calls)
        elif isinstance(message, ToolMessage):
            answers[message.tool_call_id] = message
    target = signature(call)
    refs, key, seen = [], None, set()
    for previous in reversed(calls):
        if previous["id"] == call["id"] or previous["id"] in seen:
            continue
        seen.add(previous["id"])
        answer = answers.get(previous["id"])
        if answer is None:
            continue
        if answer.additional_kwargs.get("rangers_stall_skip"):
            continue
        if signature(previous) != target:
            break
        guarded = answer.additional_kwargs.get("rangers_stall")
        if guarded:
            return {**guarded, "action": "pause"}
        row = repo.db.execute("SELECT result_json FROM tool_execution WHERE id=?", (previous["id"],)).fetchone()
        payload = decode_result(row[0] if row and row[0] else answer.content)
        current = failure_key(payload)
        if current is None or (key is not None and current != key):
            break
        key = current
        refs.append(previous["id"])
        if len(refs) == 2:
            break
    if len(refs) < 2:
        return None
    return {"action": "replan", "tool": call["name"], "failure_kind": key[0],
            "evidence_call_ids": list(reversed(refs)),
            "next_step": ("Inspect referenced results in history (tool_result_read for persisted executions). "
                          "Check tool schemas with tool_search when arguments are invalid. Identify the failed "
                          "precondition or hypothesis; repair it or change one relevant input and "
                          "state the expected observable difference. Do not broaden scope or bypass "
                          "approval. Use agent_pause when external input is required.")}


def replan_prompt(messages):
    for message in reversed(messages):
        if isinstance(message, HumanMessage):
            break
        if isinstance(message, ToolMessage):
            if message.additional_kwargs.get("rangers_stall_skip"):
                continue
            decision = message.additional_kwargs.get("rangers_stall")
            if decision and decision["action"] == "replan":
                return "\nRuntime local replan required (not a vulnerability conclusion):\n" + json.dumps(decision)
            # A later completed operation is the model's opportunity to change course.
            break
    return ""
