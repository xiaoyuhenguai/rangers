from __future__ import annotations

import base64
import json

from langchain_core.tools import StructuredTool

from rangers.core.frozen import references_dir
from rangers.core.state import new_id


def make_research_tools(repo, ws, cfg):
    # 源码运行 = 仓库根/references; 打包运行 = exe 旁 (或包内 _internal) 的 references
    knowledge_root = references_dir()
    oast_service = None

    def oast_create() -> dict:
        """Create a loopback-only callback URL for a local lab request."""
        nonlocal oast_service
        from rangers.tools.oast import LocalOast
        if oast_service is None:
            oast_service = LocalOast(repo, ws)
        return oast_service.issue()

    def oast_associate(token: str, traffic_id: str) -> dict:
        """Link a callback token to the actual source request containing it."""
        if oast_service is None:
            return {"result": "blocked", "reason": "No active local callback receiver"}
        return oast_service.associate(token, traffic_id)

    def oast_poll(token: str) -> dict:
        """Read callbacks correlated to a local OAST request."""
        if oast_service is None:
            return {"result": "blocked", "reason": "Receiver stopped; persisted callbacks remain in SQLite"}
        return oast_service.poll(token)

    def oast_close() -> dict:
        """Stop the local callback receiver and retain evidence."""
        nonlocal oast_service
        if oast_service is not None:
            oast_service.close()
            oast_service = None
        return {"ok": True}

    def knowledge_search(query: str, role: str = "", limit: int = 8) -> dict:
        """按关键词搜知识库, 只回命中片段 + 位置 (不要一上来就读整篇)。

        支持中英文关键词, 空格分隔多个词。定位后用 knowledge_read(source, section=...) 读正文。
        role 留空 = 搜全部可用知识(含用户自己装的包)。
        """
        from rangers.core import knowledge as knowledge_mod
        try:
            return knowledge_mod.search_knowledge(
                query, role=(role or None),
                platform=knowledge_mod.platform_of(repo), limit=limit)
        except ValueError as exc:
            return {"error": str(exc)}

    def knowledge_menu() -> dict:
        """当前任务角色的**可用知识菜单** (动手前先看这里, 再按需读)。

        参考上游实现: 菜单按角色给, 不指望模型自己猜该读哪篇。
        """
        from rangers.core import knowledge as knowledge_mod
        role = knowledge_mod.current_role(repo)
        return {
            "role": role,
            "ready": knowledge_mod.is_role_ready(repo, role),
            "documents": knowledge_mod.role_knowledge_index(
                role, knowledge_mod.platform_of(repo)),
            "hint": "先 knowledge_prepare() 加载本角色知识; 再用 knowledge_read(source) 取节树、"
                    "knowledge_read(source, section) 读单个小节。未准备不允许开始主动测试。",
        }

    def knowledge_prepare(role: str = "") -> dict:
        """加载角色要求的全部知识 (逐篇记 sha256) —— 主动测试的前置条件。

        role 留空 = 当前任务的角色 (task_next 会发给你的那件活)。若门禁提示的是
        别的角色 (例如 "auth-agent 的知识未准备"), 直接传 role='auth-agent';
        别反复空调用 —— 会话角色和任务角色不一致时, 它按任务算, 不会变。
        """
        from rangers.core import knowledge as knowledge_mod
        target = str(role or "").strip() or knowledge_mod.current_role(repo)
        return knowledge_mod.prepare_role_knowledge(repo, target)

    def knowledge_read(source: str | None = None, section: str | None = None,
                       full: bool = False, compact: bool = False) -> dict:
        """三级渐进读取本角色的知识: 索引 → 节树 → 单节正文 (`full` 为整篇逃生舱)。

        每次只给 1-3KB: 先看节树挑小节; 读完一节若走不通, 用返回的 related
        (前 3 后 5 相邻节) 继续 —— 语料按技术族相邻排列, 这就是"这招不行试这些"。
        `compact=True` 剥掉修复/参考/检查清单段落 (进攻方不需要加固建议, 省 token)。
        """
        from rangers.core import knowledge as knowledge_mod
        role = knowledge_mod.current_role(repo)
        return knowledge_mod.read_role_knowledge(
            role, source, section, full=full, platform=knowledge_mod.platform_of(repo),
            compact=compact)

    def playbook_list(role: str = "", vuln_class: str = "") -> dict:
        """List testing playbooks (ordered procedure templates) for the current role.

        A playbook answers "what to do first and what evidence each step needs" —
        the knowledge menu answers "how the technique works". Check it before testing
        a class so you follow the same ordered procedure every time.
        """
        from rangers.core import knowledge as knowledge_mod
        from rangers.core import playbooks as playbooks_mod
        target_role = role or knowledge_mod.current_role(repo)
        items = playbooks_mod.match_playbooks(role=target_role, vuln_class=vuln_class)
        return {"role": target_role,
                "playbooks": [{"id": p["id"], "name": p.get("name"),
                               "vuln_class": p.get("vuln_class"),
                               "roles": p.get("roles"),
                               "steps": len(p.get("steps") or [])} for p in items],
                "hint": "playbook_read(id) 取完整步骤/工具提示/证据判据/护栏"}

    def playbook_read(playbook_id: str) -> dict:
        """Render one playbook: ordered steps, suggested tools, evidence criteria, guardrails."""
        from rangers.core import playbooks as playbooks_mod
        item = playbooks_mod.get_playbook(playbook_id)
        if item is None:
            return {"error": f"未知 playbook: {playbook_id}",
                    "available": [p["id"] for p in playbooks_mod.index()]}
        return {"id": item["id"], "name": item.get("name"),
                "vuln_class": item.get("vuln_class"),
                "goal": item.get("goal"),
                "knowledge": item.get("knowledge") or [],
                "guardrails": item.get("guardrails") or [],
                "steps": item.get("steps") or [],
                "text": playbooks_mod.render(item)}

    def evidence_read(traffic_id: str, side: str = "response", offset: int = 0, limit: int = 3000) -> dict:
        """Read captured HTTP evidence in bounded text pages (prefers the UTF-8 .txt
        rendering; falls back to base64 only when the raw bytes are not text)."""
        if side not in ("request", "response"):
            raise ValueError("Side must be request or response")
        row = repo.db.execute("SELECT * FROM request_snapshot WHERE traffic_id=?", (traffic_id,)).fetchone()
        if row is None or row[f"raw_{side}_path"] is None:
            return {"result": "blocked", "reason": "Original raw evidence missing"}

        def _inside(name: str) -> Path:
            target = (ws / name).resolve()
            if not target.is_relative_to(ws.resolve()):
                raise ValueError("Evidence outside workspace")
            return target

        offset, limit = max(0, offset), min(6000, max(1, limit))
        raw_path = _inside(row[f"raw_{side}_path"])
        txt_path = raw_path.with_suffix(".txt")
        # 优先明文 .txt (traffic 落盘时同时写 .raw + .txt)
        if txt_path.is_file():
            full = txt_path.read_text(encoding="utf-8", errors="replace")
            text = full[offset:offset + limit]
            total = len(full)
            return {"traffic_id": traffic_id, "side": side, "offset": offset, "text": text,
                    "next_offset": offset + len(text) if offset + len(text) < total else None,
                    "total_chars": total, "encoding": "txt"}
        # 无 txt: 读 raw, 可解码成文本则给文本, 否则给 base64
        with raw_path.open("rb") as stream:
            stream.seek(offset)
            data = stream.read(limit)
        total = raw_path.stat().st_size
        try:
            text = data.decode("utf-8")
            return {"traffic_id": traffic_id, "side": side, "offset": offset, "text": text,
                    "next_offset": offset + len(data) if offset + len(data) < total else None,
                    "total_chars": total, "encoding": "utf-8"}
        except UnicodeDecodeError:
            return {"traffic_id": traffic_id, "side": side, "offset": offset,
                    "base64": base64.b64encode(data).decode(),
                    "next_offset": offset + len(data) if offset + len(data) < total else None,
                    "total_bytes": total, "encoding": "base64",
                    "hint": "该段不是 UTF-8 文本(二进制/压缩/加密)。若你拿到的 base64 是业务数据, 用 base64_decode 工具解"}   # noqa: E501

    def base64_decode(data: str) -> dict:
        """Decode a base64 string the model received (e.g. a binary/encoded HTTP
        body) back into text. Invalid padding/utf-8 yields the raw bytes length."""
        import binascii
        try:
            raw = base64.b64decode(data, validate=True)
        except (binascii.Error, ValueError):
            # 自动补 padding 再试 (服务端常见无 = 输出)
            try:
                raw = base64.b64decode(data + "=" * (-len(data) % 4), validate=True)
            except (binascii.Error, ValueError) as exc:
                return {"ok": False, "error": f"无效 base64: {exc}", "hint": "仅解码标准 base64 文本"}
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return {"ok": True, "text": None, "bytes": len(raw),
                    "note": "解码为二进制, 非 UTF-8 文本 (可能是图片/压缩数据)"}
        return {"ok": True, "text": text[:6000], "bytes": len(raw),
                "truncated": len(text) > 6000}

    def tool_result_read(execution_id: str, offset: int = 0, limit: int = 4000, query: str = "") -> dict:
        """Read complete persisted tool output in character pages; query locates the next literal match after offset."""
        row = repo.db.execute("SELECT result_json FROM tool_execution WHERE id=?", (execution_id,)).fetchone()
        if row is None or row["result_json"] is None:
            return {"result": "unknown", "execution_id": execution_id}
        result = json.loads(row["result_json"])
        text = result.get("content") if set(result) <= {"content", "execution_id"} else json.dumps(result, ensure_ascii=False)
        if not isinstance(text, str):
            text = json.dumps(text, ensure_ascii=False)
        offset, limit = max(0, offset), min(6000, max(1, limit))
        if query:
            match = text.find(query, offset)
            if match < 0:
                return {"execution_id": execution_id, "found": False, "total_characters": len(text)}
            offset = match
        return {"execution_id": execution_id, "offset": offset, "text": text[offset:offset + limit],
                "total_characters": len(text),
                "next_offset": offset + limit if offset + limit < len(text) else None}

    def tool_history_search(query: str, tool_name: str = "", limit: int = 5) -> dict:
        """Search recent tool executions across this workspace, including work from prior agent turns."""
        needle = query.strip().casefold()
        if len(needle) < 2:
            return {"error": "query must contain at least two characters"}
        limit = min(10, max(1, int(limit)))
        name = tool_name.strip()
        rows = repo.db.execute(
            "SELECT id,name,arguments_json,status,result_json FROM tool_execution "
            "WHERE (?='' OR name=?) ORDER BY rowid DESC LIMIT 1000", (name, name)).fetchall()
        matches = []
        for row in rows:
            arguments = row["arguments_json"] or "{}"
            result = row["result_json"] or ""
            text = arguments + "\n" + result
            offset = text.casefold().find(needle)
            if offset < 0:
                continue
            start, end = max(0, offset - 180), min(len(text), offset + len(needle) + 420)
            matches.append({
                "execution_id": row["id"], "tool": row["name"], "status": row["status"],
                "arguments": json.loads(arguments), "excerpt": text[start:end],
                "result_hint": "Use tool_result_read(execution_id) for complete output/evidence.",
            })
            if len(matches) >= limit:
                break
        return {"query": query, "tool_name": name or None, "matches": matches,
                "scanned_executions": len(rows)}

    def history_search(query: str, limit: int = 5, max_chars: int = 1800) -> dict:
        """Retrieve full checkpoint messages omitted from the compact model context."""
        needle = query.strip().casefold()
        if not needle:
            return {"error": "query must contain a search phrase"}
        limit = min(10, max(1, int(limit)))
        max_chars = min(6000, max(200, int(max_chars)))
        rows = repo.db.execute(
            "SELECT position,message_json FROM session_message ORDER BY position DESC").fetchall()
        matches = []
        for row in rows:
            message = json.loads(row["message_json"])
            data = message.get("data", {})
            content = data.get("content", "")
            text = content if isinstance(content, str) else json.dumps(content, ensure_ascii=False)
            if needle not in text.casefold():
                continue
            calls = [{"id": call.get("id"), "name": call.get("name"),
                      "args": call.get("args", {})}
                     for call in data.get("tool_calls", [])]
            matches.append({"position": row["position"], "role": message.get("type"),
                            "name": data.get("name"), "content": text[:max_chars],
                            "truncated": len(text) > max_chars, "tool_calls": calls})
            if len(matches) >= limit:
                break
        return {"query": query, "matches": list(reversed(matches)),
                "checkpoint_messages": len(rows),
                "note": "Checkpoint retains complete original messages; use tool_result_read for full tool output."}

    def hypothesis_refute(hypothesis_id: str, traffic_ids: list[str], reason: str) -> dict:
        """Associate a hypothesis refutation with completed response evidence."""
        if not traffic_ids or not reason.strip():
            raise ValueError("Refutation requires evidence and reason")
        if not any(b["id"] == hypothesis_id for b in repo.list_blackboard()):
            raise ValueError("Unknown hypothesis")
        for tid in traffic_ids:
            if repo.db.execute("SELECT 1 FROM traffic WHERE id=? AND status IS NOT NULL", (tid,)).fetchone() is None:
                raise ValueError("Refutation evidence missing")
        for tid in traffic_ids:
            repo.db.execute("INSERT OR REPLACE INTO hypothesis_refutation VALUES (?,?,?)", (hypothesis_id, tid, reason))
        repo.update_blackboard(hypothesis_id, "refuted")
        return {"ok": True, "hypothesis_id": hypothesis_id}

    def poc_register(source: str, content: str, applicability: dict, steps: list[dict]) -> dict:
        """Store PoC provenance/content/conditions separately from execution and verification."""
        if not source.strip() or not content.strip() or not applicability:
            raise ValueError("PoC source, content and applicability conditions required")
        identifier = new_id("poc")
        repo.db.execute("INSERT INTO poc_record VALUES (?,?,?,?,?)", (identifier, source, content, json.dumps(applicability), json.dumps(steps)))
        repo.db.commit()
        return {"poc_id": identifier, "status": "registered"}

    def poc_execute(poc_id: str) -> dict:
        """Execute stored controlled request steps; execution alone never confirms a vulnerability."""
        from rangers.tools.request_flow import run_flow
        row = repo.db.execute("SELECT * FROM poc_record WHERE id=?", (poc_id,)).fetchone()
        if row is None:
            raise ValueError("Unknown PoC")
        steps = json.loads(row["steps_json"])
        if not steps:
            return {"result": "blocked", "reason": "Controlled request steps or external executor adapter required"}
        result = run_flow(repo, ws, cfg, "poc-flow-" + poc_id, steps)
        execution = new_id("poc-exec")
        repo.db.execute("INSERT INTO poc_execution (id,poc_id,result_json) VALUES (?,?,?)", (execution, poc_id, json.dumps(result)))
        repo.db.commit()
        return {"execution_id": execution, "verification": "pending", **result}

    return [StructuredTool.from_function(fn) for fn in (knowledge_search, knowledge_menu,
                                                        knowledge_prepare,
        knowledge_read, playbook_list, playbook_read, evidence_read,
        base64_decode, tool_result_read, tool_history_search, history_search,
        hypothesis_refute, poc_register, poc_execute,
        oast_create, oast_associate, oast_poll, oast_close)]
