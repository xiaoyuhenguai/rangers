from __future__ import annotations

import json

from rangers.agents.base import Outcome, RunContext
from rangers.core.plan import (
    FILE_LIKE,
    ID_LIKE,
    derive_param_items,
    derive_route_items,
    filter_executable,
)
from rangers.core.surface import STATIC_ASSET_EXT, is_static_asset_path
from rangers.tools.payloadgen import mandatory_techniques

STATIC_EXT = STATIC_ASSET_EXT  # 兼容旧名 (规则实体在 core/surface.py)
__all__ = ["FILE_LIKE", "ID_LIKE", "plan_items_for", "run_planner"]


def _attrs(node) -> dict:
    try:
        return json.loads(node["attrs_json"] or "{}")
    except (json.JSONDecodeError, TypeError):
        return {}


def _secret_lines(ws) -> list[dict]:
    import json as _json
    from pathlib import Path as _Path
    log = _Path(ws) / "evidence" / "js-secret" / "secrets.jsonl"
    if not log.is_file():
        return []
    out = []
    for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            out.append(_json.loads(line))
        except _json.JSONDecodeError:
            continue
    return out


def plan_items_for(repo, ws=None) -> tuple[list[tuple[str, str]], dict]:
    """Deterministic attack-plan rules: (node_id, vuln_class) pairs + stats."""
    items: list[tuple[str, str]] = []
    static_skipped = 0

    skipped: list[str] = []
    for node in repo.list_surface_nodes(kind="route"):
        attrs = _attrs(node)
        path = (attrs.get("path") or "/").lower()
        if is_static_asset_path(path):
            # 静态资源不是攻击点: **不要**为它建 coverage 行。coverage 由 plan 项派生,
            # 建了就会永久显示 untested, 把报告门禁锁死 (见 OPTIMIZATION_ROADMAP.md §3.1)。
            # 改为记事件 + 黑板, 如实声明"按规则跳过", 而不是留一个假缺口。
            static_skipped += 1
            skipped.append(node["id"])
            continue
        items += filter_executable(derive_route_items(node["id"], node["method"], attrs))
    if skipped:
        listing = ", ".join(skipped[:10]) + (" …" if len(skipped) > 10 else "")
        repo.add_blackboard(
            "coverage-note",
            f"按规则跳过 {len(skipped)} 个静态资源 (非攻击点, 不纳入覆盖台账): {listing}",
            author="planner-agent")

    for node in repo.list_surface_nodes(kind="parameter"):
        name = (_attrs(node).get("name") or "").lower()
        if not name:
            continue
        items += filter_executable(derive_param_items(node["id"], name))

    secret_count = 0
    secret_lines = _secret_lines(ws) if ws is not None else []
    seen_values: set[str] = set()
    for line in secret_lines:
        value = line.get("value") or ""
        if not value or value in seen_values:
            continue
        seen_values.add(value)
        node_id = f"secret:{__import__('hashlib').sha1(value.encode()).hexdigest()[:12]}"
        repo.add_surface_node(node_id, "secret", url=line.get("url"),
                              attrs={"kind": line.get("kind"), "value": value,
                                     "url": line.get("url") or ""})
        items.append((node_id, "hardcoded-credential"))
        secret_count += 1
    if not secret_lines:
        for b in repo.list_blackboard(status="active"):
            if b["kind"] != "secret":
                continue
            secret_count += 1
            node_id = f"secret:{b['id']}"
            repo.add_surface_node(node_id, "secret", url=None,
                                  attrs={"kind": "secret", "value": "",
                                         "content": b["content"][:300]})
            items.append((node_id, "hardcoded-credential"))

    cve_count = 0
    rows = repo.db.execute(
        "SELECT payload_json FROM event WHERE kind='cve.hits' ORDER BY id DESC LIMIT 1"
    ).fetchall()
    if rows:
        try:
            hits = json.loads(rows[0]["payload_json"]).get("hits", [])
        except (json.JSONDecodeError, TypeError):
            hits = []
        for h in hits:
            if not h.get("public_poc"):
                continue
            tech_id = f"tech:{h.get('product')}:{h.get('version') or ''}"
            if repo.get_surface_node(tech_id) is None:
                continue
            cve_count += 1
            items.append((tech_id, "cve-exploit"))

    stats = {"routes": len(repo.list_surface_nodes(kind="route")),
             "params": len(repo.list_surface_nodes(kind="parameter")),
             "static_skipped": static_skipped, "secrets": secret_count,
             "cve_poc": cve_count, "items": len(items)}
    return items, stats


def run_planner(ctx: RunContext) -> Outcome:
    items, stats = plan_items_for(ctx.repo, ctx.ws)

    # 声明式适用面过滤 (§6.1): 声明了 applicable 的类不给不匹配的攻击点建项 ——
    # 否则会造出"声明了适用面却对不上"的假缺口。无 detection 定义的类不受影响。
    from rangers.core import detections
    applicable_skipped: list[str] = []
    kept: list[tuple[str, str]] = []
    for node_id, vuln_class in items:
        if detections.applicable(vuln_class, ctx.repo.get_surface_node(node_id)):
            applicable_skipped.append(f"{node_id}#{vuln_class}")
            continue
        kept.append((node_id, vuln_class))
    items = kept
    stats["applicable_skipped"] = len(applicable_skipped)

    for node_id, vuln_class in items:
        item_id = f"{node_id}#{vuln_class}"
        ctx.repo.add_plan_item(item_id, node_id, vuln_class,
                               depth=mandatory_techniques(vuln_class))

    by_class: dict[str, int] = {}
    for _, vc in items:
        by_class[vc] = by_class.get(vc, 0) + 1

    if ctx.llm is not None and items:
        _llm_review(ctx, items)

    # 结构化知识规则 × 攻击面 → 派生任务 (参考上游实现 的 generateKnowledgeTasks)。
    # 放在这里: 它依赖 recon 之后完整的攻击面; 只在 agent 模式建任务, 并对已有
    # plan 项去重挂接 (否则同一 node×class 会出现两个项)。
    from rangers.core import knowledge as knowledge_mod
    knowledge = knowledge_mod.generate_knowledge_tasks(
        ctx.repo, ctx.ws, llm_available=ctx.llm is not None)

    ctx.event("plan.generated", {**stats, "by_class": by_class, "knowledge": knowledge})
    breakdown = ", ".join(f"{k}×{v}" for k, v in sorted(by_class.items()))
    return Outcome("done", f"攻击计划 {len(items)} 项 ({breakdown});"
                          f"静态资源跳过 {stats['static_skipped']};"
                          f"知识规则命中 {knowledge['matches']} 条 "
                          f"(派生任务 {len(knowledge['created'])}, "
                          f"挂接已有计划 {len(knowledge['linked_to_existing_plan'])})",
                   {"stats": stats, "by_class": by_class, "knowledge": knowledge})


def _llm_review(ctx: RunContext, items: list[tuple[str, str]]) -> None:
    """Optional LLM refinement: mark obviously inapplicable items."""
    from rangers.graph.projection import build_projection, render
    from rangers.graph.prompts import system_prompt

    listing = "\n".join(f"{n}#{c}" for n, c in items[:200])
    try:
        text = ctx.llm.invoke(
            system_prompt("planner-agent"),
            "以下是确定性规则生成的攻击计划条目 (node#class)。请只标记明显不适用的条目,"
            "返回 JSON 数组,每项 {\"item\": \"node#class\", \"note\": \"原因\"},无则为 []。"
            "不要新增条目。\n\n" + listing + "\n\n状态投影:\n" + render(
                build_projection(ctx.repo, ctx.ws, role=ctx.role)),
        )
        data = json.loads(text[text.index("["):text.rindex("]") + 1])
    except Exception as exc:
        ctx.event("plan.llm-review-failed", {"error": repr(exc)})
        return
    for entry in data if isinstance(data, list) else []:
        item_id = entry.get("item") if isinstance(entry, dict) else None
        note = (entry.get("note") or "LLM 标记不适用") if isinstance(entry, dict) else ""
        if item_id and ctx.repo.get_plan_item(item_id) is not None:
            ctx.repo.update_plan_item(item_id, status="inapplicable", note=f"LLM: {note}")
    ctx.event("plan.llm-review", {"marked": len(data) if isinstance(data, list) else 0})
