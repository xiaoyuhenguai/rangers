"""Playbook 库: 把"某类漏洞怎么一步步测"固化成可复用模板。

借鉴 上游平台 的 playbook 思路, 但用 TOML (stdlib tomllib 解析, 不引新依赖),
与 rangers.toml 同族; 每个 playbook 声明: 适用漏洞类/阶段/角色、目标、前置知识、
有序步骤 (每步建议的工具与判据)、以及不可越界的护栏。

与 knowledge/ 的分工: knowledge 是"知识"(原理/payload/绕过), playbook 是"流程"
(先做什么后做什么、每步要什么证据才算过)。二者互相引用。

纪律 (与 `core/knowledge.load_records` 同款): 坏一条**立刻抛错**, 不静默跳过 ——
playbook 是资产, 悄悄少一条等于悄悄少测一类。
"""
from __future__ import annotations

import tomllib
from pathlib import Path

from rangers.core.frozen import references_dir
from rangers.core.paths import project_root

PLAYBOOKS_SUBDIR = Path("references") / "playbooks"
MAX_NAME_CHARS = 64

# 允许的漏洞类 = 有执行器的类 (dag.CLASS_TO_ROLE) + 有知识、可由 AI 手工验证的类。
# 不在此集合里的名字要么是笔误, 要么是还没落地的类 —— 两种都该在 CI 里被发现,
# 而不是让模型照着一份指向不存在能力的流程空转。
KNOWLEDGE_ONLY_CLASSES = ("ssrf", "xxe", "ssti", "cmdi", "deserialization", "csrf",
                          "information-disclosure", "prompt-injection")


def playbooks_dir(root: Path | None = None) -> Path:
    return (root or project_root()) / PLAYBOOKS_SUBDIR


def allowed_vuln_classes() -> frozenset[str]:
    from rangers.core.dag import CLASS_TO_ROLE
    return frozenset((set(CLASS_TO_ROLE) | set(KNOWLEDGE_ONLY_CLASSES)) - {"poc-verify"})


def known_roles() -> frozenset[str]:
    from rangers.core import knowledge
    return frozenset(set(knowledge.ROLE_SOURCES) | set(knowledge.MOBILE_ROLE_SOURCES)
                     | {"report-agent"})


def known_tools() -> frozenset[str]:
    """所有真实注册过的工具名 (capabilities.GROUPS 是唯一登记处)。"""
    from rangers.core.capabilities import GROUPS
    return frozenset().union(*GROUPS.values())


def _normalize(playbook: dict, path: Path) -> dict:
    playbook.setdefault("name", playbook.get("id", path.stem))
    playbook.setdefault("steps", [])
    playbook.setdefault("roles", [])
    playbook.setdefault("knowledge", [])
    playbook.setdefault("guardrails", [])
    playbook.setdefault("vuln_class", "")
    playbook.setdefault("stage", "domain")
    playbook["_path"] = str(path)
    return playbook


def _load_file(path: Path) -> dict:
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except OSError as exc:
        raise ValueError(f"playbook 读取失败 {path.name}: {exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"playbook 解析失败 {path.name}: {exc}") from exc
    playbook = data.get("playbook") or data
    if not isinstance(playbook, dict) or not str(playbook.get("id") or "").strip():
        raise ValueError(f"playbook 缺 id: {path.name}")
    return _normalize(playbook, path)


def load_playbooks(directory: Path | None = None) -> list[dict]:
    directory = directory or playbooks_dir()
    if not directory.is_dir():
        return []
    return [_load_file(path) for path in sorted(directory.glob("*.toml"))]


def get_playbook(playbook_id: str, directory: Path | None = None) -> dict | None:
    for item in load_playbooks(directory):
        if item["id"] == playbook_id:
            return item
    return None


def match_playbooks(*, vuln_class: str = "", stage: str = "", role: str = "",
                    directory: Path | None = None) -> list[dict]:
    """按 漏洞类/阶段/角色 过滤; 传空表示不过滤该维度。"""
    out = []
    for item in load_playbooks(directory):
        if vuln_class and item.get("vuln_class") != vuln_class:
            continue
        if stage and item.get("stage") != stage:
            continue
        if role and role not in (item.get("roles") or []):
            continue
        out.append(item)
    return out


def index(directory: Path | None = None) -> list[dict]:
    return [{"id": p["id"], "name": p.get("name"), "vuln_class": p.get("vuln_class"),
             "stage": p.get("stage"), "roles": p.get("roles"),
             "steps": len(p.get("steps") or [])}
            for p in load_playbooks(directory)]


def validate_playbooks(directory: Path | None = None) -> list[dict]:
    """资产校验 (供 CLI/CI 用): 返回 [{file, code, message}]; 空列表 = 全过。

    检查项照 上游平台 的 skillpackage 校验器思路, 但针对本仓库的 playbook:
    id 必须与文件名一致且唯一、name 长度有界、漏洞类/角色/工具必须是**真实存在**的、
    引用的知识文件必须真的在 references/ 下、步骤 id 不重复。
    """
    root = Path(directory) if directory else playbooks_dir()
    if not root.is_dir():
        return [{"file": str(root), "code": "missing-dir",
                 "message": f"playbook 目录不存在: {root}"}]
    errors: list[dict] = []
    seen: dict[str, str] = {}
    classes = allowed_vuln_classes()
    roles = known_roles()
    tools = known_tools()
    for path in sorted(root.glob("*.toml")):
        def bad(code: str, message: str) -> None:
            errors.append({"file": path.name, "code": code, "message": message})

        try:
            with path.open("rb") as fh:
                data = tomllib.load(fh)
        except OSError as exc:
            bad("read", f"读取失败: {exc}")
            continue
        except tomllib.TOMLDecodeError as exc:
            bad("parse", f"TOML 解析失败: {exc}")
            continue
        pb = data.get("playbook") or data
        if not isinstance(pb, dict):
            bad("shape", "缺少 [playbook] 表")
            continue

        pid = str(pb.get("id") or "").strip()
        if not pid:
            bad("id-missing", "缺 id")
        elif pid != path.stem:
            bad("id-mismatch", f"id={pid!r} 与文件名 {path.stem!r} 不一致")
        elif pid in seen:
            bad("id-duplicate", f"id 与 {seen[pid]} 重复")
        else:
            seen[pid] = path.name

        name = str(pb.get("name") or "").strip()
        if not name:
            bad("name-missing", "缺 name")
        elif len(name) > MAX_NAME_CHARS:
            bad("name-too-long", f"name {len(name)} 字, 上限 {MAX_NAME_CHARS}")

        vuln_class = str(pb.get("vuln_class") or "").strip()
        if not vuln_class:
            bad("vuln-class-missing", "缺 vuln_class")
        elif vuln_class not in classes:
            bad("vuln-class-unknown",
                f"未知 vuln_class={vuln_class!r} (允许: {', '.join(sorted(classes))})")

        for role in pb.get("roles") or []:
            if role not in roles:
                bad("role-unknown", f"未知角色 {role!r}")

        for source in pb.get("knowledge") or []:
            if not (references_dir() / source).is_file():
                bad("knowledge-missing", f"引用知识不存在: {source}")

        steps = pb.get("steps") or []
        if not steps:
            bad("steps-missing", "至少要有一步")
        step_ids: set[str] = set()
        for i, step in enumerate(steps, 1):
            if not isinstance(step, dict):
                bad("step-shape", f"第 {i} 步不是表")
                continue
            sid = str(step.get("id") or "").strip()
            if not sid and not str(step.get("title") or "").strip():
                bad("step-id-missing", f"第 {i} 步缺 id/title")
            if sid:
                if sid in step_ids:
                    bad("step-id-duplicate", f"步骤 id 重复: {sid}")
                step_ids.add(sid)
            for tool in step.get("tools") or []:
                if tool not in tools:
                    bad("tool-unknown", f"步骤 {sid or i} 声明了不存在的工具 {tool!r}")
    return errors


def render(playbook: dict) -> str:
    """把 playbook 渲染成给模型/人看的流程文本。"""
    lines = [f"# Playbook: {playbook.get('name')} ({playbook['id']})"]
    if playbook.get("goal"):
        lines.append(f"目标: {playbook['goal']}")
    meta = []
    if playbook.get("vuln_class"):
        meta.append(f"漏洞类={playbook['vuln_class']}")
    if playbook.get("stage"):
        meta.append(f"阶段={playbook['stage']}")
    if playbook.get("roles"):
        meta.append("角色=" + ",".join(playbook["roles"]))
    if meta:
        lines.append(" | ".join(meta))
    if playbook.get("knowledge"):
        lines.append("前置知识: " + ", ".join(playbook["knowledge"]))
    if playbook.get("steps"):
        lines.append("\n步骤:")
        for i, step in enumerate(playbook["steps"], 1):
            title = step.get("title") or step.get("id") or f"step-{i}"
            tools = ", ".join(step.get("tools") or [])
            lines.append(f"  {i}. {title}" + (f"  [工具: {tools}]" if tools else ""))
            if step.get("notes"):
                lines.append(f"     {step['notes']}")
            if step.get("evidence"):
                lines.append(f"     证据判据: {step['evidence']}")
    if playbook.get("guardrails"):
        lines.append("\n护栏:")
        lines.extend(f"  - {g}" for g in playbook["guardrails"])
    return "\n".join(lines)