"""Skill 库: agentskills.io 风格的 SKILL.md 导入/读取。

存储: `<rangers_home>/skills/<id>/SKILL.md`，可选附带脚本/资料；正文按标题分节，
Agent 先看目录再按需读小节，避免把整篇塞进上下文。

frontmatter 约定:
    ---
    name: sqli-basics
    description: SQL 注入的判定阶梯与 WAF 绕过
    agents: [injection, auth]      # 可选: 仅这些角色/Agent 可见; 留空=全部
    tools: [http_request]          # 可选: 提示该 Skill 依赖的工具
    ---
"""
from __future__ import annotations

import re
import tempfile
from pathlib import Path

import yaml

from rangers.core.paths import rangers_home

SKILL_FILE = "SKILL.md"
SKILL_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
_FRONTMATTER_RE = re.compile(r"\A---\s*\n(.*?)\n---\s*\n?", re.S)
_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$", re.M)


def skills_root() -> Path:
    return rangers_home() / "skills"


def _skill_dir(skill_id: str) -> Path:
    skill_id = str(skill_id or "").strip().lower()
    if not SKILL_ID_RE.match(skill_id):
        raise ValueError("Skill id 只能是小写字母/数字/-/_, 2-64 位")
    return skills_root() / skill_id


def _split(text: str) -> tuple[dict, str]:
    match = _FRONTMATTER_RE.match(text or "")
    if not match:
        return {}, (text or "").strip()
    try:
        meta = yaml.safe_load(match.group(1)) or {}
    except yaml.YAMLError as exc:
        raise ValueError(f"SKILL.md frontmatter 不是合法 YAML: {exc}") from exc
    if not isinstance(meta, dict):
        raise ValueError("SKILL.md frontmatter 必须是 key: value")
    return meta, (text[match.end():] or "").strip()


def _as_list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [v.strip() for v in re.split(r"[,，\s]+", value) if v.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(v).strip() for v in value if str(v).strip()]
    return [str(value)]


def _meta(skill_id: str, text: str, path: Path) -> dict:
    meta, body = _split(text)
    return {
        "id": skill_id,
        "name": str(meta.get("name") or skill_id),
        "description": str(meta.get("description") or "").strip(),
        "agents": _as_list(meta.get("agents")),
        "tools": _as_list(meta.get("tools")),
        "tags": _as_list(meta.get("tags")),
        "bytes": len(text.encode("utf-8")),
        "updated_at": path.stat().st_mtime if path.exists() else None,
        "body": body,
        "raw": text,
    }


def list_skills() -> list[dict]:
    root = skills_root()
    if not root.is_dir():
        return []
    out = []
    for child in sorted(root.iterdir()):
        path = child / SKILL_FILE
        if not child.is_dir() or not path.is_file():
            continue
        try:
            out.append(_meta(child.name, path.read_text(encoding="utf-8"), path))
        except (OSError, ValueError):
            continue
    return out


def get_skill(skill_id: str) -> dict | None:
    try:
        path = _skill_dir(skill_id) / SKILL_FILE
    except ValueError:
        return None
    if not path.is_file():
        return None
    try:
        return _meta(path.parent.name, path.read_text(encoding="utf-8"), path)
    except (OSError, ValueError):
        return None


def save_skill(skill_id: str, content: str) -> dict:
    skill_id = str(skill_id or "").strip().lower()
    directory = _skill_dir(skill_id)
    text = str(content or "").strip()
    if not text:
        raise ValueError("SKILL.md 内容不能为空")
    meta, body = _split(text)
    if not meta.get("name"):
        meta["name"] = skill_id
    if not meta.get("description"):
        first = next((line.strip().lstrip("#").strip() for line in body.splitlines()
                      if line.strip()), "")
        meta["description"] = first[:120] or skill_id
    normalized = ("---\n" + yaml.safe_dump(meta, allow_unicode=True, sort_keys=False).strip()
                  + "\n---\n\n" + (text[text.find(body):] if body and body in text else body)
                  + "\n")
    # 上面的重建只用于缺 frontmatter 的情况; 原文已有 frontmatter 时原样保留。
    if _FRONTMATTER_RE.match(text):
        normalized = text if text.endswith("\n") else text + "\n"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / SKILL_FILE
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=directory,
                                     delete=False, suffix=".tmp") as fh:
        fh.write(normalized)
        temp = Path(fh.name)
    temp.replace(path)
    return _meta(skill_id, normalized, path)


def delete_skill(skill_id: str) -> bool:
    try:
        directory = _skill_dir(skill_id)
    except ValueError:
        return False
    path = directory / SKILL_FILE
    if not path.is_file():
        return False
    for child in directory.iterdir():
        if child.is_file():
            child.unlink(missing_ok=True)
    path.unlink(missing_ok=True)
    try:
        directory.rmdir()
    except OSError:
        pass
    return True


def import_path(source: str) -> dict:
    path = Path(source).expanduser()
    if path.is_dir():
        path = path / SKILL_FILE
    if not path.is_file():
        raise ValueError(f"找不到 SKILL.md: {source}")
    text = path.read_text(encoding="utf-8")
    meta, _ = _split(text)
    skill_id = path.parent.name if path.name == SKILL_FILE else path.stem
    if meta.get("name") and SKILL_ID_RE.match(str(meta["name"])):
        skill_id = str(meta["name"])
    return save_skill(skill_id.lower(), text)


def _section(body: str, section: str) -> str:
    want = section.strip().lower()
    matches = list(_HEADING_RE.finditer(body or ""))
    for i, match in enumerate(matches):
        title = match.group(2).strip()
        if want and (want in title.lower() or title.lower() in want):
            level = len(match.group(1))
            end = len(body)
            for later in matches[i + 1:]:
                if len(later.group(1)) <= level:
                    end = later.start()
                    break
            return body[match.start():end].strip()
    return ""


def read_skill(skill_id: str, section: str = "", *, max_chars: int = 8000) -> dict:
    skill = get_skill(skill_id)
    if skill is None:
        raise ValueError(f"Skill 不存在: {skill_id}")
    body = skill["body"]
    if section.strip():
        picked = _section(body, section)
        if not picked:
            titles = [m.group(2).strip() for m in _HEADING_RE.finditer(body)]
            return {"id": skill["id"], "name": skill["name"], "section": section,
                    "content": "", "sections": titles[:40],
                    "error": "section not found"}
        body = picked
    cap = max(200, min(20000, int(max_chars)))
    return {"id": skill["id"], "name": skill["name"], "section": section or None,
            "content": body[:cap], "truncated": len(body) > cap,
            "sections": [m.group(2).strip() for m in _HEADING_RE.finditer(skill["body"])][:40]}


def catalog(agent: dict | None = None) -> list[dict]:
    """按 Agent 绑定过滤: agent.skills 非空=白名单; frontmatter.agents 非空=角色限制。"""
    allow = set((agent or {}).get("skills") or [])
    role = str((agent or {}).get("role") or "")
    agent_id = str((agent or {}).get("id") or "")
    out = []
    for skill in list_skills():
        if allow and skill["id"] not in allow:
            continue
        targets = {t.removesuffix("-agent") for t in skill["agents"]}
        if targets and "*" not in targets:
            if not ({role, agent_id} & targets):
                continue
        out.append({k: skill[k] for k in
                    ("id", "name", "description", "agents", "tools", "tags")})
    return out


def menu_text(agent: dict | None = None, *, max_items: int = 30) -> str:
    items = catalog(agent)[:max_items]
    if not items:
        return ""
    lines = ["# 可用 Skill (按需 skill_read 读正文, 不要凭印象编步骤)"]
    for item in items:
        desc = (item["description"] or "").strip()
        lines.append(f"- {item['id']}: {item['name']}" + (f" — {desc[:120]}" if desc else ""))
    lines.append("命中某个 Skill 的描述(它写的适用场景)时, 先 `skill_read(id)` 看正文再动手; "
                 "用不到的不要读。")
    return "\n".join(lines)
