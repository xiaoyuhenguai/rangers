"""知识包 (references/ 下的目录) 的启用/禁用 —— 可装卸，不影响证据链。

一个"包"= references/ 下的一个目录 (methodology / knowledge / playbooks ...);
顶层的散装 .md 归入 `core` 包。禁用只影响"能不能被读", 文件原样保留, 随时可再启用。

状态存 `<rangers_home>/knowledge.json`: {"disabled": ["methodology", ...]}。
"""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

from rangers.core.frozen import references_dir
from rangers.core.paths import rangers_home

CORE_PACK = "core"


def store_path() -> Path:
    return rangers_home() / "knowledge.json"


def pack_of(source: str) -> str:
    """source (相对 references/ 的路径) → 所属包名。"""
    text = str(source or "").replace("\\", "/").lstrip("/")
    return text.split("/", 1)[0] if "/" in text else CORE_PACK


def _load() -> dict:
    try:
        data = json.loads(store_path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {"disabled": []}
    except (OSError, json.JSONDecodeError):
        return {"disabled": []}


def _save(data: dict) -> None:
    path = store_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent,
                                     delete=False, suffix=".tmp") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=1)
        tmp = Path(fh.name)
    tmp.replace(path)


def disabled_packs() -> list[str]:
    return [str(x) for x in (_load().get("disabled") or []) if x]


def is_enabled(source: str) -> bool:
    return pack_of(source) not in set(disabled_packs())


def set_enabled(pack: str, enabled: bool) -> dict:
    pack = str(pack or "").strip()
    if not pack or "/" in pack:
        raise ValueError("包名不合法")
    data = _load()
    rows = [x for x in (data.get("disabled") or []) if x != pack]
    if not enabled:
        rows.append(pack)
    data["disabled"] = sorted(set(rows))
    _save(data)
    return {"ok": True, "pack": pack, "enabled": bool(enabled), "disabled": data["disabled"]}


def manifest(pack: str) -> dict:
    """读知识包自述文件 `pack.json`（没有就返回空 dict）。

    字段: id / title / version / applies_to{roles,vuln_classes,stages,platforms} / required
    """
    pack = str(pack or "").strip()
    if not pack or "/" in pack:
        return {}
    for origin, root in _roots():
        path = root / pack / "pack.json"
        if path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                return data if isinstance(data, dict) else {}
            except (OSError, json.JSONDecodeError):
                return {}
    return {}


def _roots() -> list[tuple[str, "Path"]]:
    """(来源, 目录): user=用户自备(不进仓库), builtin=随包内置。"""
    roots: list[tuple[str, "Path"]] = []
    try:
        from rangers.core.frozen import user_knowledge_dir
        user = user_knowledge_dir()
        if user.is_dir():
            roots.append(("user", user))
    except Exception:
        pass
    roots.append(("builtin", references_dir()))
    return roots


def list_packs() -> list[dict]:
    out: list[dict] = []
    disabled = set(disabled_packs())
    for origin, root in _roots():
      if not root.exists():
        continue
      for entry in sorted(root.iterdir(), key=lambda p: p.name.lower()):
        if entry.name.startswith("."):
            continue
        if entry.is_dir():
            files = list(entry.rglob("*.md")) + list(entry.rglob("*.json"))
            pack = entry.name
        elif entry.suffix in (".md", ".json", ".yaml", ".yml"):
            files = [entry]
            pack = CORE_PACK
        else:
            continue
        if not files:
            continue
        lines = 0
        for f in files[:400]:
            try:
                lines += len(f.read_text(encoding="utf-8", errors="ignore").split("\n"))
            except OSError:
                continue
        out.append({"id": pack, "path": entry.name, "files": len(files), "lines": lines,
                    "enabled": pack not in disabled, "origin": origin})
    # core 只应出现一次 (顶层多个文件会重复累加)
    merged: dict[str, dict] = {}
    for row in out:
        if row["id"] in merged:
            merged[row["id"]]["files"] += row["files"]
            merged[row["id"]]["lines"] += row["lines"]
        else:
            merged[row["id"]] = row
    return sorted(merged.values(), key=lambda r: (-r["files"], r["id"]))
