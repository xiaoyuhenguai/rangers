"""工作区文件工具: 读源码用它们, 不要用 shell。

为什么单独做: Windows 下中文路径经 cmd/PowerShell 传参会被打坏 (`miniapp\\易车\\unpacked`
实测反复失败), 而 agent 又拿不到通用的本地读文件能力 —— 于是把"能读"这件事做进工具,
路径用 pathlib 处理, UTF-8 安全。
"""
from __future__ import annotations

import fnmatch
import re
from pathlib import Path

from langchain_core.tools import tool

MAX_READ_BYTES = 256 * 1024
MAX_HITS = 200
SKIP_DIRS = {".git", "node_modules", "__pycache__", "evidence", ".venv"}


def _root(ws) -> Path:
    return Path(ws).resolve()


def _safe(ws, path: str) -> Path:
    """只允许工作区内路径; 越界直接拒 (防 ../ 逃逸)。"""
    root = _root(ws)
    target = (root / str(path or "")).resolve()
    if target != root and root not in target.parents:
        raise ValueError("路径越界: 只能访问当前工作区内的文件")
    return target


def _rel(ws, path: Path) -> str:
    try:
        return str(path.relative_to(_root(ws)))
    except ValueError:
        return str(path)


def _is_text(path: Path) -> bool:
    try:
        chunk = path.read_bytes()[:2048]
    except OSError:
        return False
    return b"\x00" not in chunk


def make_file_tools(ws):
    @tool
    def ws_list(path: str = "") -> dict:
        """列出工作区目录 (子目录在前, 带大小)。中文路径安全, 不走 shell。"""
        try:
            target = _safe(ws, path)
        except ValueError as exc:
            return {"error": str(exc)}
        if not target.is_dir():
            return {"error": f"不是目录: {path}"}
        dirs, files = [], []
        for item in sorted(target.iterdir(), key=lambda p: p.name.lower()):
            try:
                if item.is_dir():
                    dirs.append(item.name)
                else:
                    files.append({"name": item.name, "size": item.stat().st_size})
            except OSError:
                continue
        return {"path": _rel(ws, target) or ".", "dirs": dirs[:200], "files": files[:200]}

    @tool
    def ws_read(path: str, start: int = 1, limit: int = 200) -> dict:
        """按行读工作区内的文本文件 (带行号), 默认前 200 行。"""
        try:
            target = _safe(ws, path)
        except ValueError as exc:
            return {"error": str(exc)}
        if not target.is_file():
            return {"error": f"文件不存在: {path}"}
        size = target.stat().st_size
        if size > MAX_READ_BYTES:
            return {"error": f"文件太大 ({size} 字节, 上限 {MAX_READ_BYTES}) — 用 start/limit 分段读"}
        try:
            text = target.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return {"error": f"读取失败: {exc}"}
        lines = text.splitlines()
        start = max(1, int(start))
        limit = max(1, min(1000, int(limit)))
        chunk = lines[start - 1:start - 1 + limit]
        return {"path": _rel(ws, target), "total_lines": len(lines), "start": start,
                "lines": [{"n": start + i, "text": line[:2000]} for i, line in enumerate(chunk)]}

    @tool
    def ws_glob(pattern: str, limit: int = 200) -> dict:
        """在工作区内按 glob 找文件 (如 `miniapp/*/unpacked/**/*.js`)。"""
        root = _root(ws)
        limit = max(1, min(1000, int(limit)))
        hits = []
        try:
            for item in root.glob(str(pattern or "*")):
                if item.is_file() and not any(part in SKIP_DIRS for part in item.parts):
                    hits.append({"path": _rel(ws, item), "size": item.stat().st_size})
                if len(hits) >= limit:
                    break
        except (OSError, ValueError) as exc:
            return {"error": str(exc)}
        return {"pattern": pattern, "count": len(hits), "files": hits}

    @tool
    def ws_grep(pattern: str, path: str = "", glob: str = "*", max_hits: int = 40) -> dict:
        """在工作区文件内容里搜正则, 返回 file:line + 片段 (找 x-sign/apmToken 这类用)。"""
        try:
            base = _safe(ws, path)
        except ValueError as exc:
            return {"error": str(exc)}
        try:
            regex = re.compile(str(pattern or ""), re.I)
        except re.error as exc:
            return {"error": f"正则不合法: {exc}"}
        base = base if base.is_dir() else base.parent
        max_hits = max(1, min(MAX_HITS, int(max_hits)))
        hits = []
        scanned = 0
        for item in base.rglob("*"):
            if not item.is_file() or any(part in SKIP_DIRS for part in item.parts):
                continue
            if glob != "*" and not fnmatch.fnmatch(item.name, glob):
                continue
            if not _is_text(item):
                continue
            try:
                text = item.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            scanned += 1
            for number, line in enumerate(text.splitlines(), 1):
                if regex.search(line):
                    hits.append({"file": _rel(ws, item), "line": number, "text": line.strip()[:240]})
                    if len(hits) >= max_hits:
                        return {"pattern": pattern, "scanned": scanned,
                                "count": len(hits), "hits": hits}
        return {"pattern": pattern, "scanned": scanned, "count": len(hits), "hits": hits}

    return [ws_list, ws_read, ws_glob, ws_grep]
