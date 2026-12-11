"""MCP server 管理存储 (桌面端可编辑; 与 rangers.toml 合并)。

- `rangers.toml` 里的 `[[mcp_servers]]` 视为只读基础配置;
- 界面新增/修改的 server 存 `<rangers_home>/mcp.json`, 同名覆盖基础配置;
- 只存环境变量名/文件引用, 不落明文 token。
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from rangers.config import McpServerConfig, RangersConfig
from rangers.core.paths import rangers_home

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,39}$")


def store_path() -> Path:
    return rangers_home() / "mcp.json"


def _load() -> list[dict]:
    try:
        data = json.loads(store_path().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    rows = data.get("servers") if isinstance(data, dict) else data
    return [row for row in rows if isinstance(row, dict) and row.get("name")] if isinstance(rows, list) else []


def _save(rows: list[dict]) -> None:
    path = store_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"servers": rows}, ensure_ascii=False, indent=2), encoding="utf-8")


def list_stored() -> list[dict]:
    return _load()


def stored_names() -> set[str]:
    return {str(row["name"]) for row in _load()}


def get_stored(name: str) -> dict | None:
    return next((row for row in _load() if row["name"] == name), None)


def clean(body: dict) -> dict:
    name = str(body.get("name") or "").strip()
    if not NAME_RE.match(name):
        raise ValueError("MCP name 只能包含字母/数字/-/_, 1-40 位")
    command = str(body.get("command") or "").strip()
    url = str(body.get("url") or "").strip()
    if bool(command) == bool(url):
        raise ValueError("command (stdio) 与 url (HTTP/SSE) 必须二选一")
    if url and not re.match(r"^https?://", url):
        raise ValueError("MCP url 必须是 http:// 或 https://")
    try:
        timeout = max(1.0, min(600.0, float(body.get("timeout") or 60)))
        max_concurrency = max(1, min(64, int(body.get("max_concurrency") or 4)))
        failure_threshold = max(1, min(20, int(body.get("failure_threshold") or 3)))
        cooldown = max(0.0, min(3600.0, float(body.get("cooldown_seconds") or 30)))
    except (TypeError, ValueError):
        raise ValueError("timeout/并发/熔断参数必须是数字") from None
    return {
        "name": name, "enabled": bool(body.get("enabled", True)),
        "command": command, "url": url,
        "bearer_token_env": str(body.get("bearer_token_env") or "").strip(),
        "bearer_token_file": str(body.get("bearer_token_file") or "").strip(),
        "allow_tools": [str(x) for x in (body.get("allow_tools") or []) if str(x).strip()][:100],
        "deny_tools": [str(x) for x in (body.get("deny_tools") or []) if str(x).strip()][:100],
        "timeout": timeout, "max_concurrency": max_concurrency,
        "failure_threshold": failure_threshold, "cooldown_seconds": cooldown,
    }


def save(body: dict) -> dict:
    row = clean(body)
    rows = _load()
    rows = [row if item["name"] == row["name"] else item for item in rows]
    if not any(item["name"] == row["name"] for item in rows):
        rows.append(row)
    _save(rows)
    return row


def delete(name: str) -> bool:
    rows = _load()
    kept = [row for row in rows if row["name"] != name]
    if len(kept) == len(rows):
        return False
    _save(kept)
    return True


def merge_into(cfg: RangersConfig) -> RangersConfig:
    """把存储里的 server 合并进 cfg (同名覆盖), 供桌面热重载使用。"""
    stored = _load()
    if not stored:
        return cfg
    by_name = {row["name"]: row for row in stored}
    merged = []
    for server in cfg.mcp_servers:
        data = by_name.pop(server.name, None)
        merged.append(McpServerConfig.model_validate(data) if data else server)
    for data in by_name.values():
        merged.append(McpServerConfig.model_validate(data))
    cfg.mcp_servers = merged
    return cfg
