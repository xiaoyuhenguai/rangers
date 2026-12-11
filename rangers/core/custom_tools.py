"""自定义工具注册表 (HTTP / shell / script)。

- 存储: `<rangers_home>/tools.json`，界面可增删改，无需重启；
- HTTP 工具走 `http_client.send`：scope/危险路径/审批、evidence、traffic 与内置
  `http_request` 完全同一条纪律链，LLM 无法借自定义工具绕过；
- shell / script 工具沿用脚本审批：normal 权限 → 待批文件，用户放行才执行；
  full 权限 → 直接执行（管理员显式选择），脚本与输出全程留档；
- `agents` 为空 = 全部 Agent 可见；否则只对列出的 Agent id / role 可见。

参数模板: 工具声明若干字符串参数，`url` / `body` / `headers` / `command` / `code`
里的 `{参数名}` 在执行前被替换为调用值（原样替换，不做转义 —— normal 模式下
审批界面看到的就是最终要执行的内容）。
"""
from __future__ import annotations

import json
import re
import tempfile
import threading
import time
from pathlib import Path

from rangers.core.paths import rangers_home

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,39}$")
ARG_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,39}$")
TYPES = ("http", "shell", "script")
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
TYPE_GROUPS = {"http": "http", "shell": "script", "script": "script"}
TYPE_LABELS = {"http": "HTTP 请求", "shell": "Shell 命令", "script": "Python 脚本"}

_LOCK = threading.RLock()


def store_path() -> Path:
    return rangers_home() / "tools.json"


def store_stamp() -> tuple[int, int]:
    """注册表指纹 (mtime_ns, size): 会话据此判断要不要重建 Agent 装载新工具。"""
    try:
        st = store_path().stat()
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return (0, 0)


def _load() -> list[dict]:
    try:
        data = json.loads(store_path().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    rows = data.get("tools") if isinstance(data, dict) else data
    return [row for row in rows if isinstance(row, dict) and row.get("id")] if isinstance(rows, list) else []


def _save(rows: list[dict]) -> None:
    path = store_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent,
                                     delete=False, suffix=".tmp") as fh:
        json.dump({"tools": rows}, fh, ensure_ascii=False, indent=2)
        temp = Path(fh.name)
    temp.replace(path)


def tool_name(spec: dict) -> str:
    """LLM 看到的工具名; 与内置工具隔离, 避免命名冲突。"""
    return "custom_" + str(spec.get("id") or "").replace("-", "_")


def group_for(spec: dict) -> str:
    return TYPE_GROUPS.get(str(spec.get("type") or ""), "script")


def list_tools(*, enabled_only: bool = False) -> list[dict]:
    rows = _load()
    if enabled_only:
        rows = [row for row in rows if row.get("enabled", True)]
    return rows


def custom_tool_names() -> set[str]:
    return {tool_name(row) for row in _load()}


def get_tool(tool_id: str) -> dict | None:
    tool_id = str(tool_id or "").strip().lower()
    return next((row for row in _load() if row.get("id") == tool_id), None)


def _str_list(value, *, cap: int = 50, item_cap: int = 80) -> list[str]:
    if isinstance(value, str):
        value = [v.strip() for v in re.split(r"[,，\n]+", value) if v.strip()]
    if not isinstance(value, (list, tuple, set)):
        return []
    return [str(item).strip()[:item_cap] for item in value
            if str(item).strip()][:cap]


def _clean_args(value) -> list[dict]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError("args 必须是数组")
    out, seen = [], set()
    for item in value[:20]:
        if not isinstance(item, dict):
            raise ValueError("每个参数必须是 {name, description, required, default}")
        name = str(item.get("name") or "").strip()
        if not ARG_RE.match(name):
            raise ValueError(f"参数名不合法: {name!r} (字母/数字/_, 不以数字开头)")
        if name in seen:
            raise ValueError(f"参数名重复: {name}")
        seen.add(name)
        out.append({
            "name": name,
            "description": str(item.get("description") or "").strip()[:200],
            "required": bool(item.get("required", False)),
            "default": str(item.get("default") if item.get("default") is not None else "")[:2000],
        })
    return out


def _clean_headers(value) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError("headers 必须是对象")
    out = {}
    for key, val in list(value.items())[:30]:
        key = str(key).strip()
        if not key:
            continue
        out[key[:80]] = str(val)[:2000]
    return out


def clean(body: dict) -> dict:
    tool_id = str(body.get("id") or "").strip().lower()
    if not tool_id:
        raise ValueError("工具 id 不能为空")
    if not ID_RE.match(tool_id):
        raise ValueError("工具 id 只能是小写字母/数字/-/_, 2-40 位")
    name = str(body.get("name") or "").strip()
    if not name:
        raise ValueError("工具名称不能为空")
    if len(name) > 60:
        raise ValueError("工具名称最多 60 字")
    tool_type = str(body.get("type") or "http").strip().lower()
    if tool_type not in TYPES:
        raise ValueError(f"未知工具类型: {tool_type}")
    description = str(body.get("description") or "").strip()[:2000] or name
    method = str(body.get("method") or "GET").strip().upper()
    url = str(body.get("url") or "").strip()
    command = str(body.get("command") or "").strip()
    code = str(body.get("code") or "")
    if tool_type == "http":
        if method not in METHODS:
            raise ValueError(f"未知 HTTP 方法: {method}")
        if not re.match(r"^https?://", url):
            raise ValueError("HTTP 工具的 url 必须以 http:// 或 https:// 开头 (可含 {参数} 占位)")
        if len(url) > 4000:
            raise ValueError("url 过长")
    elif tool_type == "shell":
        if not command:
            raise ValueError("shell 工具必须填写 command")
        if len(command) > 4000:
            raise ValueError("command 最多 4000 字符")
    else:
        if not code.strip():
            raise ValueError("script 工具必须填写 code")
        if len(code) > 40000:
            raise ValueError("code 最多 40000 字符")
    try:
        timeout = max(1, min(600, int(body.get("timeout_seconds") or 30)))
    except (TypeError, ValueError):
        raise ValueError("timeout_seconds 必须是整数") from None
    body_text = str(body.get("body") or "")[:20000]
    return {
        "id": tool_id, "name": name, "description": description,
        "type": tool_type, "method": method, "url": url,
        "headers": _clean_headers(body.get("headers")),
        "body": body_text, "command": command, "code": code,
        "args": _clean_args(body.get("args")),
        "agents": _str_list(body.get("agents")),
        "timeout_seconds": timeout,
        "enabled": bool(body.get("enabled", True)),
    }


def save_tool(body: dict) -> dict:
    """新建或更新; 更新时保留创建时间与调用统计。"""
    row = clean(body)
    with _LOCK:
        rows = _load()
        existing = next((r for r in rows if r.get("id") == row["id"]), None)
        if existing is not None:
            row["created_at"] = existing.get("created_at") or time.time()
            row["calls"] = int(existing.get("calls") or 0)
            row["last_called_at"] = existing.get("last_called_at")
            row["last_ok"] = existing.get("last_ok")
            rows = [row if r.get("id") == row["id"] else r for r in rows]
        else:
            row["created_at"] = time.time()
            row["calls"] = 0
            row["last_called_at"] = None
            row["last_ok"] = None
            rows.append(row)
        _save(rows)
    return row


def delete_tool(tool_id: str) -> bool:
    tool_id = str(tool_id or "").strip().lower()
    with _LOCK:
        rows = _load()
        kept = [row for row in rows if row.get("id") != tool_id]
        if len(kept) == len(rows):
            return False
        _save(kept)
    return True


def record_call(tool_id: str, ok: bool) -> None:
    """调用统计; 失败静默 (统计不能反向影响工具执行)。"""
    try:
        with _LOCK:
            rows = _load()
            for row in rows:
                if row.get("id") == tool_id:
                    row["calls"] = int(row.get("calls") or 0) + 1
                    row["last_called_at"] = time.time()
                    row["last_ok"] = bool(ok)
                    _save(rows)
                    return
    except OSError:
        pass


def visible_to(spec: dict, agent: dict | None) -> bool:
    """工具声明的 agents 白名单; 空=全部, agent 为 None 时视为全部。"""
    targets = set(spec.get("agents") or [])
    if not targets or agent is None:
        return True
    role = str(agent.get("role") or "")
    agent_id = str(agent.get("id") or "")
    candidates = {role, agent_id, role.removesuffix("-agent") if role else ""}
    return "*" in targets or bool(candidates & targets)


def render(text: str, values: dict[str, str]) -> str:
    out = str(text or "")
    for key, value in values.items():
        out = out.replace("{" + key + "}", str(value))
    return out


def render_args(spec: dict, values: dict | None) -> tuple[dict[str, str], list[str]]:
    """归一化调用参数; 返回 (参数字典, 缺失的必填参数)。"""
    values = values or {}
    out, missing = {}, []
    for arg in spec.get("args") or []:
        name = arg["name"]
        raw = values.get(name)
        if raw is None or str(raw) == "":
            raw = arg.get("default") or ""
        out[name] = str(raw)[:2000]
        if arg.get("required") and not out[name]:
            missing.append(name)
    # 允许调用方多传 (例如模板只用到一部分), 但不进入替换, 也不报错。
    return out, missing
