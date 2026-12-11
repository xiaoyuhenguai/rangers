"""把自定义工具注册表 (core/custom_tools) 装载成 LangChain tools。

执行纪律:
- HTTP 工具必须走 `http_client.send` — scope/审批/证据/流量与内置工具同一条链;
- shell/script 工具沿用 `script_run` 审批: normal 模式只落待批文件, 返回
  awaiting_approval; full 模式直接执行并留档;
- Agent 可见性: 工具声明的 agents 白名单 + Agent 的能力组 / allow / deny 名单。
"""
from __future__ import annotations

import json
from pathlib import Path

import httpx
from langchain_core.tools import StructuredTool

from rangers.core import custom_tools as store
from rangers.tools import script_run as sr
from rangers.tools.http_client import build_client, send

BODY_PREVIEW = 1500


def _cap(data) -> str:
    return json.dumps(data, ensure_ascii=False, default=str)


def _http(spec: dict, repo, ws: Path, cfg, values: dict) -> dict:
    url = store.render(spec["url"], values)
    body = store.render(spec.get("body") or "", values) or None
    headers = {key: store.render(val, values)
               for key, val in (spec.get("headers") or {}).items()} or None
    client = build_client(cfg)
    client.timeout = httpx.Timeout(float(spec.get("timeout_seconds") or 30))
    try:
        res = send(repo, ws, cfg, spec["method"], url,
                   purpose=f"custom tool {spec['id']}", body=body, headers=headers,
                   client=client)
    finally:
        client.close()
    if res.get("blocked"):
        return {"ok": False, "blocked": True, "reason": res.get("reason"),
                "hint": "scope 外或危险路径; 需要授权时让用户执行 rangers approvals grant"}
    if res.get("error"):
        return {"ok": False, "error": res["error"], "url": url}
    return {
        "ok": True, "tool": spec["id"], "type": "http",
        "status": res["status"], "url": res["url"],
        "traffic_id": res.get("traffic_id"),
        "evidence_dir": res.get("evidence_dir"),
        "elapsed_ms": res.get("elapsed_ms"),
        "headers": dict(list((res.get("headers") or {}).items())[:20]),
        "body": (res.get("text") or "")[:BODY_PREVIEW],
    }


def _shell_code(command: str, timeout: int) -> str:
    return (
        "import subprocess, sys\n"
        f"COMMAND = {command!r}\n"
        f"TIMEOUT = {max(1, int(timeout))}\n"
        "proc = subprocess.run(COMMAND, shell=True, capture_output=True, text=True,\n"
        "                      encoding='utf-8', errors='replace', timeout=TIMEOUT)\n"
        "sys.stdout.write(proc.stdout or '')\n"
        "sys.stderr.write(proc.stderr or '')\n"
        "raise SystemExit(proc.returncode)\n"
    )


def _script(spec: dict, ws: Path, values: dict, *, source: str) -> dict:
    timeout = int(spec.get("timeout_seconds") or 30)
    if spec["type"] == "shell":
        code = _shell_code(store.render(spec["command"], values), timeout)
    else:
        code = store.render(spec.get("code") or "", values)
    reason = f"自定义工具 {spec['id']} ({source}) 调用"
    if sr.get_permission(ws) != "full":
        pending = sr.create_pending(ws, code, f"[自定义工具] {spec['name']}", reason)
        return {
            "ok": True, "awaiting_approval": True, "tool": spec["id"],
            "pending_id": pending["id"], "script_path": pending["script_path"],
            "hint": "普通权限: 脚本已进入待批队列, 用户放行后才会执行",
        }
    result = sr.run_script(ws, code, timeout=max(timeout + 5, 10))
    return {
        "ok": bool(result.get("ok")), "tool": spec["id"], "type": spec["type"],
        "exit_code": result.get("code"), "duration_ms": result.get("duration_ms"),
        "stdout": (result.get("stdout") or "")[:6000],
        "stderr": (result.get("stderr") or "")[:2000],
        "error": result.get("error"),
    }


def execute(spec: dict, repo, ws: Path, cfg, values: dict | None = None,
            *, source: str = "agent") -> dict:
    """执行一个自定义工具; 供 Agent 工具与桌面"试运行"共用。"""
    if not spec.get("enabled", True):
        return {"ok": False, "error": "工具已禁用"}
    values, missing = store.render_args(spec, values)
    if missing:
        return {"ok": False, "error": "缺少必填参数: " + ", ".join(missing)}
    try:
        if spec["type"] == "http":
            result = _http(spec, repo, Path(ws), cfg, values)
        else:
            result = _script(spec, Path(ws), values, source=source)
    except Exception as exc:
        result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    store.record_call(spec["id"], bool(result.get("ok")))
    return result


def _description(spec: dict) -> str:
    lines = [spec["description"]]
    if spec["type"] == "http":
        lines.append(f"自定义 HTTP 工具: {spec['method']} {spec['url']} (走 scope/证据链)")
    elif spec["type"] == "shell":
        lines.append("自定义 Shell 工具: 普通权限下需人工批准后执行")
    else:
        lines.append("自定义 Python 脚本工具: 普通权限下需人工批准后执行")
    params = spec.get("args") or []
    if params:
        lines.append("参数: " + "; ".join(
            f"{p['name']}{'(必填)' if p.get('required') else ''}"
            + (f" - {p['description']}" if p.get("description") else "")
            for p in params))
    return "\n".join(lines)


def _build(spec: dict, repo, ws: Path, cfg) -> StructuredTool:
    from pydantic import Field, create_model
    fields = {}
    for arg in spec.get("args") or []:
        default = ... if arg.get("required") else arg.get("default") or ""
        fields[arg["name"]] = (str, Field(default, description=arg.get("description") or arg["name"]))
    schema = create_model(
        "CustomTool_" + spec["id"].replace("-", "_"),
        **fields,
    )

    def runner(**kwargs):
        return _cap(execute(spec, repo, ws, cfg, kwargs))

    return StructuredTool.from_function(
        func=runner, name=store.tool_name(spec), description=_description(spec),
        args_schema=schema, infer_schema=False)


def make_custom_tools(repo, ws: Path, cfg, agent: dict | None = None) -> list[StructuredTool]:
    """按 Agent 绑定装载可用的自定义工具。"""
    spec_agent = agent or {}
    groups = set(spec_agent.get("tool_groups") or [])
    allow = set(spec_agent.get("allowed_tools") or [])
    deny = set(spec_agent.get("denied_tools") or [])
    out = []
    for spec in store.list_tools(enabled_only=True):
        name = store.tool_name(spec)
        if name in deny:
            continue
        if groups and store.group_for(spec) not in groups:
            continue
        if allow and name not in allow:
            continue
        if not store.visible_to(spec, agent):
            continue
        try:
            out.append(_build(spec, repo, ws, cfg))
        except Exception:
            continue
    return out
