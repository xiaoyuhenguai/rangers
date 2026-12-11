"""自定义工具: 校验/CRUD/Agent 可见性/HTTP scope/脚本审批。"""
from __future__ import annotations

from pathlib import Path

import pytest

from rangers.agent_chat.custom_tools import execute, make_custom_tools
from rangers.config import RangersConfig
from rangers.core import custom_tools
from rangers.tools import script_run as sr


@pytest.fixture()
def store(tmp_path, monkeypatch):
    path = tmp_path / "tools.json"
    monkeypatch.setattr(custom_tools, "store_path", lambda: path)
    return path


def _http_tool(**over):
    body = {
        "id": "echo-probe", "name": "回显探测", "description": "打本地回显接口",
        "type": "http", "method": "GET", "url": "http://127.0.0.1:1/echo?q={q}",
        "args": [{"name": "q", "description": "查询词", "required": True, "default": ""}],
        "timeout_seconds": 10,
    }
    body.update(over)
    return body


def test_validate_and_crud(store):
    with pytest.raises(ValueError):
        custom_tools.clean({"id": "Bad Id", "name": "x", "type": "http", "url": "http://x"})
    with pytest.raises(ValueError):
        custom_tools.clean({"id": "ok", "name": "x", "type": "http", "url": "ftp://x"})
    with pytest.raises(ValueError):
        custom_tools.clean({"id": "ok", "name": "x", "type": "shell", "command": ""})
    with pytest.raises(ValueError):
        custom_tools.clean({"id": "ok", "name": "x", "type": "script", "code": "  "})
    with pytest.raises(ValueError):
        custom_tools.clean({"id": "ok", "name": "x", "type": "http",
                            "url": "http://x", "args": [{"name": "1bad"}]})

    row = custom_tools.save_tool(_http_tool())
    assert row["calls"] == 0 and row["args"][0]["name"] == "q"
    assert custom_tools.get_tool("echo-probe")["method"] == "GET"
    assert custom_tools.tool_name(row) == "custom_echo_probe"
    assert custom_tools.group_for(row) == "http"

    updated = custom_tools.save_tool(_http_tool(name="改名了"))
    assert updated["name"] == "改名了" and updated["calls"] == 0
    assert len(custom_tools.list_tools()) == 1

    custom_tools.record_call("echo-probe", True)
    again = custom_tools.get_tool("echo-probe")
    assert again["calls"] == 1 and again["last_ok"] is True

    assert custom_tools.delete_tool("echo-probe") is True
    assert custom_tools.delete_tool("echo-probe") is False
    assert custom_tools.list_tools() == []


def test_http_tool_goes_through_scope(store, repo, workspace, target_server):
    port = int(target_server.rsplit(":", 1)[1])
    repo.add_scope_origin("http", "127.0.0.1", port)
    spec = custom_tools.save_tool(_http_tool(
        url=target_server + "/search?q={q}",
        headers={"X-Probe": "{q}"},
    ))
    cfg = RangersConfig()
    result = execute(spec, repo, workspace, cfg, {"q": "hello-scope"})
    assert result["ok"] is True, result
    assert result["status"] == 200 and "results for hello-scope" in result["body"]
    assert result.get("traffic_id")
    row = custom_tools.get_tool("echo-probe")
    assert row["calls"] == 1 and row["last_ok"] is True

    # 未登记 scope → blocked, 不当成执行成功
    blocked_spec = custom_tools.save_tool(_http_tool(
        id="blocked-probe", url="http://127.0.0.1:1/x"))
    blocked = execute(blocked_spec, repo, workspace, cfg, {"q": "x"})
    assert blocked["ok"] is False and blocked.get("blocked") is True


def test_script_requires_approval_then_runs_in_full_mode(store, repo, workspace):
    spec = custom_tools.save_tool({
        "id": "hello-script", "name": "问候脚本", "type": "script",
        "code": "print('custom-hello')", "timeout_seconds": 10,
    })
    cfg = RangersConfig()
    pending = execute(spec, repo, workspace, cfg, {})
    assert pending["awaiting_approval"] is True
    rows = sr.list_pending(workspace)
    assert len(rows) == 1 and rows[0]["title"].startswith("[自定义工具]")

    sr.set_permission(workspace, "full")
    result = execute(spec, repo, workspace, cfg, {})
    assert result["ok"] is True and "custom-hello" in result["stdout"]


def test_shell_tool_templates_args_and_requires_approval(store, repo, workspace):
    spec = custom_tools.save_tool({
        "id": "echo-shell", "name": "回显参数", "type": "shell",
        "command": "echo {who}", "args": [{"name": "who", "required": True}],
        "timeout_seconds": 10,
    })
    cfg = RangersConfig()
    pending = execute(spec, repo, workspace, cfg, {"who": "rangers"})
    assert pending["awaiting_approval"] is True
    row = custom_tools.get_tool("echo-shell")
    assert row["last_ok"] is True

    sr.set_permission(workspace, "full")
    result = execute(spec, repo, workspace, cfg, {"who": "rangers"})
    assert result["ok"] is True and "rangers" in result["stdout"]


def test_missing_required_arg_is_rejected(store, repo, workspace):
    spec = custom_tools.save_tool(_http_tool())
    result = execute(spec, repo, workspace, RangersConfig(), {})
    assert result["ok"] is False and "缺少必填参数" in result["error"]


def test_langchain_tool_invokes_with_declared_args(store, repo, workspace, target_server):
    """工具 schema 由 args 声明生成, 模型按 {参数} 调用即可命中模板。"""
    import json
    port = int(target_server.rsplit(":", 1)[1])
    repo.add_scope_origin("http", "127.0.0.1", port)
    custom_tools.save_tool(_http_tool(url=target_server + "/search?q={q}"))
    tools = make_custom_tools(repo, workspace, RangersConfig(), {
        "id": "auto", "role": "", "tool_groups": ["http"],
        "allowed_tools": [], "denied_tools": [],
    })
    tool = next(t for t in tools if t.name == "custom_echo_probe")
    out = json.loads(tool.invoke({"q": "via-tool"}))
    assert out["ok"] is True and "via-tool" in out["body"]


def test_agent_visibility_groups_and_allow_deny(store, repo, workspace):
    custom_tools.save_tool(_http_tool(agents=["auto"]))
    custom_tools.save_tool({
        "id": "shared-script", "name": "共享脚本", "type": "script",
        "code": "print(1)", "agents": [],
    })
    cfg = RangersConfig()

    def names(agent):
        return {t.name for t in make_custom_tools(repo, workspace, cfg, agent)}

    base = {"id": "auto", "role": "", "tool_groups": ["http"], "allowed_tools": [],
            "denied_tools": []}
    assert names(base) == {"custom_echo_probe"}
    assert names({**base, "id": "other", "tool_groups": ["http", "script"]}) == {"custom_shared_script"}
    assert names({**base, "tool_groups": ["state"]}) == set()
    assert names({**base, "denied_tools": ["custom_echo_probe"]}) == set()
    assert names({**base, "allowed_tools": ["http_request"]}) == set()

    # 可见性也认角色名
    custom_tools.save_tool(_http_tool(id="injection-probe", name="注入探测", agents=["injection"]))
    injection = {"id": "worker-1", "role": "injection", "tool_groups": ["http"],
                 "allowed_tools": [], "denied_tools": []}
    assert "custom_injection_probe" in names(injection)
    assert "custom_injection_probe" not in names({**injection, "role": "auth"})
