"""Agent 自建工具 (沉淀) 的落盘与门禁。"""
from __future__ import annotations

from rangers.agent_chat.custom_tools import make_custom_tools
from rangers.agent_chat.forge_tools import make_forge_tools
from rangers.config import RangersConfig
from rangers.core import custom_tools as store
from rangers.core.paths import DB_NAME
from rangers.core.state import StateRepo
from rangers.tools import script_run as sr


def _ws(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    return ws


def test_script_tool_is_draft_until_full_permission(tmp_path, monkeypatch):
    monkeypatch.setenv("RANGERS_HOME", str(tmp_path / "home"))
    ws = _ws(tmp_path)
    register = make_forge_tools(ws)[0]

    res = register.invoke({
        "id": "dir-probe", "name": "目录探测", "description": "跑一遍常见目录",
        "tool_type": "script", "code": "print('hi')",
        "parameters": [{"name": "base", "description": "起点 URL", "required": True}],
        "enabled": True,
    })
    assert res["ok"] is True and res["enabled"] is False     # 普通权限 → 草稿
    assert store.get_tool("dir-probe")["enabled"] is False
    assert res["args"] == ["base"]

    dup = register.invoke({"id": "dir-probe", "name": "另一个", "description": "x"})
    assert dup["ok"] is False and "已存在" in dup["error"]

    sr.set_permission(ws, "full")
    res = register.invoke({"id": "dir-probe-2", "name": "目录探测 v2", "description": "同上",
                           "tool_type": "script", "code": "print('v2')", "enabled": True})
    assert res["enabled"] is True
    assert store.get_tool("dir-probe-2")["enabled"] is True


def test_http_tool_can_be_enabled_and_becomes_callable(tmp_path, monkeypatch):
    monkeypatch.setenv("RANGERS_HOME", str(tmp_path / "home"))
    ws = _ws(tmp_path)
    register = make_forge_tools(ws)[0]

    res = register.invoke({
        "id": "api-users", "name": "用户列表", "description": "拉用户列表",
        "tool_type": "http", "method": "GET",
        "url": "https://t.example.com/api/users?page={page}",
        "parameters": [{"name": "page", "description": "页码", "default": "1"}],
        "enabled": True,
    })
    assert res["ok"] is True and res["enabled"] is True

    repo = StateRepo(tmp_path / DB_NAME)
    try:
        names = {t.name for t in make_custom_tools(repo, ws, RangersConfig())}
    finally:
        repo.close()
    assert "custom_api_users" in names          # 启用后下一轮即可装载
    assert "custom_dir_probe" not in names      # 草稿不装载


def test_register_rejects_bad_spec(tmp_path, monkeypatch):
    monkeypatch.setenv("RANGERS_HOME", str(tmp_path / "home"))
    ws = _ws(tmp_path)
    register = make_forge_tools(ws)[0]

    bad_id = register.invoke({"id": "Bad Id", "name": "x", "description": "x"})
    assert bad_id["ok"] is False and "id" in bad_id["error"]

    no_url = register.invoke({"id": "bad-http", "name": "x", "description": "x",
                              "tool_type": "http", "url": ""})
    assert no_url["ok"] is False
