"""本机命令行: 能跑, 但受权限与危险命令两道闸约束。"""
from __future__ import annotations

import json
import sys
import time

import pytest

from rangers.core.state import StateRepo
from rangers.tools import shell, script_run


@pytest.fixture()
def ws(tmp_path):
    path = tmp_path / "ws"
    path.mkdir()
    return path


@pytest.fixture()
def repo(ws):
    value = StateRepo(ws / "pentest-state.sqlite")
    value.create_run("http://target.test/")
    yield value
    value.close()


def test_runs_command_and_captures_output(ws):
    out = shell.run_shell(ws, "echo hello-rangers")
    assert out["ok"] is True and out["code"] == 0
    assert "hello-rangers" in out["stdout"]


def test_dangerous_command_is_refused(ws):
    out = shell.run_shell(ws, "rm -rf /")
    assert out["ok"] is False and "危险操作" in out["error"]


def test_timeout_kills_process(ws):
    slow = "ping -n 8 127.0.0.1 >nul" if sys.platform == "win32" else "sleep 8"
    started = time.monotonic()
    out = shell.run_shell(ws, slow, timeout=5)
    assert time.monotonic() - started < 8      # 到点强杀, 不会一直挂着
    assert out["ok"] is False and "timeout" in (out.get("error") or "")


def test_tool_requires_full_permission_then_runs(ws, repo):
    from rangers.agent_chat.tools import make_tools

    tools = {t.name: t for t in make_tools(repo, ws, _config())}
    assert "shell_run" in tools

    script_run.set_permission(ws, "normal")
    pending = json.loads(tools["shell_run"].invoke({"command": "echo hi"}))
    assert pending["status"] == "awaiting_approval"
    assert script_run.get_pending(ws, pending["approval_id"])["kind"] == "shell"

    script_run.set_permission(ws, "full")
    out = json.loads(tools["shell_run"].invoke({"command": "echo hi-full"}))
    assert out["ok"] is True and "hi-full" in out["stdout"]


def _config():
    from rangers.config import RangersConfig
    return RangersConfig()
