"""焦点模式: 有事就打一处, 但要有假设、有预算、有结论。"""
from __future__ import annotations

import json
import time

import pytest

from rangers.agent_chat.workflow import make_workflow_tools
from rangers.config import RangersConfig
from rangers.core import focus
from tests.test_chat_workflow import flow_env  # noqa: F401  (fixture)


@pytest.fixture()
def ws(tmp_path):
    path = tmp_path / "ws"
    path.mkdir()
    return path


def test_start_requires_hypothesis(ws):
    with pytest.raises(ValueError):
        focus.start(ws, "   ")


def test_start_and_prompt(ws):
    data = focus.start(ws, "roleId 能列举他人菜单吗", target="http://t/api/nav", minutes=15)
    assert data["minutes"] == 15
    block = focus.prompt_block(ws)
    assert "roleId 能列举他人菜单吗" in block and "焦点模式" in block
    assert focus.load(ws) is not None


def test_budget_is_clamped(ws):
    assert focus.start(ws, "x", minutes=999)["minutes"] == focus.MAX_MINUTES
    assert focus.start(ws, "x", minutes=1)["minutes"] == 5


def test_expired_focus_is_gone(ws):
    focus.start(ws, "过期测试", minutes=5)
    path = focus.path_of(ws)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["expires_at"] = time.time() - 1
    path.write_text(json.dumps(data), encoding="utf-8")
    assert focus.load(ws) is None
    assert not path.exists()          # 过期即清理, 不留半开状态


def test_end_requires_recorded_summary(ws):
    focus.start(ws, "假设 A")
    out = focus.end(ws, "证伪: 403, 无越权")
    assert out["summary"].startswith("证伪")
    assert focus.load(ws) is None


def test_task_next_is_blocked_while_focus_active(flow_env):
    import json as _json

    _, repo, ws, _ = flow_env
    tools = {t.name: t for t in make_workflow_tools(repo, ws, RangersConfig())}

    focus.start(ws, "先把这个越权点打穿", minutes=10)
    out = _json.loads(tools["task_next"].invoke({}))
    assert out["focused"] is True
    assert "focus_end" in out["hint"]

    focus.end(ws, "证伪")
    out2 = _json.loads(tools["task_next"].invoke({}))
    assert out2.get("focused") is None and out2.get("task_id")
