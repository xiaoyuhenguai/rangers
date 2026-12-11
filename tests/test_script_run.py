"""脚本起草-放行执行 (方案 B): 路径限定、审批流、全量留档。"""
from __future__ import annotations

import json

import pytest

from rangers.tools import script_run as sr


def _ws(tmp_path):
    ws = tmp_path / "ws"
    (ws / "tmp" / "scripts").mkdir(parents=True, exist_ok=True)
    return ws


def test_permission_default_and_roundtrip(tmp_path):
    ws = _ws(tmp_path)
    assert sr.get_permission(ws) == "normal"
    assert sr.set_permission(ws, "full") is None
    assert sr.get_permission(ws) == "full"
    with pytest.raises(ValueError):
        sr.set_permission(ws, "root")
    # 非法文件内容 → 回落 normal
    sr.permission_path(ws).write_text("{broken", encoding="utf-8")
    assert sr.get_permission(ws) == "normal"


def test_script_path_confined_to_workspace_tmp(tmp_path):
    ws = _ws(tmp_path)
    sid, path = sr.write_script(ws, "print(1)", "a1")
    assert path.is_relative_to(ws.resolve())
    assert "tmp" in str(path) and "scripts" in str(path)
    with pytest.raises(ValueError, match="非法的脚本标识"):
        sr.write_script(ws, "x", "../../evil")
    with pytest.raises(ValueError):
        sr._safe_path(ws, "../../evil")


def test_pending_created_not_executed_then_approved_run(tmp_path):
    ws = _ws(tmp_path)
    pend = sr.create_pending(ws, "import json\nprint(json.dumps({'ok': 1}))",
                             "self-check", "unit test")
    # 起草阶段不执行: 无 result 文件
    assert not (sr.scripts_dir(ws) / (pend["script_id"] + ".result.json")).exists()
    listed = sr.list_pending(ws)
    assert [p["id"] for p in listed] == [pend["id"]]
    assert sr.get_pending(ws, pend["id"])["status"] == "pending"

    # 批准后经 is_id 执行 (固定已存盘的脚本文件)
    result = sr.run_script(ws, pend["script_id"], is_id=True)
    assert result["ok"] is True and result["code"] == 0
    assert json.loads(result["stdout"]) == {"ok": 1}
    sr.update_pending(ws, pend["id"], "executed")
    assert sr.list_pending(ws) == []  # 处理完不再出现

    # 结果留档在受控目录
    result_file = sr.scripts_dir(ws) / (pend["script_id"] + ".result.json")
    assert result_file.exists()


def test_script_timeout_kills_and_errors_recorded(tmp_path):
    ws = _ws(tmp_path)
    pend = sr.create_pending(ws, "import time\ntime.sleep(60)", "hang", "test")
    result = sr.run_script(ws, pend["script_id"], is_id=True, timeout=2)
    assert result["ok"] is False
    assert "timeout" in result["error"]
    assert result["code"] != 0


def test_script_stdout_cap_and_stderr(tmp_path):
    ws = _ws(tmp_path)
    code = "import sys\nprint('A' * 200_000)\nprint('boom', file=sys.stderr)"
    result = sr.run_script(ws, code)
    assert len(result["stdout"]) <= sr.OUTPUT_CAP
    assert result["stderr"].startswith("boom")
    assert result["ok"] is True


def test_reject_pending_keeps_audit_trail(tmp_path):
    ws = _ws(tmp_path)
    pend = sr.create_pending(ws, "print(1)", "t", "r")
    sr.update_pending(ws, pend["id"], "rejected", note="不需要")
    assert sr.list_pending(ws) == []
    data = json.loads((sr.scripts_dir(ws) / f"pending-{pend['id']}.json").read_text(encoding="utf-8"))
    assert data["status"] == "rejected" and data["note"] == "不需要"


def test_failure_puts_last_stderr_line_into_error(tmp_path):
    """执行失败必须给原因 —— 以前 error=None, 只剩一整段 stderr, agent 不知道怎么改。"""
    ws = _ws(tmp_path)
    result = sr.run_script(ws, "raise ValueError('boom-marker')")
    assert result["ok"] is False and result["code"] != 0
    assert "ValueError: boom-marker" in result["error"]


def test_failure_without_stderr_reports_exit_code(tmp_path):
    ws = _ws(tmp_path)
    result = sr.run_script(ws, "import sys\nsys.exit(3)")
    assert result["ok"] is False
    assert result["error"] == "exit code 3"


def test_failure_reason_skips_decorative_caret_lines():
    stderr = 'Traceback (most recent call last):\n  File "x.py", line 1\n    foo()\n    ^^^^^\nValueError: boom\n'
    assert sr._failure_reason(stderr, 1) == "ValueError: boom"
    assert sr._failure_reason("", 2) == "exit code 2"
    assert sr._failure_reason("   \n", None) == "脚本执行失败"


def test_batch_failure_carries_error(tmp_path):
    ws = _ws(tmp_path)
    out = sr.run_batch(ws, "raise RuntimeError('batch-boom')")
    assert out["ok"] is False and "RuntimeError: batch-boom" in out["error"]
