"""run_script 批量模式: 只有 emit() 的内容回上下文, 中间结果落盘, 请求受范围约束。"""
from __future__ import annotations

from pathlib import Path

from rangers.tools.script_run import run_batch


def test_batch_returns_only_emitted_summary(tmp_path):
    code = (
        'print("noise " * 500)\n'
        'emit("扫描 3 个端点")\n'
        'save("dump.txt", "x" * 20000)\n'
        'emit("命中 1 个")\n'
    )
    res = run_batch(tmp_path, code, scope_hosts=[], timeout=30)
    assert res["ok"] is True
    assert "扫描 3 个端点" in res["summary"] and "命中 1 个" in res["summary"]
    assert "noise" not in res["summary"]          # 普通 stdout 不回上下文
    assert res["stdout_chars"] < 5000             # 只统计, 不回传
    assert res["artifacts"] and Path(res["artifacts"][0]).exists()


def test_batch_blocks_out_of_scope_host(tmp_path):
    code = (
        'try:\n'
        '    http("GET", "https://evil.example.net/")\n'
        'except RuntimeError as exc:\n'
        '    emit("blocked:", exc)\n'
    )
    res = run_batch(tmp_path, code, scope_hosts=["target.test"], timeout=30)
    assert res["ok"] is True
    assert "out of scope" in res["summary"]
