from __future__ import annotations

import shlex
import shutil
import subprocess
import os
import time
from pathlib import Path

OUTPUT_CAP = 4_000_000


class ToolError(Exception):
    """外部工具未配置或执行失败。"""


class ApprovalRequired(ToolError):
    """风险审批缺失 — 先 rangers approvals grant。"""


def split_command(cmd: str) -> list[str]:
    """Windows 友好的命令切分: 引号包裹的带空格路径保留为单个 argv。

    `python`/`python3` 一律换成当前解释器 —— 否则外部工具会跑到系统 Python
    (没装依赖) 上, 报 "No module named ..." 却让人以为是工具没配。
    """
    import sys

    parts = shlex.split(cmd, posix=False)
    parts = [p[1:-1] if len(p) >= 2 and p[0] == p[-1] == '"' else p for p in parts]
    if parts and parts[0].lower() in ("python", "python3", "python.exe"):
        parts[0] = sys.executable
    # 脚本参数若是相对路径 (如 tools/dirsearch/dirsearch.py), 按仓库根解析 ——
    # 进程 cwd 不一定是仓库根 (桌面端可从任意目录启动), 相对路径会找不到文件。
    root = Path(__file__).resolve().parents[3]
    for index in range(1, len(parts)):
        arg = parts[index]
        if arg.startswith("-") or Path(arg).is_absolute():
            continue
        if not Path(arg).exists() and (root / arg).exists():
            parts[index] = str((root / arg).resolve())
    return parts


def check_tool(cmd: str | None) -> bool:
    if not cmd:
        return False
    exe = split_command(cmd)[0]
    return bool(shutil.which(exe))


def run_tool(cmd: str, args: list[str], *, timeout: int = 300,
             cap: int = OUTPUT_CAP) -> dict:
    """subprocess 包装统一约定: 超时强杀、输出截断、结构化返回。"""
    argv = split_command(cmd) + list(args)
    from rangers.core.runtime import ACTIVE_CANCEL, check_cancelled
    check_cancelled()
    cancel = ACTIVE_CANCEL.get()
    try:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, encoding="utf-8", errors="replace",
                                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
                                start_new_session=os.name != "nt")
    except OSError as exc:
        return {"ok": False, "error": str(exc), "code": None, "stdout": "", "stderr": ""}
    deadline = time.monotonic() + timeout
    while True:
        try:
            stdout, stderr = proc.communicate(timeout=0.2)
            break
        except subprocess.TimeoutExpired:
            if time.monotonic() < deadline and not (cancel and cancel.is_set()):
                continue
            if os.name == "nt":
                subprocess.run(["taskkill.exe", "/PID", str(proc.pid), "/T", "/F"], capture_output=True,
                               creationflags=subprocess.CREATE_NO_WINDOW)
            else:
                import signal
                os.killpg(proc.pid, signal.SIGKILL)
            stdout, stderr = proc.communicate()
            return {"ok": False, "error": "cancelled" if cancel and cancel.is_set() else f"timeout after {timeout}s",
                    "code": proc.returncode, "stdout": stdout[:cap], "stderr": stderr[:8000]}
    return {
        "ok": proc.returncode == 0,
        "code": proc.returncode,
        "stdout": (stdout or "")[:cap],
        "stderr": (stderr or "")[:8000],
    }
