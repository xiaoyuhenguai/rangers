"""本机命令行执行 (Agent 用)。

和 `run_script` 是同一套纪律: 受权限开关约束、超时强杀、输出截断、全量留档。
区别是这里跑的是**任意命令** (nmap / ffuf / sqlmap / 系统工具), 不是 Python 脚本。

安全边界:
- 默认 cwd = 当前工作区; 允许显式指定 cwd (真实工具链常在别处), 但会记进事件;
- 危险命令 (磁盘/引导/关机/删根) 直接拒, 不做"猜意图";
- 普通权限下不执行, 只生成待批卡片 (用户在界面点批准才跑)。
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

DEFAULT_TIMEOUT = 120
OUTPUT_CAP = 20000

def blocked_reason(command: str) -> str:
    """命中拦截规则时返回一句人话 (规则名 + 理由), 否则空串。

    规则表在 `core/command_rules.py` (设置页可增删启停); 这里只做适配,
    不再维护第二份黑名单 —— 两处规则早晚会漂移。
    """
    from rangers.core import command_rules
    verdict = command_rules.check(command)
    if verdict["allowed"]:
        return ""
    rule = verdict["rule"]
    note = f" — {rule['note']}" if rule.get("note") else ""
    return f"命令被拦截 (危险操作): {rule['name']}{note}"


def _shell_cmd(command: str) -> list[str]:
    if os.name == "nt":
        return ["cmd.exe", "/c", command]
    return ["/bin/sh", "-c", command]


def run_shell(ws, command: str, *, timeout: int = DEFAULT_TIMEOUT,
              cwd: str | None = None) -> dict:
    """执行一条命令; 返回 {ok, code, stdout, stderr, duration_ms, cwd}。"""
    command = str(command or "").strip()
    if not command:
        return {"ok": False, "error": "命令为空", "code": None, "stdout": "", "stderr": ""}
    reason = blocked_reason(command)
    if reason:
        from rangers.core import command_rules
        verdict = command_rules.check(command)
        return {"ok": False, "error": reason, "code": None, "stdout": "", "stderr": "",
                "blocked_by": verdict.get("rule")}
    from rangers.core.runtime import ACTIVE_CANCEL, check_cancelled

    check_cancelled()
    cancel = ACTIVE_CANCEL.get()
    workdir = Path(cwd).expanduser().resolve() if cwd else Path(ws).resolve()
    if not workdir.is_dir():
        return {"ok": False, "error": f"目录不存在: {workdir}", "code": None,
                "stdout": "", "stderr": ""}
    env = dict(os.environ)
    env.setdefault("PYTHONIOENCODING", "utf-8")
    started = time.monotonic()
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    try:
        proc = subprocess.Popen(
            _shell_cmd(command), cwd=str(workdir), env=env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            encoding="utf-8", errors="replace",
            creationflags=flags, start_new_session=os.name != "nt")
    except OSError as exc:
        return {"ok": False, "error": str(exc), "code": None, "stdout": "",
                "stderr": "", "duration_ms": 0, "cwd": str(workdir)}

    deadline = time.monotonic() + max(5, int(timeout))
    while True:
        try:
            stdout, stderr = proc.communicate(timeout=0.2)
            break
        except subprocess.TimeoutExpired:
            if time.monotonic() < deadline and not (cancel and cancel.is_set()):
                continue
            if os.name == "nt":
                subprocess.run(["taskkill.exe", "/PID", str(proc.pid), "/T", "/F"],
                               capture_output=True,
                               creationflags=subprocess.CREATE_NO_WINDOW)
            else:
                import signal
                os.killpg(proc.pid, signal.SIGKILL)
            stdout, stderr = proc.communicate()
            return {"ok": False,
                    "error": ("cancelled" if cancel and cancel.is_set()
                              else f"timeout after {timeout}s"),
                    "code": proc.returncode,
                    "stdout": (stdout or "")[:OUTPUT_CAP],
                    "stderr": (stderr or "")[:OUTPUT_CAP],
                    "duration_ms": int((time.monotonic() - started) * 1000),
                    "cwd": str(workdir)}
    return {"ok": proc.returncode == 0, "code": proc.returncode,
            "stdout": (stdout or "")[:OUTPUT_CAP],
            "stderr": (stderr or "")[:OUTPUT_CAP],
            "duration_ms": int((time.monotonic() - started) * 1000),
            "cwd": str(workdir)}
