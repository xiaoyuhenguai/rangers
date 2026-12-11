"""受控脚本起草/放行执行 (方案 B): agent 只能把脚本写到"该工作区 tmp/scripts"，
普通权限需人工批准后才执行；full access 直接执行。执行= Python3 子进程,
cwd 限定脚本目录, 超时强杀进程树, 脚本+入参+输出+退出码全留档。

安全约定:
- 所有脚本文件/审批件只落在 `ws/tmp/scripts` 下, id 用严格字符集, 杜绝路径穿越;
- agent 无审批/改权限通道 (审批仅由桌面端用户操作);
- 执行网络不设墙 (脚本可能即兴验证授权目标), 但全程留档可审计。
"""
from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path

PERMISSION_FILE = "chat-permission.json"   # 相对 ws: {"mode": "normal"|"full"}
SCRIPTS_REL = Path("tmp") / "scripts"
ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")
OUTPUT_CAP = 60_000
STDERR_CAP = 8_000
DEFAULT_TIMEOUT = 120


# ---- 权限模式 (随任务存盘, 只影响脚本放行) ----

def permission_path(ws) -> Path:
    return Path(ws) / PERMISSION_FILE


def get_permission(ws) -> str:
    try:
        mode = json.loads(permission_path(ws).read_text(encoding="utf-8")).get("mode")
        return mode if mode in ("normal", "full") else "normal"
    except (OSError, ValueError, json.JSONDecodeError):
        return "normal"


def set_permission(ws, mode: str) -> None:
    if mode not in ("normal", "full"):
        raise ValueError("mode 必须是 normal / full")
    permission_path(ws).write_text(json.dumps({"mode": mode}, ensure_ascii=False),
                                   encoding="utf-8")


# ---- 脚本目录 ----

def scripts_dir(ws, *, create: bool = False) -> Path:
    path = (Path(ws) / SCRIPTS_REL).resolve()
    if create:
        path.mkdir(parents=True, exist_ok=True)
    return path


def _safe_path(ws, filename: str) -> Path:
    """文件名必须无路径穿越且最终落在受控 scripts 目录内。"""
    if not ID_RE.match(filename) and not ID_RE.match(filename.rsplit(".", 1)[0]):
        raise ValueError(f"非法的脚本标识: {filename!r}")
    root = scripts_dir(ws, create=True)
    path = (root / filename).resolve()
    if path.parent != root or not path.is_relative_to(Path(ws)):
        raise ValueError("脚本路径越界 (只能位于工作区 tmp/scripts 下)")
    return path


def write_script(ws, code: str, script_id: str | None = None) -> tuple[str, Path]:
    """把 agent 脚本写到受控目录; 返回 (id, 文件路径)。"""
    script_id = script_id or "s-" + secrets.token_hex(6)
    scripts_dir(ws, create=True)
    path = _safe_path(ws, script_id + ".py")
    path.write_text(code, encoding="utf-8")
    return script_id, path


# ---- 审批件 (普通模式: 起草 → 待批) ----

def _pend_path(ws, pid: str) -> Path:
    return _safe_path(ws, "pending-" + pid + ".json")


def create_pending(ws, code: str, title: str, reason: str, *,
                   kind: str = "python", command: str = "") -> dict:
    """普通权限: 起草存盘并进入待批, 绝不自动执行。

    kind="shell" 时 code 字段放命令原文 (界面照常按代码块渲染), 批准后走 run_shell。
    """
    pid = secrets.token_hex(8)
    scripts_dir(ws, create=True)
    script_id, path = write_script(ws, code)
    pending = {
        "id": pid, "script_id": script_id, "title": title[:80], "reason": (reason or "")[:300],
        "status": "pending", "code": code, "script_path": str(path.relative_to(Path(ws))),
        "kind": kind, "command": command,
        "created_at": time.time(),
    }
    _pend_path(ws, pid).write_text(json.dumps(pending, ensure_ascii=False), encoding="utf-8")
    return pending


def list_pending(ws) -> list[dict]:
    out = []
    for file in scripts_dir(ws).glob("pending-*.json"):
        try:
            data = json.loads(file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if data.get("status") == "pending":
            out.append(data)
    out.sort(key=lambda p: p.get("created_at", 0))
    return out


def get_pending(ws, pid: str) -> dict | None:
    try:
        data = json.loads(_pend_path(ws, pid).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return None
    return data if data.get("status") == "pending" else None


def update_pending(ws, pid: str, status: str, note: str | None = None) -> None:
    if status not in ("approved", "rejected", "executed", "failed"):
        raise ValueError(f"非法状态: {status}")
    path = _pend_path(ws, pid)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["status"] = status
    if note is not None:
        data["note"] = note[:500]
    data["updated_at"] = time.time()
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")


# ---- 执行 (Python3, cwd=受控目录, 超时强杀, 全量留档) ----

BATCH_PRELUDE = r"""# ---- Rangers batch prelude (run_script mode=batch) ----
import os, sys, json, urllib.request, urllib.error
from urllib.parse import urlsplit

_SCOPE = [h.strip().lower() for h in os.environ.get("RANGERS_SCOPE_HOSTS", "").split(",") if h.strip()]

def emit(*parts):
    # 只把这一行带回上下文 (其余 stdout 不进模型)
    print("[[SUM]] " + " ".join(str(p) for p in parts))

def save(name, content=""):
    # 把中间结果落盘到脚本目录, 只回一行路径
    base = os.environ.get("RANGERS_SCRIPT_DIR") or "."
    path = os.path.join(base, os.path.basename(str(name)))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(str(content))
    print("[[SUM]] saved: " + path)
    return path

def http(method, url, headers=None, body=None, timeout=30):
    # 带范围校验的请求; 返回 {status, body, headers, body_len}
    host = (urlsplit(url).hostname or "").lower()
    if _SCOPE and not any(host == h or host.endswith("." + h) for h in _SCOPE):
        raise RuntimeError("out of scope: " + host)
    data = body.encode("utf-8") if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data, method=str(method).upper(),
                                 headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            text = resp.read().decode("utf-8", "replace")
            return {"status": resp.status, "body": text, "body_len": len(text),
                    "headers": dict(resp.headers)}
    except urllib.error.HTTPError as exc:
        text = exc.read().decode("utf-8", "replace")
        return {"status": exc.code, "body": text, "body_len": len(text),
                "headers": dict(exc.headers)}
# ---- end prelude ----
"""


def run_batch(ws, code: str, *, timeout: int = DEFAULT_TIMEOUT,
              scope_hosts: list[str] | None = None) -> dict:
    """批量模式: 多步操作写进一个脚本, 只有 emit() 的内容回到上下文。

    中间结果用 save() 落盘、只回路径; 请求走带范围校验的 http()。
    未调用 emit() 时回退到 stdout 尾部 800 字 (防止"什么都没说")。
    """
    env = {"RANGERS_SCOPE_HOSTS": ",".join(str(h) for h in (scope_hosts or []))}
    result = run_script(ws, code, prelude=BATCH_PRELUDE, extra_env=env, timeout=timeout)
    stdout = result.get("stdout") or ""
    lines = [ln[len("[[SUM]] "):].strip() for ln in stdout.splitlines()
             if ln.startswith("[[SUM]] ")]
    artifacts = [ln[len("saved: "):] for ln in lines if ln.startswith("saved: ")]
    summary = "\n".join(ln for ln in lines if not ln.startswith("saved: "))[:2000]
    if not summary:
        summary = stdout[-800:] if stdout else ""
    log_path = ""
    try:
        script_dir = scripts_dir(ws, create=True)
        log_path = str(script_dir / (str(result.get("code") or "batch") + ".batch.log"))
        with open(log_path, "w", encoding="utf-8") as fh:
            fh.write(stdout + "\n--- stderr ---\n" + (result.get("stderr") or ""))
    except OSError:
        log_path = ""
    return {"ok": result.get("ok"), "error": result.get("error"), "summary": summary,
            "artifacts": artifacts,
            "stdout_chars": len(stdout), "stderr": (result.get("stderr") or "")[:400],
            "log": log_path, "duration_ms": result.get("duration_ms"),
            "code": result.get("code")}


def run_script(ws, code_or_id: str, *, is_id: bool = False,
               timeout: int = DEFAULT_TIMEOUT, prelude: str = "",
               extra_env: dict | None = None) -> dict:
    """在受控目录执行 Python 脚本; 返回结构化结果并落 <id>.result.json。"""
    if is_id:
        script_id = code_or_id
        path = _safe_path(ws, script_id + ".py")
        code = path.read_text(encoding="utf-8")
    else:
        script_id, path = write_script(ws, (prelude + "\n" + code_or_id) if prelude else code_or_id)
    from rangers.core.runtime import ACTIVE_CANCEL, check_cancelled

    check_cancelled()
    cancel = ACTIVE_CANCEL.get()
    cwd = scripts_dir(ws, create=True)
    env = dict(os.environ)
    from rangers.core.frozen import is_frozen
    if is_frozen():
        # 安装包版没有独立的 python.exe: 用 exe 自身的 --run-script 模式当解释器
        # (依赖都在包内, 脚本里的 import 照常可用)
        cmd = [sys.executable, "--run-script", str(path)]
    else:
        # 让脚本能 import 项目自身 (如复用来复现 payload), 默认目录固定在工作区 tmp/scripts
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[2])
        cmd = [sys.executable, str(path)]
    env.setdefault("RANGERS_SCRIPT_DIR", str(cwd))
    if extra_env:
        env.update({str(k): str(v) for k, v in extra_env.items()})
    started = time.monotonic()
    try:
        proc = subprocess.Popen(
            cmd, cwd=str(cwd), env=env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            encoding="utf-8", errors="replace",
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            start_new_session=os.name != "nt")
    except OSError as exc:
        return _finish(ws, script_id, {"ok": False, "error": str(exc), "code": None,
                                       "stdout": "", "stderr": "", "duration_ms": 0})
    deadline = time.monotonic() + timeout
    stdout = stderr = ""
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
            reason = ("cancelled" if cancel and cancel.is_set()
                      else f"timeout after {timeout}s")
            return _finish(ws, script_id, {
                "ok": False, "error": reason, "code": proc.returncode,
                "stdout": (stdout or "")[:OUTPUT_CAP],
                "stderr": (stderr or "")[:STDERR_CAP],
                "duration_ms": int((time.monotonic() - started) * 1000)})
    ok = proc.returncode == 0
    finished = {
        "ok": ok, "code": proc.returncode,
        "stdout": (stdout or "")[:OUTPUT_CAP],
        "stderr": (stderr or "")[:STDERR_CAP],
        "duration_ms": int((time.monotonic() - started) * 1000)}
    if not ok:
        finished["error"] = _failure_reason(stderr, proc.returncode)
    return _finish(ws, script_id, finished)


def _failure_reason(stderr: str, code: int | None) -> str:
    """非零退出的原因: 取 stderr 最后一条有内容的行。

    Python traceback 的异常行在最后 (`ValueError: boom`), 这一行对模型最有用;
    以前 code!=0 时 error 是 None, 只留一整段 stderr, agent 拿到 `ok:false` 却
    不知道错在哪, 只能重试。
    """
    for line in reversed((stderr or "").splitlines()):
        text = line.strip()
        if not text:
            continue
        if set(text) <= {"^", "~", "-", "=", "*"}:   # 纯装饰行 (caret 指示符)
            continue
        return text[:300]
    return f"exit code {code}" if code not in (None, 0) else "脚本执行失败"


def _finish(ws, script_id: str, result: dict) -> dict:
    try:
        path = scripts_dir(ws, create=True) / (script_id + ".result.json")
        path.write_text(json.dumps(result, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass
    return result
