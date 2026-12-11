"""原生目录选择对话框 (桌面窗口与浏览器两种运行方式都能用)。

优先级:
1. **pywebview 窗口自带对话框** (桌面模式): 系统文件夹选择器, 有 owner 窗口, 不会跑到主窗口后面;
2. **tkinter askdirectory** (浏览器模式 `rangers ui --browser`): tkinter 对象只能在其创建线程里使用,
   所以所有调用都排到同一个常驻 worker 线程 (含 Tk root 的创建), 避免跨线程用 Tcl 解释器;
3. 都不可用 → `supported=False` + reason, 由前端降级成手工输入路径。

返回约定:
- 选中 → `PickResult(path=...)`
- 用户取消 → `path=None, cancelled=True, supported=True` (调用方据此回落到默认目录)
- 环境不支持 → `supported=False, reason=...`
"""
from __future__ import annotations

import queue
import threading
import time
from dataclasses import dataclass
from pathlib import Path

DIALOG_TIMEOUT_SECONDS = 300.0      # 用户慢慢挑目录也不算失败
_WORKER_POLL_SECONDS = 0.2


@dataclass
class PickResult:
    path: str | None = None
    cancelled: bool = False
    supported: bool = True
    mechanism: str | None = None    # pywebview / tkinter
    reason: str | None = None

    def to_dict(self) -> dict:
        return {
            "ok": bool(self.path),
            "path": self.path,
            "cancelled": self.cancelled,
            "supported": self.supported,
            "mechanism": self.mechanism,
            "reason": self.reason,
        }


_window = None
_window_lock = threading.Lock()

_tk_queue: queue.Queue = queue.Queue()
_tk_worker: threading.Thread | None = None
_tk_error: str | None = None
_tk_lock = threading.Lock()


def register_window(window) -> None:
    """桌面模式: 记下 pywebview 窗口, 供对话框 (需 owner) 使用。"""
    global _window
    with _window_lock:
        _window = window


def _current_window():
    with _window_lock:
        return _window


def capabilities() -> dict:
    """探测可用机制 (不实际弹窗), 供前端提示与测试使用。"""
    if _current_window() is not None:
        return {"supported": True, "mechanism": "pywebview", "reason": None}
    try:
        import tkinter  # noqa: F401
    except Exception as exc:                      # pragma: no cover - 环境相关
        return {"supported": False, "mechanism": None,
                "reason": f"桌面窗口与 tkinter 均不可用: {exc}"}
    return {"supported": True, "mechanism": "tkinter", "reason": None}


def pick_directory(initial: str | None = None) -> PickResult:
    """弹出系统目录选择框; 取消/不支持按上面的约定返回。"""
    start = _existing_dir(initial)
    result, _ = _pick_with_window(start)
    if result is not None:
        return result
    result, reason = _pick_with_tk(start)
    if result is not None:
        return result
    return PickResult(supported=False, reason=reason or "没有可用的目录选择对话框")


def _existing_dir(value: str | None) -> str | None:
    if not value:
        return None
    try:
        p = Path(value).expanduser()
    except Exception:
        return None
    return str(p) if p.is_dir() else None


def _pick_with_window(initial: str | None) -> tuple[PickResult | None, str | None]:
    window = _current_window()
    if window is None:
        return None, "无桌面窗口"
    try:
        import webview

        picked = window.create_file_dialog(
            webview.FOLDER_DIALOG, directory=initial or "", allow_multiple=False)
    except Exception as exc:                      # pragma: no cover - 依赖 GUI
        return None, f"窗口对话框不可用: {exc}"
    if not picked:
        return PickResult(cancelled=True, mechanism="pywebview"), None
    return PickResult(path=str(picked[0]), mechanism="pywebview"), None


def _pick_with_tk(initial: str | None) -> tuple[PickResult | None, str | None]:
    global _tk_error
    try:
        import tkinter  # noqa: F401
    except Exception as exc:
        return None, f"tkinter 不可用 ({exc})"
    with _tk_lock:
        _tk_error = None
    _start_worker()
    box: dict = {"done": threading.Event()}
    _tk_queue.put((initial, box))
    deadline = time.monotonic() + DIALOG_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        if box["done"].wait(_WORKER_POLL_SECONDS):
            break
        worker = _tk_worker
        if _tk_error:
            return None, _tk_error
        if worker is None or not worker.is_alive():
            return None, _tk_error or "tkinter 对话框线程已退出"
    else:
        return None, "目录选择超时 (未在时限内完成)"
    if not box.get("supported"):
        return None, box.get("reason") or "tkinter 对话框不可用"
    return PickResult(path=box.get("path"), cancelled=not box.get("path"),
                      mechanism="tkinter"), None


def _start_worker() -> None:
    global _tk_worker
    with _tk_lock:
        if _tk_worker is None or not _tk_worker.is_alive():
            _tk_worker = threading.Thread(target=_tk_loop, name="rangers-dir-dialog",
                                          daemon=True)
            _tk_worker.start()


def _tk_loop() -> None:
    """常驻线程: Tk root 与所有对话框调用都发生在这里。"""
    global _tk_error
    try:
        import tkinter
        from tkinter import filedialog

        root = tkinter.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
    except Exception as exc:                      # pragma: no cover - 依赖 GUI 环境
        with _tk_lock:
            _tk_error = f"tkinter 初始化失败: {exc}"
        return
    while True:
        job = _tk_queue.get()
        if job is None:
            break
        initial, box = job
        try:
            root.update()
            picked = filedialog.askdirectory(parent=root, title="选择项目目录",
                                            initialdir=initial or "", mustexist=True)
            box["path"] = picked or None
            box["supported"] = True
        except Exception as exc:                  # pragma: no cover - 依赖 GUI 环境
            box["path"] = None
            box["supported"] = False
            box["reason"] = f"tkinter 对话框失败: {exc}"
        finally:
            box["done"].set()
