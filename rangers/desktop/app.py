"""pywebview 桌面窗口: 后台线程起 FastAPI, 前端加载 http://127.0.0.1:<port>。

Windows 上用 Edge WebView2 渲染, 现代浏览器能力齐全 (SSE/flex/grid)。
"""
from __future__ import annotations

import threading
import socket
from pathlib import Path

ICON_PATH = Path(__file__).parent / "ui" / "favicon.ico"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def launch(title: str = "Rangers", width: int = 1440, height: int = 900) -> None:
    import uvicorn

    from rangers.core.frozen import ensure_std_streams

    # 双击窗口程序时 sys.stdout/stderr 是 None, 很多库 (uvicorn 日志 / rich / 我们的 print)
    # 一碰就炸 —— 这里先给它们一个真实落点 (已有流则原样不动)。uvicorn 另见下面的 log_config=None
    stream_kind = ensure_std_streams()

    from rangers.desktop.server import create_desktop_app

    app = create_desktop_app()
    port = _free_port()
    # 窗口程序没有 stdout (sys.stdout=None), uvicorn 默认日志格式化器会访问
    # sys.stdout.isatty() 而崩溃 —— 桌面进程不需要它打日志, 直接禁用
    config = uvicorn.Config(
        app, host="127.0.0.1", port=port, log_level="warning", log_config=None)
    server = uvicorn.Server(config)
    threading.Thread(target=server.run, daemon=True).start()
    if stream_kind != "stdio":
        try:
            print(f"[Rangers] 启动中 (输出落点: {stream_kind}) http://127.0.0.1:{port}/",
                  flush=True)
        except Exception:
            pass

    import webview

    icon = str(ICON_PATH) if ICON_PATH.is_file() else None
    window = webview.create_window(
        title, f"http://127.0.0.1:{port}/",
        width=width, height=height, min_size=(1080, 700),
        text_select=True,
    )
    # 注册给 /api/dialog/directory: 桌面模式用窗口自带系统文件夹对话框 (有 owner)
    from rangers.desktop import native

    native.register_window(window)
    webview.start(icon=icon)
    server.should_exit = True
    # 干净回收浏览器内核/驱动, 避免进程退出瞬间 playwright 子进程被杀产生 EPIPE 噪音
    try:
        from rangers.tools.browser_live import BROWSER
        BROWSER.stop_all()
    except Exception:
        pass
