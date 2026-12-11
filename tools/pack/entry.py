"""PyInstaller 打包入口 —— 一个 exe 兼顾三种用法。

    Rangers.exe                     → 启动桌面界面 (默认)
    Rangers.exe recon run example.com → 当 CLI 用 (借用父控制台的输出)
    Rangers.exe --selftest          → 安装包自检 (不弹窗口)
    Rangers.exe --run-script a.py   → 当"python 解释器"用 (给工作区脚本执行调用)

打包后所有相对路径都以 exe 所在目录为基准 (见 `rangers.core.frozen`):
工作区/项目/浏览器内核/用户状态都在 exe 旁边, 整个目录拷走即可。
"""
from __future__ import annotations

import os
import sys
from pathlib import Path


def _attach_console() -> bool:
    """窗口程序 (console=False) 也能把输出打到调用它的控制台。

    双击运行时没有父控制台 → 返回 False, 由调用方落到日志文件。
    """
    if os.name != "nt":
        return sys.stdout is not None and sys.stdout.isatty()
    try:
        import ctypes

        if not ctypes.windll.kernel32.AttachConsole(-1):     # ATTACH_PARENT_PROCESS
            return False
    except Exception:
        return False
    try:
        sys.stdout = open("CONOUT$", "w", encoding="utf-8", buffering=1)
        sys.stderr = open("CONOUT$", "w", encoding="utf-8", buffering=1)
        return True
    except OSError:
        return False


def _ensure_streams() -> str:
    """启动第一件事: 保证 sys.stdout / sys.stderr 不是 None (窗口程序双击时是 None)。

    真正的实现放在 `rangers.core.frozen.ensure_std_streams()` —— 界面入口
    (`rangers.desktop.app.launch`) 也会调一次, 这样别的启动方式也踩不到这个坑。
    """
    from rangers.core.frozen import ensure_std_streams

    return ensure_std_streams()


def _configure_utf8() -> None:
    """输出统一 UTF-8 (打包版在中文 Windows 默认 GBK, 打印中文/替换符会直接抛异常)。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def _run_script(args: list[str]) -> int:
    """`Rangers.exe --run-script <脚本> [参数...]`: 以 __main__ 运行该脚本。

    安装包没有独立 python.exe, 工作区脚本执行/复现脚本靠这个模式跑;
    包内依赖 (httpx 等) 对脚本同样可用。
    """
    import runpy

    # 上层 (rangers.tools.script_run) 按 UTF-8 读子进程输出 → 这里统一成 UTF-8,
    # 否则打包版在中文 Windows 上默认 GBK, 脚本里的中文输出会变成乱码
    _configure_utf8()

    if len(args) < 2:
        print("用法: Rangers.exe --run-script <script.py> [args...]")
        return 2
    target = Path(args[1])
    if not target.is_file():
        print(f"脚本不存在: {target}")
        return 2
    sys.argv = [str(target), *args[2:]]
    sys.path.insert(0, str(target.parent))
    runpy.run_path(str(target), run_name="__main__")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)

    from rangers.core.frozen import ensure_runtime_env

    # 顺序很重要: 先补好 stdout/stderr (双击运行时是 None), 再谈编码与其它初始化
    _ensure_streams()
    info = ensure_runtime_env()
    _configure_utf8()

    if args and args[0] == "--run-script":
        # 脚本模式: 输出直接进 stdout, 由上层捕获, 不做任何重定向
        try:
            return _run_script(args)
        except SystemExit as exc:
            return int(exc.code or 0)
        except Exception:                        # noqa: BLE001 - 脚本异常照实打印
            import traceback

            traceback.print_exc()
            return 1

    if args and args[0] == "--selftest":
        from rangers.desktop.selftest import main as selftest_main

        return selftest_main(args[1:])

    if args and args[0] in ("--version", "-V"):
        from rangers import __version__ as version  # type: ignore[attr-defined]

        print(f"Rangers {version}")
        return 0

    if args and args[0] in ("--where", "--paths"):
        import json as _json

        print(_json.dumps(info, ensure_ascii=False, indent=2))
        return 0

    if args:
        # 其余参数交给 CLI (typer): rangers recon run example.com / rangers ui ...
        from rangers.cli import app as cli_app

        try:
            cli_app()
        except SystemExit as exc:
            return int(exc.code or 0)
        return 0

    return _launch_gui()


def _report_startup_failure(exc: BaseException) -> str:
    """界面启动失败: 写 logs/startup.log + 弹一个能看见的错误框 (窗口程序没有控制台)。"""
    import traceback

    from rangers.core.frozen import logs_dir

    detail = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    path = logs_dir() / "startup.log"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(detail, encoding="utf-8")
    except OSError:
        pass
    try:
        print(detail)
    except Exception:
        pass
    try:
        import ctypes

        ctypes.windll.user32.MessageBoxW(
            None,
            f"Rangers 启动失败: {type(exc).__name__}: {exc}\n\n详细日志: {path}",
            "Rangers 启动失败", 0x10)
    except Exception:
        pass
    return str(path)


def _launch_gui() -> int:
    """启动桌面界面; 失败必须留痕 (否则窗口一闪而过, 用户和我们都查不到原因)。"""
    try:
        from rangers.desktop.app import launch

        launch()
    except Exception as exc:                      # noqa: BLE001 - 启动期任何异常都要报出来
        _report_startup_failure(exc)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
