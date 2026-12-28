"""打包 (PyInstaller) 运行时的路径与环境引导 —— 让「包内一切都用相对路径」。

打包后的目录布局 (exe 目录 = 一切相对路径的基准, 默认装在 `%LOCALAPPDATA%\\Rangers`,
不需要管理员权限, 目录可写):

    Rangers.exe            ← 双击启动界面; 带参数时当 CLI 用
    _internal/             ← Python 运行时 + 依赖 + rangers 包 + playwright 驱动(node.exe)
    browsers/              ← 内置 chromium (真窗口走查 + 无头都由它提供)
    references/  data/     ← 智能体知识库 / 指纹规则 (只读资源)
    rangers.toml           ← 配置 (打包时预置数据源 cookie, 模型 key 留空由界面填)
    rangers-home/          ← 用户级状态 (项目 registry / 模型 key), 等价源码模式的 ~/.rangers
    projects/  workspace/  ← 默认项目目录 / CLI 工作区
    logs/

源码运行时本模块全部为空操作 (一切照旧: 仓库根 + `~/.rangers`)。
"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path


def is_frozen() -> bool:
    """是否跑在 PyInstaller 打好的包里。"""
    return bool(getattr(sys, "frozen", False))


def app_dir() -> Path:
    """相对路径基准: 打包后 = exe 所在目录; 源码运行 = 仓库根。"""
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[2]


def bundle_dir() -> Path:
    """随包资源目录: 打包后 = PyInstaller 的 `_internal`; 源码运行 = 仓库根。"""
    if is_frozen():
        return Path(getattr(sys, "_MEIPASS", app_dir()))
    return app_dir()


def browsers_dir() -> Path:
    """内置浏览器内核目录 (打包时把 chromium 拷到这里)。"""
    return app_dir() / "browsers"


def logs_dir() -> Path:
    return app_dir() / "logs"


def bundled_browser_available() -> bool:
    """包内是否真的带了浏览器内核 (browsers/chromium-* 存在)。"""
    root = browsers_dir()
    if not root.is_dir():
        return False
    return any(p.name.startswith("chromium-") for p in root.iterdir() if p.is_dir())


def resources_root() -> Path:
    """只读资源根 (`references/` 等)。

    打包时优先用 exe 旁边的目录 (用户想自己加资料直接往里放), 没有就落在包内 `_internal`。
    """
    if is_frozen():
        beside = app_dir() / "references"
        return app_dir() if beside.is_dir() else bundle_dir()
    return app_dir()


def references_dir() -> Path:
    """智能体知识库目录 (`references/knowledge|methodology|...`)。"""
    return resources_root() / "references"


def user_knowledge_dir() -> Path:
    """用户自备知识目录 (不进代码仓库): `~/.rangers/knowledge` 或 $RANGERS_KNOWLEDGE_DIR。

    开源版只带方法论; 具体 payload / 指纹 / 绕过技巧放这里, 由用户自己安装。
    读取时优先查它, 再回落到内置 references/。
    """
    import os

    override = os.environ.get("RANGERS_KNOWLEDGE_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    from rangers.core.paths import rangers_home

    return rangers_home() / "knowledge"


class NullStream:
    """兜底输出流: 什么都不写, 但接口齐全 (isatty/write/flush/fileno)。"""

    encoding = "utf-8"
    errors = "replace"

    def write(self, text) -> int:
        return len(text or "")

    def flush(self) -> None:
        return None

    def isatty(self) -> bool:
        return False

    def writable(self) -> bool:
        return True

    def readable(self) -> bool:
        return False

    def seekable(self) -> bool:
        return False

    def reconfigure(self, **kwargs) -> None:
        return None

    def fileno(self) -> int:
        raise OSError("no fileno")


_KEEP_STREAMS: list = []


def _attach_parent_console() -> bool:
    """窗口程序借用调用它的控制台 (ATTACH_PARENT_PROCESS)。"""
    try:
        import ctypes

        if not ctypes.windll.kernel32.AttachConsole(-1):
            return False
        out = open("CONOUT$", "w", encoding="utf-8", buffering=1)
    except Exception:
        return False
    _KEEP_STREAMS.append(out)
    if sys.stdout is None:
        sys.stdout = out
    if sys.stderr is None:
        sys.stderr = out
    return sys.stdout is not None and sys.stderr is not None


def ensure_std_streams() -> str:
    """保证 `sys.stdout` / `sys.stderr` 不是 None —— 打包后的**启动第一件事**。

    窗口程序 (PyInstaller console=False) 被双击时 Windows 不给控制台, PyInstaller 会把
    这两个流置为 None (它的设计行为), 但很多库扛不住: uvicorn 的日志配置里有
    `sys.stdout.isatty()` → `AttributeError: 'NoneType' object has no attribute 'isatty'`,
    界面直接起不来 (用户双击实测报的就是这个)。

    落点优先级: 已有流 → 原样不动; 有父控制台 (从 cmd/pwsh 里跑) → 借用;
    否则写 `<程序目录>/logs/gui.log` (启动日志顺便留档); 开不了文件才用黑洞对象。
    """
    if sys.stdout is not None and sys.stderr is not None:
        return "stdio"
    if os.name == "nt" and _attach_parent_console():
        _breadcrumb("启动: 已借用父控制台的输出")
        return "console"
    handle = None
    try:
        logs = logs_dir()
        logs.mkdir(parents=True, exist_ok=True)
        handle = open(logs / "gui.log", "a", encoding="utf-8", buffering=1)
        _KEEP_STREAMS.append(handle)               # 别让 GC 关掉它
    except Exception:
        handle = None
    kind = "log"
    if handle is None:
        handle = NullStream()
        kind = "null"
    if sys.stdout is None:
        sys.stdout = handle
    if sys.stderr is None:
        sys.stderr = handle
    _breadcrumb(f"启动: 输出落点 {kind} (无控制台)")
    return kind


def _breadcrumb(line: str) -> None:
    """把"这次启动走了哪条路"追加到 logs/gui.log —— 出问题时有据可查 (失败不影响启动)。"""
    try:
        logs = logs_dir()
        logs.mkdir(parents=True, exist_ok=True)
        with open(logs / "gui.log", "a", encoding="utf-8") as fh:
            fh.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {line}\n")
    except Exception:
        pass


def ensure_runtime_env() -> dict:
    """打包模式下把用户状态与浏览器内核指向 exe 目录, 并建好可写目录。

    幂等: 已经设过的环境变量不覆盖 (用户想指到别处仍可自己设)。
    返回一份"当前生效的路径", 供启动日志与自检打印。
    """
    base = app_dir()
    info = {
        "frozen": is_frozen(),
        "app_dir": str(base),
        "bundle_dir": str(bundle_dir()),
        "rangers_home": str(os.environ.get("RANGERS_HOME") or (base / "rangers-home")
                            if is_frozen() else (os.environ.get("RANGERS_HOME")
                                                 or (Path.home() / ".rangers"))),
    }
    if not is_frozen():
        return info

    os.environ.setdefault("RANGERS_HOME", str(base / "rangers-home"))
    browsers = browsers_dir()
    if bundled_browser_available():
        # 内置内核存在 → 指向 exe 旁的 browsers/
        os.environ.setdefault("PLAYWRIGHT_BROWSERS_PATH", str(browsers))
    else:
        # 单文件 exe 不带内核: playwright 在 frozen 下会默认找包内 `.local-browsers`
        # (永远不存在)。这里显式指向系统缓存, 让装过 playwright 的机器直接复用。
        system = Path(os.environ.get("LOCALAPPDATA") or str(Path.home())) / "ms-playwright"
        if system.is_dir():
            os.environ.setdefault("PLAYWRIGHT_BROWSERS_PATH", str(system))
    for name in ("rangers-home", "projects", "workspace", "logs"):
        try:
            (base / name).mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
    info["rangers_home"] = os.environ.get("RANGERS_HOME", "")
    info["playwright_browsers_path"] = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "")
    return info
