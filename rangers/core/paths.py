"""项目内路径基准 —— 所有运行时目录都以「项目根」解析, 不写死本机绝对路径。

规则 (给别人拿到仓库/安装包就能直接跑):
- 项目根 = 仓库根 (源码运行) 或 **exe 所在目录** (打包运行, 见 `core/frozen.py`);
- 配置里的路径可以是相对路径 (相对项目根) 或绝对路径 (想放别的盘就写绝对);
- `[paths]` 段可覆盖 workspace / projects / data 三个落点, 留空即用项目根下的默认值;
- 环境变量 `RANGERS_HOME` 可整体挪走用户级状态 (registry / provider key):
  源码模式默认 `~/.rangers`, 打包模式默认 `<exe 目录>/rangers-home`。
"""
from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import urlparse

from rangers.core.frozen import app_dir, bundle_dir, ensure_runtime_env

DB_NAME = "pentest-state.sqlite"

# 项目根下的默认落点 (相对路径)
DEFAULT_WORKSPACE_DIR = "workspace"
DEFAULT_PROJECTS_DIR = "projects"
DEFAULT_DATA_DIR = "data"

# 打包运行时: 把 RANGERS_HOME / 浏览器内核路径指到 exe 目录 (源码运行时是空操作)
ensure_runtime_env()


def project_root() -> Path:
    """仓库根 (源码运行) 或 exe 目录 (打包运行) —— 所有相对路径的基准。"""
    return app_dir()


def rangers_home() -> Path:
    """用户级状态目录 (桌面 registry / provider key); 默认 ~/.rangers, 可用 RANGERS_HOME 覆盖。"""
    override = os.environ.get("RANGERS_HOME", "").strip()
    return Path(override).expanduser() if override else Path.home() / ".rangers"


def resolve_project_path(value: str | Path | None, default: str) -> Path:
    """配置值 → 绝对路径。

    空值 → `<项目根>/<default>`; 相对路径 → 相对项目根; `~` 展开; 绝对路径原样。
    """
    raw = str(value).strip() if value is not None else ""
    if not raw:
        return project_root() / default
    path = Path(raw).expanduser()
    return path if path.is_absolute() else project_root() / path


def _cfg_path(name: str) -> str:
    """读 `[paths] <name>`; 配置不可用时返回空串 (回落到项目根默认值)。"""
    try:
        from rangers.config import load_config

        return getattr(load_config().paths, name, "") or ""
    except Exception:
        return ""


def workspace_root() -> Path:
    """workspace 根: `[paths] workspace` 优先, 否则 `<项目根>/workspace` (与启动 CWD 无关)。"""
    return resolve_project_path(_cfg_path("workspace"), DEFAULT_WORKSPACE_DIR)


def projects_root() -> Path:
    """桌面默认项目目录: `[paths] projects` 优先, 否则 `<项目根>/projects`。"""
    return resolve_project_path(_cfg_path("projects"), DEFAULT_PROJECTS_DIR)


def data_root() -> Path:
    """数据目录 (指纹规则/缓存): `[paths] data` 优先, 否则 `<项目根>/data`。

    单文件 exe 模式下数据被内嵌在包里, exe 旁边没有 data/ 时回落到包内副本;
    用户自己在 exe 旁放一份 data/ 仍然优先 (方便替换规则)。
    """
    configured = _cfg_path("data")
    if configured:
        return resolve_project_path(configured, DEFAULT_DATA_DIR)
    beside = project_root() / DEFAULT_DATA_DIR
    if beside.is_dir():
        return beside
    bundled = bundle_dir() / DEFAULT_DATA_DIR
    return bundled if bundled.is_dir() else beside


def display_path(path: Path | str) -> str:
    """给日志/UI 展示的路径: 项目根内显示相对路径 (便于跨机器阅读), 否则原样。"""
    p = Path(path)
    try:
        return p.relative_to(project_root()).as_posix()
    except ValueError:
        return str(p)


def store_path(path: Path | str) -> str:
    """写进 registry 的路径形式: 项目根内 → 相对路径 (POSIX 分隔符), 否则绝对路径。

    相对存储让「整个仓库拷给别人」后仍能解析回正确位置 (registry 本身在用户目录, 不随仓库走)。
    """
    p = Path(path)
    try:
        return p.relative_to(project_root()).as_posix()
    except ValueError:
        return str(p)


def load_stored_path(value: str) -> Path:
    """registry 路径 → 绝对路径 (兼容旧的绝对路径记录与相对路径记录)。"""
    p = Path(str(value)).expanduser()
    return p if p.is_absolute() else project_root() / p


def host_of(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def default_port(url: str) -> int:
    parsed = urlparse(url)
    return parsed.port or (443 if parsed.scheme == "https" else 80)


def create_workspace(host: str) -> Path:
    ws = workspace_root() / host
    for sub in ("evidence", "reports", "traffic"):
        (ws / sub).mkdir(parents=True, exist_ok=True)
    return ws


def find_workspace(arg: str) -> Path | None:
    candidate = Path(arg)
    if (candidate / DB_NAME).is_file():
        return candidate
    candidate = workspace_root() / arg
    if (candidate / DB_NAME).is_file():
        return candidate
    return None


def require_workspace(arg: str) -> Path:
    ws = find_workspace(arg)
    if ws is None:
        raise SystemExit(f"workspace not found: {arg} (run `rangers init <url>` first)")
    return ws
