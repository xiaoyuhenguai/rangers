"""打包运行时 (frozen) 的路径基准: 打包后一切相对路径都以 exe 目录为准。

这里用 monkeypatch 伪造 `sys.frozen/sys.executable` 来验证逻辑, 不需要真的构建安装包;
真机验证在 `tools/pack/build_win.py` 的 `--selftest` 里 (装完的包里跑一遍)。
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from rangers.core import frozen
from rangers.core.paths import (  # noqa: F401 - 路径函数在下面按需调用
    DB_NAME,
    data_root,
    find_workspace,
    project_root,
    rangers_home,
    resolve_project_path,
    store_path,
    workspace_root,
)


@pytest.fixture()
def fake_frozen(tmp_path, monkeypatch):
    """伪装成"打包后运行": exe 位于 tmp_path，并清掉可能存在的环境变量。"""
    fake_exe = tmp_path / "app" / "Rangers.exe"
    fake_exe.parent.mkdir(parents=True, exist_ok=True)
    fake_exe.write_bytes(b"stub")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(fake_exe))
    monkeypatch.setattr(sys, "_MEIPASS", str(fake_exe.parent / "_internal"), raising=False)
    monkeypatch.delenv("RANGERS_HOME", raising=False)
    monkeypatch.delenv("PLAYWRIGHT_BROWSERS_PATH", raising=False)
    return fake_exe.parent


def test_source_mode_uses_repo_root(monkeypatch):
    """源码运行: 一切照旧 (仓库根 + ~/.rangers)。"""
    monkeypatch.delattr(sys, "frozen", raising=False)
    assert frozen.is_frozen() is False
    assert frozen.app_dir() == Path(__file__).resolve().parents[1]
    assert project_root() == frozen.app_dir()
    assert frozen.bundle_dir() == frozen.app_dir()
    monkeypatch.delenv("RANGERS_HOME", raising=False)
    assert rangers_home() == Path.home() / ".rangers"
    assert frozen.bundled_browser_available() is False


def test_frozen_paths_all_below_app_dir(fake_frozen):
    base = fake_frozen
    assert frozen.is_frozen() is True
    assert frozen.app_dir() == base
    assert frozen.bundle_dir() == base / "_internal"
    # 项目根 = exe 目录 → workspace/projects/data 全在包内 (相对路径)
    assert project_root() == base
    assert workspace_root() == base / "workspace"
    assert data_root() == base / "data"
    # 用户级状态也搬进包内, 不再污染 ~/.rangers
    assert rangers_home() == Path.home() / ".rangers"      # 未调用 ensure_runtime_env 前仍是默认
    info = frozen.ensure_runtime_env()
    assert rangers_home() == base / "rangers-home"
    for name in ("rangers-home", "projects", "workspace", "logs"):
        assert (base / name).is_dir(), name
    assert info["app_dir"] == str(base)


def test_frozen_respects_env_override(fake_frozen, tmp_path, monkeypatch):
    """已经设过 RANGERS_HOME 就不要再改 (便携部署可以把数据放别的盘)。"""
    custom = tmp_path / "elsewhere"
    monkeypatch.setenv("RANGERS_HOME", str(custom))
    frozen.ensure_runtime_env()
    assert rangers_home() == custom


def test_frozen_takes_over_bundled_browser(fake_frozen, monkeypatch, tmp_path):
    """包内带了 browsers/chromium-* → PLAYWRIGHT_BROWSERS_PATH 指向它。"""
    import os

    base = fake_frozen
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "no-playwright-cache"))
    monkeypatch.delenv("PLAYWRIGHT_BROWSERS_PATH", raising=False)
    assert frozen.bundled_browser_available() is False
    frozen.ensure_runtime_env()
    assert "PLAYWRIGHT_BROWSERS_PATH" not in os.environ

    (base / "browsers" / "chromium-1234").mkdir(parents=True)
    assert frozen.bundled_browser_available() is True
    frozen.ensure_runtime_env()
    assert os.environ["PLAYWRIGHT_BROWSERS_PATH"] == str(base / "browsers")


def test_frozen_falls_back_to_system_playwright_cache(fake_frozen, monkeypatch, tmp_path):
    """单文件 exe 没带内核 → 指向 %LOCALAPPDATA%\\ms-playwright, 不落到包内 .local-browsers。"""
    import os

    cache = tmp_path / "ms-playwright"
    (cache / "chromium-1234").mkdir(parents=True)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.delenv("PLAYWRIGHT_BROWSERS_PATH", raising=False)
    frozen.ensure_runtime_env()
    assert os.environ["PLAYWRIGHT_BROWSERS_PATH"] == str(cache)


def test_frozen_resources_prefer_exe_side_then_bundle(fake_frozen):
    """只读资源: exe 旁边有 references/ 就用它, 没有则退回包内 _internal 副本。"""
    base = fake_frozen
    assert frozen.resources_root() == base / "_internal"
    assert frozen.references_dir() == base / "_internal" / "references"
    (base / "references" / "knowledge").mkdir(parents=True)
    assert frozen.resources_root() == base
    assert frozen.references_dir() == base / "references"


def test_frozen_config_lookup_uses_exe_dir(fake_frozen, monkeypatch, tmp_path):
    """打包后 rangers.toml 找 exe 旁边那份 (相对路径, 不依赖启动 CWD)。"""
    from rangers.config import find_config_file

    base = fake_frozen
    cfg = base / "rangers.toml"
    cfg.write_text('[llm]\napi_key = ""\n', encoding="utf-8")
    elsewhere = tmp_path / "cwd"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)                     # CWD 里没有配置
    assert find_config_file() == cfg


def test_frozen_store_path_relative(fake_frozen, tmp_path):
    """registry 里存相对路径 → 整个包目录拷走仍然能解析回包内位置。"""
    base = fake_frozen
    ws = base / "workspace" / "demo"
    ws.mkdir(parents=True)
    stored = store_path(ws)
    assert stored == "workspace/demo"
    from rangers.core.paths import load_stored_path

    assert load_stored_path(stored) == ws
    (ws / DB_NAME).write_text("", encoding="utf-8")
    assert find_workspace("demo") == ws              # 按名字也能找到


def test_resolve_project_path_relative_to_root(fake_frozen):
    """配置里写相对路径 = 相对程序目录 (打包后就是安装目录)。"""
    base = fake_frozen
    assert resolve_project_path("mydata", "data") == base / "mydata"
    assert resolve_project_path("", "data") == base / "data"


# ---- 窗口程序双击: sys.stdout/stderr 是 None, 必须补上 (否则 uvicorn 日志直接炸) ----

def test_ensure_std_streams_keeps_existing():
    """已经有流就不动它 (CLI/管道/源码运行都属于这种, 不能抢父控制台)。"""
    out = sys.stdout
    assert frozen.ensure_std_streams() == "stdio"
    assert sys.stdout is out


def test_ensure_std_streams_fills_none(fake_frozen, monkeypatch):
    """流为 None (双击的真实情形) → 补成可写对象, isatty() 不炸。"""
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    monkeypatch.setattr(frozen, "_attach_parent_console", lambda: False)

    kind = frozen.ensure_std_streams()
    assert kind in ("log", "null")
    assert sys.stdout is not None and sys.stderr is not None
    assert sys.stdout.isatty() is False                    # uvicorn 日志格式化器就调这个
    sys.stdout.write("x")                                  # 能写 (哪怕只是黑洞)
    sys.stdout.flush()
    if kind == "log":
        assert (fake_frozen / "logs" / "gui.log").is_file()


def test_null_stream_has_full_interface():
    """兜底流必须装作一个正常的文本流 (库会调 isatty/fileno/reconfigure)。"""
    stream = frozen.NullStream()
    assert stream.isatty() is False
    assert stream.writable() is True
    assert stream.write("abc") == 3
    stream.flush()
    stream.reconfigure(encoding="utf-8")                   # 不能抛
    with pytest.raises(OSError):
        stream.fileno()


def test_launch_guards_streams_before_uvicorn(monkeypatch):
    """界面入口自己也要兜底 (别指望调用方一定补好 stdout)。"""
    import rangers.desktop.app as desktop_app

    called: dict = {}

    def fake_ensure():
        called["ok"] = True
        return "log"

    def app_stub():
        raise RuntimeError("到这里就够了: 说明流兜底已在建 app 之前执行")

    # create_desktop_app 是在 launch() 内部 import 的 → 打补丁要打在来源模块上
    monkeypatch.setattr("rangers.desktop.server.create_desktop_app", app_stub)
    monkeypatch.setattr("rangers.core.frozen.ensure_std_streams", fake_ensure)

    with pytest.raises(RuntimeError):
        desktop_app.launch()
    assert called.get("ok") is True
