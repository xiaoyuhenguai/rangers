"""打包工具链: 入口三合一 (界面/CLI/脚本解释器) + 配置脱敏 (不带模型 key) + 规格完整性。

这些测试保证"打出来的包不会夹带模型 key"、"exe 能当解释器跑工作区脚本"这类
分发才会踩到的坑, 不需要真的构建安装包就能验证。
"""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ENTRY = ROOT / "tools" / "pack" / "entry.py"


def _load(name: str, path: Path):
    """按路径加载打包脚本 (tools/ 不是包, 不能直接 import)。"""
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def build_mod():
    return _load("rangers_build_win", ROOT / "tools" / "pack" / "build_win.py")


# ---- 入口: 一个 exe 三种用法 ----

def test_entry_run_script_mode(tmp_path):
    """`--run-script` 让 exe 当 python 解释器用 (安装包没有独立 python.exe)。"""
    script = tmp_path / "task.py"
    script.write_text(
        "import json, sys\n"
        "print(json.dumps({'argv': sys.argv[1:], 'name': __name__}))\n",
        encoding="utf-8")
    proc = subprocess.run([sys.executable, str(ENTRY), "--run-script", str(script), "a", "b"],
                          capture_output=True, text=True, encoding="utf-8", errors="replace")
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout.strip().splitlines()[-1])
    assert payload["argv"] == ["a", "b"]        # 脚本参数原样传进去
    assert payload["name"] == "__main__"        # 以 __main__ 运行 (脚本里的 if __name__ 生效)


def test_entry_run_script_missing_file():
    proc = subprocess.run([sys.executable, str(ENTRY), "--run-script", "no-such-file.py"],
                          capture_output=True, text=True, encoding="utf-8", errors="replace")
    assert proc.returncode == 2
    assert "脚本不存在" in (proc.stdout + proc.stderr)


def test_entry_where_prints_paths():
    """`--where` 打印当前生效的路径 (排查"东西到底放哪了"最快的一招)。"""
    proc = subprocess.run([sys.executable, str(ENTRY), "--where"],
                          capture_output=True, text=True, encoding="utf-8", errors="replace")
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert data["frozen"] is False
    assert Path(data["app_dir"]) == ROOT


def test_entry_child_cmd_for_frozen_and_source():
    """自检子进程命令: 打包后用 exe 自己当子进程, 源码模式用 python -m。"""
    selftest = _load("rangers_selftest_mod", ROOT / "rangers" / "desktop" / "selftest.py")
    cmd_source = selftest._child_cmd("--browser-only")
    assert cmd_source[1:] == ["-m", "rangers.desktop.selftest", "--browser-only"]


# ---- 工作区脚本执行: 打包后改用 exe 的解释器模式 ----

class FakeProc:
    """最小可用的 Popen 替身 (script_run 会读 returncode/communicate/pid)。"""

    def __init__(self, code: int = 0):
        self.returncode = code
        self.pid = 4242

    def communicate(self, timeout=None):
        return "ok", ""

    def wait(self, timeout=None):
        return self.returncode


def test_script_run_uses_exe_interpreter_when_frozen(monkeypatch, tmp_path):
    """打包模式不能让 subprocess 拿 sys.executable 直接跑脚本 (那会重开界面)。"""
    import rangers.tools.script_run as sr

    captured: dict = {}

    def fake_popen(cmd, **kw):
        captured["cmd"] = cmd
        captured["cwd"] = kw.get("cwd")
        return FakeProc()

    monkeypatch.setattr(sr.subprocess, "Popen", fake_popen)
    monkeypatch.setattr("rangers.core.frozen.is_frozen", lambda: True)
    ws = tmp_path / "task-ws"
    ws.mkdir()
    result = sr.run_script(ws, "print('hi')")
    assert result["ok"] is True
    assert captured["cmd"][1] == "--run-script"
    assert captured["cmd"][2].endswith(".py")


def test_script_run_uses_python_when_source(monkeypatch, tmp_path):
    import rangers.tools.script_run as sr

    captured: dict = {}

    def fake_popen(cmd, **kw):
        captured["cmd"] = cmd
        return FakeProc()

    monkeypatch.setattr(sr.subprocess, "Popen", fake_popen)
    ws = tmp_path / "ws2"
    ws.mkdir()
    sr.run_script(ws, "print(1)")
    assert captured["cmd"][0] == sys.executable
    assert captured["cmd"][1].endswith(".py")


# ---- 配置脱敏: 只带 cookie, 不带模型 key ----

def test_write_config_keeps_cookies_drops_api_key(build_mod, tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    app = tmp_path / "dist" / "Rangers"
    repo.mkdir()
    app.mkdir(parents=True)
    (repo / "rangers.toml").write_text(
        "[llm]\n"
        "default_provider = \"deepseek\"\n"
        "[llm.providers.deepseek]\n"
        "url = \"https://api.deepseek.com/v1\"\n"
        "api_key = \"sk-super-secret-key-do-not-ship\"\n"
        "model = \"deepseek-v4-pro\"\n"
        "[sources.aizhan]\n"
        "cookie = \"aizhan-cookie-value\"\n"
        "[sources.riskbird]\n"
        "cookie = \"riskbird-cookie-value\"\n",
        encoding="utf-8")
    monkeypatch.setattr(build_mod, "ROOT", repo)
    monkeypatch.setattr(build_mod, "APP", app)

    info = build_mod.write_config(include_source_cookies=True)
    text = (app / "rangers.toml").read_text(encoding="utf-8")
    assert "sk-super-secret-key-do-not-ship" not in text      # 模型 key 绝不进包
    assert 'api_key = ""' in text
    assert "aizhan-cookie-value" in text and "riskbird-cookie-value" in text
    assert info["cookies"] == ["aizhan", "riskbird"]
    assert info["keys_cleared"] == ["api_key"]

    import tomllib

    data = tomllib.loads(text)                                # 生成的配置必须能解析
    assert data["llm"]["providers"]["deepseek"]["model"] == "deepseek-v4-pro"


def test_write_config_without_source_uses_default_template(build_mod, tmp_path, monkeypatch):
    repo = tmp_path / "empty-repo"
    app = tmp_path / "dist2"
    repo.mkdir()
    app.mkdir()
    monkeypatch.setattr(build_mod, "ROOT", repo)
    monkeypatch.setattr(build_mod, "APP", app)
    build_mod.write_config()
    text = (app / "rangers.toml").read_text(encoding="utf-8")
    import tomllib
    assert tomllib.loads(text)["llm"]["providers"]["deepseek"]["api_key"] == ""


@pytest.mark.parametrize("value", ["'FAKE_SECRET'", '"FAKE_SECRET"', "'''FAKE_SECRET\nSECOND_LINE'''", '\"\"\"FAKE_SECRET\nSECOND_LINE\"\"\"'])
def test_distribution_redacts_all_toml_string_forms(build_mod, tmp_path, monkeypatch, value):
    import tomllib
    source = tmp_path / "source"
    dest = tmp_path / "dest"
    source.mkdir()
    dest.mkdir()
    (source / "rangers.toml").write_text(
        f'[llm.providers.test]\n"api_key" = {value}\nmodel = "test"\n'
        '[sources.aizhan]\ncookie = "FAKE_COOKIE"\n', encoding="utf-8")
    monkeypatch.setattr(build_mod, "ROOT", source)
    monkeypatch.setattr(build_mod, "APP", dest)
    build_mod.write_config()
    text = (dest / "rangers.toml").read_text(encoding="utf-8")
    assert "FAKE_SECRET" not in text and "SECOND_LINE" not in text and "FAKE_COOKIE" not in text
    data = tomllib.loads(text)
    assert data["llm"]["providers"]["test"]["model"] == "test"
    assert data["llm"]["providers"]["test"]["api_key"] == ""
    from rangers.desktop.server import _upsert_source_cookie
    updated = tomllib.loads(_upsert_source_cookie(text, "aizhan", "NEW_TEST_COOKIE"))
    assert updated["sources"]["aizhan"]["cookie"] == "NEW_TEST_COOKIE"


# ---- 浏览器内核与规格 ----

def test_expected_browsers_matches_playwright(build_mod):
    revs = build_mod.expected_browsers()
    assert revs["chromium"].isdigit() and revs["ffmpeg"].isdigit()
    # 只打 chromium + ffmpeg (无头壳用 channel="chromium" 兜底, 省 271MB)
    assert set(build_mod.BROWSER_WANTED) == {"chromium", "ffmpeg"}


def test_spec_and_iss_exist_and_pin_expected_files():
    spec = (ROOT / "tools" / "pack" / "rangers.spec").read_text(encoding="utf-8")
    for token in ("collect_all", "collect_data_files", "playwright", "webview", "langgraph",
                  "Crypto", "console=False", "console=True"):
        assert token in spec, token
    iss = (ROOT / "tools" / "pack" / "rangers.iss").read_text(encoding="utf-8")
    assert "PrivilegesRequired=lowest" in iss             # 普通用户权限, 装到可写目录
    assert "{localappdata}" in iss
    assert "Compression=lzma2" in iss


def test_readme_text_documents_startup_and_data_dirs(build_mod):
    text = build_mod.README_TEXT
    for token in ("Rangers.exe", "--selftest", "rangers-home", "browsers", "授权"):
        assert token in text, token
