"""路径基准与可移植性: 一切运行时目录相对仓库根, 别人拿到仓库就能直接跑。

覆盖:
- project_root / resolve_project_path / workspace_root 的解析语义 (与启动 CWD 无关)
- [paths] 覆盖落点; 仓库内路径的相对存储与还原 (桌面 registry)
- 配置模板可解析且不含本机绝对路径
- 源码/前端/配置里不写死本机绝对路径; 指纹规则集随仓库走
"""
from __future__ import annotations

import tomllib
from pathlib import Path

from rangers.config import RangersConfig
from rangers.core import paths as core_paths

HOST_PATH_MARKERS = ("D:\\ai\\", "C:\\Users\\", "/Users/", "/home/")


def test_project_root_is_repo_root():
    root = core_paths.project_root()
    assert (root / "pyproject.toml").is_file()
    assert (root / "rangers" / "config.py").is_file()


def test_resolve_project_path_forms():
    root = core_paths.project_root()
    assert core_paths.resolve_project_path("", "workspace") == root / "workspace"
    assert core_paths.resolve_project_path(None, "data") == root / "data"
    assert core_paths.resolve_project_path("   ", "projects") == root / "projects"
    assert core_paths.resolve_project_path("custom/ws", "workspace") == root / "custom" / "ws"
    absolute = root / "abs"
    assert core_paths.resolve_project_path(str(absolute), "workspace") == absolute


def test_workspace_root_ignores_cwd(tmp_path, monkeypatch):
    """workspace 相对仓库根 —— 从任何目录启动都落在仓库里 (旧实现是 Path.cwd()/workspace)。"""
    monkeypatch.chdir(tmp_path)
    assert core_paths.workspace_root() == core_paths.project_root() / "workspace"


def test_paths_config_overrides(monkeypatch):
    monkeypatch.setattr(core_paths, "_cfg_path",
                        lambda name: {"workspace": "ws2", "projects": "p2", "data": "d2"}[name])
    root = core_paths.project_root()
    assert core_paths.workspace_root() == root / "ws2"
    assert core_paths.projects_root() == root / "p2"
    assert core_paths.data_root() == root / "d2"


def test_rangers_home_env_override(tmp_path, monkeypatch):
    monkeypatch.setenv("RANGERS_HOME", str(tmp_path / "rh"))
    assert core_paths.rangers_home() == tmp_path / "rh"
    monkeypatch.delenv("RANGERS_HOME")
    assert core_paths.rangers_home().name == ".rangers"


def test_store_and_load_path_roundtrip(tmp_path, monkeypatch):
    """仓库内路径存相对 (换盘符/换机器仍能还原), 仓库外存绝对。"""
    monkeypatch.setattr(core_paths, "project_root", lambda: tmp_path)
    inside = tmp_path / "projects" / "a"
    assert core_paths.store_path(inside) == "projects/a"
    assert core_paths.load_stored_path("projects/a") == inside
    outside = tmp_path.parent / "elsewhere"
    assert core_paths.store_path(outside) == str(outside)
    assert core_paths.load_stored_path(str(outside)) == outside


def test_display_path_relative_inside_repo():
    root = core_paths.project_root()
    assert core_paths.display_path(root / "workspace" / "x") == "workspace/x"
    assert core_paths.display_path(root) == "."


def test_create_workspace_layout_and_lookup(tmp_path, monkeypatch):
    monkeypatch.setattr(core_paths, "workspace_root", lambda: tmp_path / "workspace")
    ws = core_paths.create_workspace("example.com")
    assert ws == tmp_path / "workspace" / "example.com"
    assert all((ws / sub).is_dir() for sub in ("evidence", "reports", "traffic"))
    (ws / core_paths.DB_NAME).write_text("x", encoding="utf-8")
    assert core_paths.find_workspace("example.com") == ws
    assert core_paths.find_workspace(str(ws)) == ws
    assert core_paths.find_workspace("no-such-host") is None


def test_example_config_parses_and_has_no_host_paths():
    root = core_paths.project_root()
    text = (root / "rangers.example.toml").read_text(encoding="utf-8")
    data = tomllib.loads(text)
    provider = data["llm"]["providers"]["deepseek"]
    assert provider["api_key"] == ""                      # 模板不带真 key
    assert provider["api_key_env"] == "DEEPSEEK_API_KEY"
    assert data["paths"] == {}                            # 注释里的默认值 (空 = 仓库根默认)
    assert not [m for m in HOST_PATH_MARKERS if m in text]
    RangersConfig.model_validate(data)                    # 模板必须能被真实配置模型解析


def test_source_has_no_machine_absolute_paths():
    """源码/前端/脚本里不写死本机绝对路径 (不然别人拿到仓库跑不起来)。"""
    root = core_paths.project_root()
    this_file = Path(__file__).resolve()          # 本测试自身含这些标记串, 跳过自己
    offenders: list[str] = []
    for sub in ("rangers", "tests", "tools"):
        for path in (root / sub).rglob("*"):
            if not path.is_file() or path.suffix not in {".py", ".js", ".css"}:
                continue
            if path.resolve() == this_file:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            offenders += [f"{path.relative_to(root)}:{m}" for m in HOST_PATH_MARKERS if m in text]
    for name in ("README.md", "pyproject.toml", "rangers.example.toml", "DESIGN.md"):
        text = (root / name).read_text(encoding="utf-8", errors="ignore")
        offenders += [f"{name}:{m}" for m in HOST_PATH_MARKERS if m in text]
    assert offenders == []


def test_fingerprint_rules_ship_with_repo():
    """指纹规则集随仓库走 (别人 clone 就有; 只有缓存/产物才不入库)。"""
    rules = core_paths.data_root() / "fingerprints"
    assert (rules / "apps.json").is_file()
    assert (rules / "fingerprinthub.json").is_file()
