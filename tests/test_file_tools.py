"""工作区文件工具: 中文路径必须能读 (shell 会把它们打坏)。"""
from __future__ import annotations

import pytest

from rangers.agent_chat.file_tools import make_file_tools


@pytest.fixture()
def tools(tmp_path):
    root = tmp_path / "ws"
    pkg = root / "miniapp" / "易车" / "unpacked"
    pkg.mkdir(parents=True)
    (pkg / "app-service.js").write_text(
        "var a=1;\nvar sign=md5('x-sign');\nvar t='apmToken';\n", encoding="utf-8")
    (pkg / "app-config.json").write_text('{"pages":["pages/index"]}', encoding="utf-8")
    (pkg / "logo.bin").write_bytes(b"\x00\x01\x02")
    return {t.name: t for t in make_file_tools(root)}, root


def test_glob_finds_chinese_path(tools):
    table, _ = tools
    out = table["ws_glob"].invoke({"pattern": "miniapp/**/*.js"})
    assert out["count"] == 1
    assert out["files"][0]["path"].endswith("app-service.js")


def test_grep_returns_line_numbers(tools):
    table, _ = tools
    out = table["ws_grep"].invoke({"pattern": "x-sign", "path": "miniapp", "glob": "*.js"})
    assert out["count"] == 1
    assert out["hits"][0]["line"] == 2
    assert "x-sign" in out["hits"][0]["text"]


def test_read_returns_numbered_lines(tools):
    table, _ = tools
    out = table["ws_read"].invoke({"path": "miniapp/易车/unpacked/app-service.js",
                                   "start": 2, "limit": 1})
    assert out["total_lines"] == 3
    assert out["lines"][0]["n"] == 2 and "x-sign" in out["lines"][0]["text"]


def test_list_shows_dirs_and_files(tools):
    table, _ = tools
    out = table["ws_list"].invoke({"path": "miniapp/易车/unpacked"})
    assert "app-service.js" in [f["name"] for f in out["files"]]


def test_binary_files_are_skipped_by_grep(tools):
    table, _ = tools
    out = table["ws_grep"].invoke({"pattern": "pages", "path": "miniapp", "glob": "*"})
    assert all(not hit["file"].endswith(".bin") for hit in out["hits"])


def test_path_escape_is_rejected(tools):
    table, _ = tools
    out = table["ws_read"].invoke({"path": "../../etc/passwd"})
    assert out.get("error") and "越界" in out["error"]
