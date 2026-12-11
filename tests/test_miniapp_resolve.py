"""小程序任务: 给个模糊名字就自己找包, 找不到/歧义要如实说。"""
from __future__ import annotations

import pytest

from rangers.modules.miniapp import service


@pytest.fixture(autouse=True)
def no_real_cache(monkeypatch):
    """别去扫真实微信目录 —— 测试只认自己造的缓存。"""
    monkeypatch.setattr(service, "_cache_roots", lambda: [])


def _fake_pkg(root, name: str, data: bytes = b"not-a-real-package"):
    path = root / "wxid_test" / "applet" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def test_resolve_unique_by_filename(tmp_path):
    _fake_pkg(tmp_path, "keep.wxapkg")
    found = service.resolve("keep", extra=tmp_path)
    assert found["ok"] is True
    assert found["path"].endswith("keep.wxapkg")


def test_resolve_ambiguous_returns_candidates(tmp_path):
    _fake_pkg(tmp_path, "keep-1.wxapkg")
    _fake_pkg(tmp_path, "keep-2.wxapkg")
    found = service.resolve("keep", extra=tmp_path)
    assert found["ok"] is False and found["reason"] == "ambiguous"
    assert len(found["candidates"]) == 2


def test_resolve_not_found(tmp_path):
    _fake_pkg(tmp_path, "meituan.wxapkg")
    found = service.resolve("keep", extra=tmp_path)
    assert found["ok"] is False and found["reason"] == "not_found"


def test_resolve_direct_path_wins(tmp_path):
    pkg = _fake_pkg(tmp_path, "whatever.wxapkg")
    found = service.resolve(str(pkg))
    assert found["ok"] is True and found["path"] == str(pkg)


def test_create_miniapp_by_keyword(tmp_path, monkeypatch):
    """任务先建好, 再在后台找包 (找不到也不让创建失败)。"""
    from rangers.core.state import StateRepo
    from rangers.desktop import task_types as tt

    pkg = _fake_pkg(tmp_path / "cache", "keep.wxapkg")
    monkeypatch.setattr(service, "resolve", lambda query, extra=None: {
        "ok": True, "path": str(pkg), "candidates": [],
        "pkg": {"title": "Keep", "appid": "wx1234567890abcdef"}})
    monkeypatch.setattr(service, "run_package", lambda pkg, out, name="", progress=None: {
        "report": str(_write_dummy_report(out)), "files": 3,
        "apis": [{"host": "api.keep.com", "sample": "https://api.keep.com/x", "count": 2}],
        "secrets": [{"kind": "named-key", "label": "appSecret",
                     "value": "sec***", "file": "app-service.js", "context": "appSecret='***'"}]})

    result = tt._create_miniapp(tmp_path / "project", {"name": "keep小程序"})
    ws = result["ws"]
    assert (ws / "pentest-state.sqlite").is_file()
    assert (ws / "miniapp" / "request.json").is_file()

    repo = StateRepo(ws / "pentest-state.sqlite")
    try:
        result["deferred"]["work"](ws, repo, lambda *_: None)
    finally:
        repo.close()

    status = __import__("json").loads((ws / "miniapp" / "status.json").read_text(encoding="utf-8"))
    assert status["state"] == "done" and status["secret_leads"] == 1
    assert (ws / "reports" / "miniapp-report.md").is_file()
    hosts = __import__("json").loads((ws / "miniapp" / "hosts.json").read_text(encoding="utf-8"))
    assert hosts[0]["host"] == "api.keep.com"


def _write_dummy_report(out):
    from pathlib import Path

    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    path = out / "report.md"
    path.write_text("# 小程序分析\n", encoding="utf-8")
    return path


def test_create_miniapp_without_package_waits_instead_of_failing(tmp_path, monkeypatch):
    """找不到包不再抛错: 任务建成, 状态 waiting_package, 记录候选。"""
    from rangers.core.state import StateRepo
    from rangers.desktop import task_types as tt

    monkeypatch.setattr(service, "resolve", lambda query, extra=None: {
        "ok": False, "reason": "ambiguous",
        "candidates": [{"title": None, "appid": "wx1", "size": 1024, "path": "/a"},
                       {"title": None, "appid": "wx2", "size": 2048, "path": "/b"}]})

    result = tt._create_miniapp(tmp_path / "project", {"name": "keep"})
    ws = result["ws"]
    repo = StateRepo(ws / "pentest-state.sqlite")
    try:
        result["deferred"]["work"](ws, repo, lambda *_: None)
    finally:
        repo.close()

    status = __import__("json").loads((ws / "miniapp" / "status.json").read_text(encoding="utf-8"))
    assert status["state"] == "waiting_package"
    assert len(status["candidates"]) == 2


def test_create_miniapp_from_source_dir(tmp_path):
    """解不开加密包时, 源码目录是可靠入口: 直接分析, 不走解包。"""
    from rangers.core.state import StateRepo
    from rangers.desktop import task_types as tt

    src = tmp_path / "src"
    (src / "pages").mkdir(parents=True)
    (src / "app.js").write_text("const base='https://api.keep.com/v1';", encoding="utf-8")
    (src / "app.json").write_text('{"pages":["pages/index/index"]}', encoding="utf-8")

    result = tt._create_miniapp(tmp_path / "project", {"source_dir": str(src)})
    assert result["target"].startswith("miniapp://")
    ws = result["ws"]
    assert result["deferred"]["label"].startswith("小程序分析")

    repo = StateRepo(ws / "pentest-state.sqlite")
    try:
        result["deferred"]["work"](ws, repo, lambda *_: None)
    finally:
        repo.close()

    hosts = __import__("json").loads((ws / "miniapp" / "hosts.json").read_text(encoding="utf-8"))
    assert [h["host"] for h in hosts] == ["api.keep.com"]
    assert (ws / "reports" / "miniapp-report.md").is_file()
