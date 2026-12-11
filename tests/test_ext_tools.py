from __future__ import annotations

import json
import sys
import os
import threading
import time
from urllib.parse import urlparse

import pytest

from rangers.config import RangersConfig
from rangers.core.state import StateRepo
from rangers.tools.ext import ddddocr as ddddocr_mod
from rangers.tools.ext import dirsearch as dirsearch_mod
from rangers.tools.ext import nmap as nmap_mod
from rangers.tools.ext.runner import run_tool, split_command


# ---- runner ---------------------------------------------------------------------


def test_run_tool_captures_stdout():
    res = run_tool(sys.executable, ["-c", "print('hello')"], timeout=20)
    assert res["ok"] and res["code"] == 0
    assert res["stdout"].strip() == "hello"


def test_run_tool_timeout_kills():
    res = run_tool(sys.executable, ["-c", "import time; time.sleep(10)"], timeout=1)
    assert not res["ok"]
    assert "timeout" in res["error"]


def test_run_tool_missing_binary():
    res = run_tool("definitely-not-a-binary-xyz", [], timeout=5)
    assert not res["ok"] and res["error"]


@pytest.mark.skipif(os.name != "nt", reason="Windows process tree acceptance")
def test_cancel_reaps_windows_child_process(tmp_path):
    import ctypes
    from rangers.core.runtime import ACTIVE_CANCEL

    ready = tmp_path / "child.pid"
    child = "import os,time,pathlib; pathlib.Path(" + repr(str(ready)) + ").write_text(str(os.getpid())); time.sleep(30)"
    parent = "import subprocess,sys,time; subprocess.Popen([sys.executable,'-c'," + repr(child) + "]); time.sleep(30)"
    cancel = threading.Event()
    token = ACTIVE_CANCEL.set(cancel)

    def stop_when_ready():
        deadline = time.monotonic() + 5
        while not ready.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        cancel.set()

    watcher = threading.Thread(target=stop_when_ready)
    watcher.start()
    try:
        result = run_tool('"' + sys.executable + '"', ["-c", parent], timeout=10)
    finally:
        cancel.set()
        watcher.join(6)
        ACTIVE_CANCEL.reset(token)
    assert result["error"] == "cancelled" and ready.exists()
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
    kernel.OpenProcess.restype = ctypes.c_void_p
    kernel.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    handle = kernel.OpenProcess(0x100000, False, int(ready.read_text()))
    if handle:
        try:
            assert kernel.WaitForSingleObject(handle, 0) == 0
        finally:
            kernel.CloseHandle(handle)
    else:
        assert ctypes.get_last_error() == 87


def test_split_command_quotes_paths():
    import sys

    # python 一律换成当前解释器: 外部工具必须跑在本仓库的依赖环境里
    assert split_command('python -m ddddocr') == [sys.executable, "-m", "ddddocr"]
    assert split_command('"C:\\Program Files\\nmap\\nmap.exe" -v') == [
        "C:\\Program Files\\nmap\\nmap.exe", "-v"]


# ---- parsers --------------------------------------------------------------------


def test_parse_dirsearch_json_list_and_dict_forms():
    text_a = json.dumps([{"path": "/admin", "status": 200},
                         {"path": "/backup.zip", "status": 403}])
    assert dirsearch_mod.parse_dirsearch_json(text_a) == [
        {"path": "/admin", "status": 200}, {"path": "/backup.zip", "status": 403}]
    text_b = json.dumps({"/api": {"status": 301}})
    assert dirsearch_mod.parse_dirsearch_json(text_b) == [{"path": "/api", "status": 301}]
    assert dirsearch_mod.parse_dirsearch_json("not json") == []
    assert dirsearch_mod.parse_dirsearch_json("") == []


NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <ports>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
      <port protocol="tcp" portid="443"><state state="closed"/></port>
      <port protocol="tcp" portid="8080"><state state="open"/><service name="http-proxy"/></port>
    </ports>
  </host>
</nmaprun>"""


def test_parse_nmap_xml_only_open_ports():
    ports = nmap_mod.parse_nmap_xml(NMAP_XML)
    assert ports == [
        {"port": 80, "protocol": "tcp", "service": "http"},
        {"port": 8080, "protocol": "tcp", "service": "http-proxy"},
    ]
    assert nmap_mod.parse_nmap_xml("garbage") == []


# ---- approval gating ------------------------------------------------------------


def test_discover_requires_p3_approval(tmp_path, target_server):
    repo = StateRepo(tmp_path / "s.sqlite")
    cfg = RangersConfig()
    cfg.ext.dirsearch = "echo"
    with pytest.raises(dirsearch_mod.ApprovalRequired, match="P3"):
        dirsearch_mod.discover(repo, tmp_path, cfg, target_server)
    repo.close()


def test_nmap_requires_p4_approval(tmp_path):
    repo = StateRepo(tmp_path / "s.sqlite")
    cfg = RangersConfig()
    with pytest.raises(nmap_mod.ApprovalRequired, match="P4"):
        nmap_mod.scan_ports(repo, cfg, "127.0.0.1")
    repo.close()


# ---- discover / scan_ports with stubbed tool ------------------------------------


def _stub_tool(monkeypatch, module, *, stdout="", write_hits=None):
    def fake_run_tool(cmd, args, timeout=300, cap=4_000_000):
        if write_hits is not None:
            for arg in args:
                if str(arg).endswith("dirsearch.json"):
                    with open(arg, "w", encoding="utf-8") as fh:
                        json.dump(write_hits, fh)
        return {"ok": True, "code": 0, "stdout": stdout, "stderr": ""}

    monkeypatch.setattr(module, "run_tool", fake_run_tool)


def test_discover_reprobes_hits_into_traffic(tmp_path, target_server, monkeypatch):
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.create_run(target_server)
    parsed = urlparse(target_server)
    repo.add_scope_origin(parsed.scheme, parsed.hostname, parsed.port)
    repo.grant_approval("P3", "content discovery", uses=2)

    cfg = RangersConfig()
    cfg.ext.dirsearch = "fake-dirsearch"
    _stub_tool(monkeypatch, dirsearch_mod,
               write_hits=[{"path": "/admin", "status": 200},
                           {"path": "/gone", "status": 404}])

    result = dirsearch_mod.discover(repo, tmp_path, cfg, target_server)
    assert result["ok"]
    assert result["hits"] == 1  # 404 被过滤
    assert result["reprobed"] == 1
    # 命中重探成为可重放流量 + route 节点 (discovered_by=dirsearch)
    node = repo.get_surface_node(f"route:{parsed.hostname}:GET:/admin")
    assert node is not None and "dirsearch" in (node["attrs_json"] or "")
    assert repo.count_traffic() >= 1
    # 审批被消耗一次
    assert repo.list_approvals()[0]["uses_used"] == 1
    repo.close()


def test_nmap_creates_port_nodes(tmp_path, monkeypatch):
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.grant_approval("P4", "port scan", uses=1)
    cfg = RangersConfig()
    _stub_tool(monkeypatch, nmap_mod, stdout=NMAP_XML)

    result = nmap_mod.scan_ports(repo, cfg, "10.0.0.5")
    assert result["ok"] and len(result["ports"]) == 2
    node = repo.get_surface_node("port:10.0.0.5:80")
    assert node is not None and node["kind"] == "port"
    assert repo.list_approvals()[0]["uses_used"] == 1
    # 幂等: 再扫同 host 不重复建节点
    repo.grant_approval("P4", "port scan", uses=1)
    result2 = nmap_mod.scan_ports(repo, cfg, "10.0.0.5")
    assert result2["added"] == 0
    repo.close()


def test_ddddocr_solve(tmp_path, monkeypatch):
    cfg = RangersConfig()
    img = tmp_path / "cap.png"
    img.write_bytes(b"\x89PNG")
    monkeypatch.setattr(ddddocr_mod.runner, "run_tool",
                        lambda cmd, args, timeout=30: {"ok": True, "code": 0,
                                                       "stdout": "8x4z\n", "stderr": ""})
    assert ddddocr_mod.solve(cfg, img) == "8x4z"
    # 文件不存在 → None
    assert ddddocr_mod.solve(cfg, tmp_path / "nope.png") is None


def test_parse_dirsearch_results_form():
    """改版 dirsearch 输出 {"results": [...]}, 也要能解析。"""
    text = '{"results": [{"path": "admin/", "status": 200}, {"path": "/Backup.zip", "status": 403}]}'
    assert dirsearch_mod.parse_dirsearch_json(text) == [
        {"path": "admin/", "status": 200}, {"path": "/Backup.zip", "status": 403}]


def test_runner_uses_current_python_and_resolves_script(tmp_path):
    """`python tools/x.py` 必须落到当前解释器, 且相对脚本按仓库根解析。"""
    from rangers.tools.ext.runner import split_command

    argv = split_command("python tools/dirsearch/dirsearch.py -u http://t/")
    assert argv[0].endswith(("python.exe", "python"))
    assert argv[1].endswith("dirsearch.py") and ":" not in argv[1][1:]  # 绝对路径
    assert argv[2] == "-u"
