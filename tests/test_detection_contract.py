"""声明式 verdict 接入通用证据契约求值器 (§6.1)。

三件事必须同时成立:
1. **契约门禁生效**: 有 detection 定义的类, `evidence_contract.required` 缺项即判
   candidate, 不静默放过;
2. **声明式分支真的被求值**: 注册了证明类型的分支 (upload 的 `stored-readback`) 能
   确认; 未注册的分支 (ssrf 的 `ssrf-oast`) 只能 candidate 并点名, **绝不臆造 confirmed**;
3. **既有分支表不受影响**: 没有 detection 定义的类 (sqli) 走原路, `declared_verdict`
   返回 None。

负例必须成对: 一个永远返回 candidate 的实现也能让"未注册分支"正例通过。
"""
from __future__ import annotations

import textwrap

import pytest

from rangers.core import detections as D
from rangers.core.requests import Request
from rangers.core.state import StateRepo
from rangers.core.traffic import persist_exchange
from rangers.core.validation import declared_verdict, evaluate


@pytest.fixture
def repo(tmp_path):
    value = StateRepo(tmp_path / "s.sqlite")
    yield value
    value.close()


def readback_pair(repo, ws, control_body, probe_body, *, probe_url="http://t/uploads/read.txt"):
    """(对照, 回读) 一对流量: 对照是"没上传过"的资源, 回读是落库后的内容。"""
    control = persist_exchange(repo, ws, Request("GET", "http://t/uploads/missing.txt"),
                               status=404, response_body=control_body, elapsed_ms=10)
    probe = persist_exchange(repo, ws, Request("GET", probe_url),
                             status=200, response_body=probe_body, elapsed_ms=10)
    return [control, probe]


# ---- 1. 声明可读性 -----------------------------------------------------------

def test_verdict_declarations_are_readable():
    assert D.verdict_for("ssrf", "oast") == "ssrf-oast"
    assert D.verdict_for("ssrf", "not-a-technique") is None
    # upload 的四个深度共用同一个分支与证明类型
    assert D.verdict_for("upload", "extension") == "upload-accepted"
    assert D.verdict_kind("upload", "upload-accepted") == "stored-readback"
    # ssrf 没声明证明类型 → 该分支没有求值器
    assert D.verdict_kind("ssrf", "ssrf-oast") is None


def test_undeclared_class_has_no_detection():
    """既有硬编码分支表处理的类不应有 detection 定义 (否则会被通用门禁接管)。"""
    for vuln_class in ("sqli", "xss", "lfi", "idor", "auth", "business-logic"):
        assert D.get_detection(vuln_class) is None, f"{vuln_class} 不该有检测定义"


# ---- 2. 契约门禁 -------------------------------------------------------------

def test_declared_evidence_contract_is_enforced(repo, tmp_path):
    fid = repo.add_finding("ssrf signal", "ssrf")
    pairs = [readback_pair(repo, tmp_path, b"", b"")]
    # 契约要求 pairs/parameter/location, 这里缺 location
    result = evaluate(repo, fid, "oast", {"pairs": pairs, "parameter": "url"})
    assert result["status"] == "candidate"
    assert "contract" in result["reason"].lower() and "location" in result["reason"]


def test_undeclared_class_bypasses_contract_gate(repo, tmp_path):
    """sqli 没有 detection 定义 → declared_verdict 返回 None, 不受契约门禁影响。"""
    assert declared_verdict(repo, "sqli", "sql-error", {"pairs": []}, []) is None


# ---- 3. 未注册的声明分支绝不确认 ---------------------------------------------

def test_declared_branch_without_evaluator_never_confirms(repo, tmp_path):
    fid = repo.add_finding("ssrf", "ssrf")
    pairs = [readback_pair(repo, tmp_path, b"", b"")]
    result = evaluate(repo, fid, "oast", {"pairs": pairs, "parameter": "url", "location": "query"})
    assert result["status"] == "candidate"
    assert "ssrf-oast" in result["reason"]
    assert repo.get_finding(fid)["status"] == "candidate"


# ---- 4. stored-readback 通用求值器 -------------------------------------------

MARKER = "RANGERS_PROBE_CONTENT_7f3a"


def test_upload_readback_confirms_stored_content(repo, tmp_path):
    fid = repo.add_finding("upload", "upload")
    pairs = [readback_pair(repo, tmp_path, b"not found", f"<body>{MARKER}</body>".encode())]
    result = evaluate(repo, fid, "magic-bypass", {
        "pairs": pairs, "parameter": "file", "location": "form", "content_marker": MARKER})
    assert result["status"] == "confirmed"
    assert repo.get_finding(fid)["status"] == "confirmed"


def test_upload_readback_requires_declared_marker(repo, tmp_path):
    """没有声明 content_marker → 不得确认 (契约之外的字段缺失也要拦住)。"""
    fid = repo.add_finding("upload", "upload")
    pairs = [readback_pair(repo, tmp_path, b"not found", f"<body>{MARKER}</body>".encode())]
    result = evaluate(repo, fid, "magic-bypass", {
        "pairs": pairs, "parameter": "file", "location": "form"})
    assert result["status"] == "candidate"
    assert "content_marker" in result["reason"]


def test_upload_readback_rejects_reflection(repo, tmp_path):
    """marker 出现在回读请求里 (只是把文件名回显) → 不是"内容已存储", 不得确认。"""
    fid = repo.add_finding("upload", "upload")
    pairs = [readback_pair(repo, tmp_path, b"not found", f"<body>{MARKER}</body>".encode(),
                           probe_url=f"http://t/uploads/{MARKER}")]
    result = evaluate(repo, fid, "magic-bypass", {
        "pairs": pairs, "parameter": "file", "location": "form", "content_marker": MARKER})
    assert result["status"] == "candidate"


def test_upload_readback_rejects_when_control_also_has_marker(repo, tmp_path):
    fid = repo.add_finding("upload", "upload")
    body = f"<body>{MARKER}</body>".encode()
    pairs = [readback_pair(repo, tmp_path, body, body)]
    result = evaluate(repo, fid, "magic-bypass", {
        "pairs": pairs, "parameter": "file", "location": "form", "content_marker": MARKER})
    assert result["status"] == "candidate"


# ---- 5. 校验器: verdict.kinds 的噪音必须被点名 -------------------------------

def _write(tmp_path, name: str, body: str):
    directory = tmp_path / "det"
    directory.mkdir(exist_ok=True)
    (directory / f"{name}.toml").write_text(textwrap.dedent(body), encoding="utf-8")
    return directory


def test_validator_flags_kinds_referencing_unknown_branch(tmp_path):
    directory = _write(tmp_path, "upload", """
        [detection]
        class = "upload"
        name = "x"
        [[detection.depths]]
        id = "probe"
        payloads = ["x"]
        [detection.verdict]
        technique_map = { probe = "some-branch" }
        [detection.verdict.kinds]
        "ghost-branch" = "stored-readback"
    """)
    codes = {e["code"] for e in D.validate_detections(directory)}
    assert "verdict-kinds-unknown-branch" in codes


def test_validator_accepts_shipped_kinds():
    assert D.validate_detections() == []