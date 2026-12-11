"""JS 审计 v1: 机械筛块 + 弱模型判定, 产物必须是带行号的假设。"""
from __future__ import annotations

import json

import pytest

from rangers.core.state import StateRepo
from rangers.tools import js_audit


class FakeModel:
    def __init__(self, payload):
        self.payload = payload
        self.prompts: list[str] = []

    def invoke(self, messages):
        self.prompts.append(str(messages[-1].content))

        class Reply:
            content = self.payload if isinstance(self.payload, str) else json.dumps(self.payload)

        return Reply()


@pytest.fixture()
def repo(tmp_path):
    value = StateRepo(tmp_path / "s.sqlite")
    value.create_run("http://target.test/")
    yield value
    value.close()


def _save(ws, name: str, code: str):
    directory = ws / "evidence" / "js"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(code, encoding="utf-8")
    return path


def test_plain_code_is_not_sent_to_model(repo, tmp_path):
    _save(tmp_path, "plain.js", "function add(a,b){return a+b}")
    model = FakeModel([])
    stats = js_audit.audit_workspace(repo, tmp_path, model=model)
    assert stats["files"] == 1
    assert stats["chunks"] == 0 and model.prompts == []


def test_hypothesis_is_stored_with_line_and_evidence(repo, tmp_path):
    _save(tmp_path, "app.js", "var apiKey='abcdef123456';document.write(x);")
    model = FakeModel([{
        "type": "hardcoded-secret", "severity": "high", "line": 1,
        "snippet": "var apiKey='abcdef123456'",
        "why": "硬编码 API key, 到 /api/login 验证是否可用", "confidence": 0.8}])

    stats = js_audit.audit_workspace(repo, tmp_path, model=model)
    assert stats["findings"] == 1 and stats["by_type"]["hardcoded-secret"] == 1

    row = js_audit.list_findings(repo)[0]
    assert row["file"] == "app.js" and row["status"] == "hypothesis"
    assert row["line"] == 1 and row["evidence"].endswith("#L1")
    assert row["audit_file"].endswith(".pretty.js")


def test_same_file_is_audited_once_per_hash(repo, tmp_path):
    _save(tmp_path, "app.js", "var token='abcdef123456';")
    model = FakeModel([])
    js_audit.audit_workspace(repo, tmp_path, model=model)
    calls = len(model.prompts)
    again = js_audit.audit_workspace(repo, tmp_path, model=model)
    assert again["skipped_cached"] == 1 and len(model.prompts) == calls


def test_same_hypothesis_is_stored_once(repo, tmp_path):
    _save(tmp_path, "app.js", "var token='abcdef123456';")
    item = {"type": "hardcoded-secret", "severity": "high", "line": 1,
            "snippet": "var token='abcdef123456'", "why": "x", "confidence": 0.5}
    model = FakeModel([item])
    js_audit.audit_workspace(repo, tmp_path, model=model)
    # 清掉缓存行, 但同一结论不应重复落库
    repo.db.execute("DELETE FROM js_audit_cache")
    repo.db.commit()
    stats = js_audit.audit_workspace(repo, tmp_path, model=model)
    assert stats["findings"] == 0
    assert repo.db.execute("SELECT COUNT(*) FROM js_audit").fetchone()[0] == 1


def test_invalid_model_output_is_dropped(repo, tmp_path):
    _save(tmp_path, "app.js", "eval(x);")
    model = FakeModel("这不是 JSON")
    stats = js_audit.audit_workspace(repo, tmp_path, model=model)
    assert stats["chunks"] == 1 and stats["findings"] == 0
    assert repo.db.execute("SELECT COUNT(*) FROM js_audit").fetchone()[0] == 0


def test_out_of_range_line_is_dropped(repo, tmp_path):
    _save(tmp_path, "app.js", "eval(x);")
    model = FakeModel([{"type": "dom-sink", "severity": "high", "line": 999,
                        "snippet": "eval(x)", "confidence": 0.9}])
    stats = js_audit.audit_workspace(repo, tmp_path, model=model)
    assert stats["findings"] == 0


def test_split_lines_keeps_strings_intact():
    code = 'var s="a;b";var t=1;'
    pretty = js_audit.split_lines(code)
    assert '"a;b"' in pretty
    assert pretty.count("\n") == 2        # 只在两个真分号处断行


def test_pretty_artifacts_are_not_reaudited(repo, tmp_path):
    """审计产物 (*.pretty.js) 不能被下一轮当成源文件再审一遍。"""
    _save(tmp_path, "app.js", "var s='a;b';eval(x);")
    model = FakeModel([])
    first = js_audit.audit_workspace(repo, tmp_path, model=model)
    second = js_audit.audit_workspace(repo, tmp_path, model=model)
    assert first["files"] == 1 and second["files"] == 1
    assert second["skipped_cached"] == 1


def test_tools_expose_js_audit(repo, tmp_path):
    from rangers.agent_chat.tools import make_tools
    from rangers.config import RangersConfig

    names = {t.name for t in make_tools(repo, tmp_path, RangersConfig())}
    assert {"js_audit", "js_hypotheses", "js_analyze"} <= names


def test_pending_and_skip(repo, tmp_path):
    """未审计列表 + 带理由跳过; 审过的就不该再提示。"""
    _save(tmp_path, "a.js", "var x=1;")
    _save(tmp_path, "b.js", "var y=2;")
    _save(tmp_path, "c.js", "eval(x);")

    assert {p["file"] for p in js_audit.pending(tmp_path, repo)} == {"a.js", "b.js", "c.js"}

    assert js_audit.skip_file(repo, tmp_path, "a.js", "")["ok"] is False
    assert js_audit.skip_file(repo, tmp_path, "a.js", "vendor 库, 无业务逻辑")["ok"] is True
    assert {p["file"] for p in js_audit.pending(tmp_path, repo)} == {"b.js", "c.js"}

    js_audit.audit_workspace(repo, tmp_path, model=FakeModel([]), max_files=3)
    assert all(p["file"] != "b.js" for p in js_audit.pending(tmp_path, repo))
