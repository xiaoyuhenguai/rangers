import hashlib
import json
from urllib.parse import quote

import pytest

from rangers.core.requests import Request, mutate
from rangers.core.state import StateRepo
from rangers.core.traffic import persist_exchange
from rangers.core.validation import evaluate


@pytest.fixture
def repo(tmp_path):
    value = StateRepo(tmp_path / "s.sqlite")
    yield value
    value.close()


def pair(repo, ws, before, after, *, elapsed=(10, 12), identity=(None, None), status=(200, 200)):
    return [persist_exchange(repo, ws, Request("GET", f"http://t/p?q={i}", identity=user), status=code,
                              response_body=body, elapsed_ms=time)
            for i, (body, time, user, code) in enumerate(zip((before, after), elapsed, identity, status))]


@pytest.mark.parametrize("vc,technique,body", [
    ("auth", "object-access", b"public profile"),
    ("idor", "object-access", b"login page"),
    ("xss", "browser-marker", b'{"script":"<script>alert(1)</script>"}'),
    ("business-logic", "state-read", b'{"amount":-1}'),
    ("hardcoded-credential", "format-check", b"AKIA0000000000000000"),
    ("cve-exploit", "version", b"Server 1.0"),
])
def test_signal_does_not_confirm(repo, tmp_path, vc, technique, body):
    fid = repo.add_finding("signal", vc)
    evidence = {"pairs": [pair(repo, tmp_path, b"baseline", body)]}
    assert evaluate(repo, fid, technique, evidence)["status"] == "candidate"
    assert repo.get_finding(fid)["status"] == "candidate"


def test_random_latency_not_confirmed(repo, tmp_path):
    fid = repo.add_finding("slow", "sqli")
    samples = [pair(repo, tmp_path, b"a", b"a", elapsed=timing) for timing in ((10, 1300), (900, 920), (50, 300))]
    assert evaluate(repo, fid, "sql-time", {"pairs": samples, "delay_ms": 1000})["status"] == "candidate"


def test_single_boolean_pair_not_confirmed(repo, tmp_path):
    fid = repo.add_finding("difference", "sqli")
    samples = [pair(repo, tmp_path, b'{"result":1}', b'{"result":0}')]
    assert evaluate(repo, fid, "sql-boolean", {"pairs": samples, "result_pointer": "/result"})["status"] == "candidate"


def test_exact_file_content_with_independent_controls(repo, tmp_path):
    fid = repo.add_finding("file", "lfi")
    content = b"local-lab-file-content-unique-marker"
    samples = [pair(repo, tmp_path, b"missing", content) for _ in range(2)]
    result = evaluate(repo, fid, "file-content", {"pairs": samples, "expected_sha256": hashlib.sha256(content).hexdigest()})
    assert result["status"] == "confirmed"
    assert repo.get_finding(fid)["status"] == "confirmed"


SQL_ERROR_BODY = b"You have an error in your SQL syntax"
SQL_ERROR_PROBE = "1' AND UPDATEXML(1,CONCAT(0x7e,VERSION()),1)-- -"


def valued_pair(repo, ws, baseline_value, probe_value, *,
                bodies=(b"normal", SQL_ERROR_BODY), status=(200, 500)):
    """一对"同一请求只改一个参数"的样本, 参数值可显式指定。

    探针请求用 mutate() 构造 —— 与真实探测同一条路径 (URL 编码由 mutate 决定),
    否则声明的 probe_value 与落库请求对不上, 单变量校验会正确地拒绝它。
    """
    base = Request("GET", f"http://t/p?q={quote(baseline_value, safe='')}")
    probe = mutate(base, "query", "q", probe_value)
    return [persist_exchange(repo, ws, req, status=code, response_body=body, elapsed_ms=10)
            for req, body, code in zip((base, probe), bodies, status)]


def test_sql_error_confirms_on_single_variable_injection(repo, tmp_path):
    """真注入的成对样本 (探针值含 SQL 元字符, 控制值是原请求) → confirmed。"""
    fid = repo.add_finding("SQL error", "sqli")
    samples = [valued_pair(repo, tmp_path, "1", SQL_ERROR_PROBE) for _ in range(2)]
    result = evaluate(repo, fid, "sql-error", {
        "pairs": samples, "parameter": "q", "location": "query",
        "control_value": "1", "probe_value": SQL_ERROR_PROBE})
    assert result["status"] == "confirmed"


def test_sql_error_without_metacharacters_is_noise(repo, tmp_path):
    """噪声负例: 两条真实流量 + 含报错字样的正文, 探针没有注入任何 SQL 元字符 → 不得确认。"""
    fid = repo.add_finding("noise", "sqli")
    samples = [valued_pair(repo, tmp_path, "0", "1") for _ in range(2)]
    result = evaluate(repo, fid, "sql-error", {
        "pairs": samples, "parameter": "q", "location": "query",
        "control_value": "0", "probe_value": "1"})
    assert result["status"] == "candidate"
    assert repo.get_finding(fid)["status"] == "candidate"


def test_sql_error_requires_declared_single_variable_pair(repo, tmp_path):
    """噪声负例: 声明的 control/probe 与样本对不上 (不是单变量差异) → 不得确认。"""
    fid = repo.add_finding("mismatched", "sqli")
    samples = [valued_pair(repo, tmp_path, "0", "1") for _ in range(2)]
    result = evaluate(repo, fid, "sql-error", {
        "pairs": samples, "parameter": "q", "location": "query",
        "control_value": "1", "probe_value": SQL_ERROR_PROBE})
    assert result["status"] == "candidate"


def test_expired_identity_is_not_refutation(repo, tmp_path):
    fid = repo.add_finding("auth", "idor")
    samples = [pair(repo, tmp_path, b"owner", b"login", status=(200, 401))]
    assert evaluate(repo, fid, "object-access", {"pairs": samples})["status"] == "candidate"
    assert repo.get_finding(fid)["status"] != "rejected"
