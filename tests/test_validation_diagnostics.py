"""验收失败时, 理由必须"照着能改" —— 不能只剩一个字段名或一句泛泛而谈。

真实事故: `owner_pointer="/code"` 撞上响应信封的 `code:0`, 判据把它当成本租户,
之后不管改什么都报同一句 "Session identity is not bound to the baseline tenant";
`_pointer` 抛的 KeyError 又被兜成 candidate, reason 只有 `'code'`。
模型因此连续 6 轮换 identity 格式, 每轮都在同一个坑里。
"""
from __future__ import annotations

import json

import pytest

from rangers.core.requests import Request
from rangers.core.state import StateRepo
from rangers.core.traffic import persist_exchange
from rangers.core.validation import (
    _mutation_pairs_problem,
    _read,
    evaluate,
)


@pytest.fixture()
def repo(tmp_path):
    value = StateRepo(tmp_path / "s.sqlite")
    yield value
    value.close()


def _record(repo, ws, body: dict, *, url="http://t/list?page=1") -> str:
    request = Request("GET", url, (("Host", "t"),), b"", "qa", None)
    return persist_exchange(repo, ws, request, status=200,
                            response_body=json.dumps(body).encode())


def _pairs(repo, ws, count=3):
    return [(_read(repo, _record(repo, ws, {"rows": [1], "total": 1})),
             _read(repo, _record(repo, ws, {"rows": [], "total": 0})))
            for _ in range(count)]


def _evidence(repo, ws):
    return {"pairs": [[a["traffic"], b["traffic"]] for a, b in _pairs(repo, ws)],
            "result_pointer": "/rows",
            "parameter": "page", "location": "query",
            "control_value": "1", "probe_value": "2"}


def test_bad_result_pointer_names_the_path_and_shape(repo, tmp_path):
    """路径写错 → reason 里要有指针、错误类型、响应顶层键 (以前只有 "'data'")。"""
    fid = repo.add_finding("布尔盲注", "sqli")
    evidence = _evidence(repo, tmp_path)
    evidence["result_pointer"] = "/data/rows"
    result = evaluate(repo, fid, "sql-boolean", evidence)
    assert result["status"] == "candidate"
    reason = result["reason"]
    assert "/data/rows" in reason and "KeyError" in reason
    assert "{rows, total}" in reason          # 响应形状: 一眼看出该写 /rows


def test_mutation_problem_names_the_pair_and_the_field(repo, tmp_path):
    """单变量配对不成立时, 说清是哪一组、哪个字段、为什么。"""
    pairs = _pairs(repo, tmp_path, count=1)
    evidence = {"parameter": "page", "location": "query",
                "control_value": "1", "probe_value": "2"}

    problem = _mutation_pairs_problem(pairs, evidence)
    assert problem and "pair #0" in problem and "`page`" in problem

    evidence["parameter"] = "nope"
    problem = _mutation_pairs_problem(pairs, evidence)
    assert problem and "not found" in problem and "nope" in problem


def test_mutation_problem_flags_probe_that_changed_more_than_one_field(repo, tmp_path):
    """探针请求除了那个参数还改了别的 → 不是单变量, 要说出来。"""
    baseline = _read(repo, _record(repo, tmp_path, {"rows": []},
                                   url="http://t/list?page=1"))
    probe = _read(repo, _record(repo, tmp_path, {"rows": []},
                                url="http://t/list?page=2&size=99"))
    evidence = {"parameter": "page", "location": "query",
                "control_value": "1", "probe_value": "2"}
    problem = _mutation_pairs_problem([(baseline, probe)], evidence)
    assert problem and "other fields differ" in problem


def test_tenant_isolation_reports_mutation_problem_verbatim(repo, tmp_path):
    """tenant-isolation 的拒稿理由要带上具体原因, 不是一句"必须只改一个参数"。"""
    pairs = [[a["traffic"], b["traffic"]] for a, b in _pairs(repo, tmp_path, count=2)]
    fid = repo.add_finding("跨租户读取", "idor")
    evidence = {"pairs": pairs, "parameter": "keywords.code", "location": "json",
                "control_value": "own", "probe_value": "other",
                "identity_traffic": pairs[0][0]}
    result = evaluate(repo, fid, "tenant-isolation", evidence)
    assert result["status"] == "candidate"
    assert "pair #0" in result["reason"]


def test_replay_targets_includes_terminated_without_independent_replay(repo):
    """已判 confirmed 但只有 agent 自己那份记录 → 仍要进独立重放队列。

    否则报告门禁说"缺独立重放", 而验证阶段只挑 candidate, 这个 finding 就永远
    卡在两者之间 (实测: 人工确认的那条会堵死报告导出)。
    """
    from rangers.agents.verification import replay_targets

    done = repo.add_finding("已确认的越权", "idor")
    repo.record_verification(done, "tenant-isolation", "confirmed", "ok", evaluator="agent")
    repo.update_finding(done, status="confirmed")
    replayed = repo.add_finding("已独立重放的", "idor")
    repo.record_verification(replayed, "tenant-isolation", "confirmed", "ok",
                             evaluator="independent-replay")
    repo.update_finding(replayed, status="confirmed")
    pending = repo.add_finding("候选", "idor")

    ids = {f["id"] for f in replay_targets(repo)}
    assert done in ids and pending in ids and replayed not in ids


def test_reason_key_ignores_volatile_details():
    """熔断按"稳定半句"计相同原因 —— 文案里带了流量 id/读到的值时也要能熔断。"""
    from rangers.agent_chat.graph import _reason_key

    a = ("Session identity is not bound to the baseline tenant — identity traffic "
         "t-ad98e1 at '/data/data/0/code' → '41fef2'")
    b = ("Session identity is not bound to the baseline tenant — identity traffic "
         "t-c5565d at '/data/data/0/code' → 'ffff'")
    assert _reason_key(a) == _reason_key(b)
    assert _reason_key(a) != _reason_key(
        "Probe returned no records from the other tenant — resource_pointer '/x' → 0")
