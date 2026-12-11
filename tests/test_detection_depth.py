"""阶段 1 检测能力深度: 报错签名分级 / 成对统计判定 / 编码变形矩阵 / 方言阶梯。

纪律: 每条判定规则都要有**正例**与**噪音负例**成对出现 —— 只测"能报出来"不够,
还要测"噪音不会误报"(见 MIGRATION_ACCEPTANCE.md 的验收规则)。
"""
from __future__ import annotations

from urllib.parse import quote

import pytest

from rangers.core.detection import (
    NOISE_LEN,
    classify_sql_error,
    is_strong_sql_error,
    paired_boolean_verdict,
    paired_delay_signal,
)
from rangers.core.requests import Request, mutate
from rangers.core.validation import _declared_delay_ms, _sql_controls
from rangers.tools.payloadgen import TIME_DELAY_SECONDS, generate, variants


# ---- 报错签名分级 -------------------------------------------------------------

@pytest.mark.parametrize("text,dbms", [
    ("You have an error in your SQL syntax near '1''", "mysql"),
    ("check the manual that corresponds to your MySQL server version", "mysql"),
    ("XPATH syntax error: '~5.7.30'", "mysql"),
    ("sqlite3.OperationalError: unrecognized token: \"'\"", "sqlite"),
    ("ERROR: unterminated quoted string at or near \"'\"", "postgresql"),
    ("Unclosed quotation mark after the character string ''", "mssql"),
    ("ORA-01756: quoted string not properly terminated", "oracle"),
    ("Microsoft OLE DB Provider for SQL Server error '80040e14'", "mssql"),
])
def test_strong_signatures_tell_the_dialect(text, dbms):
    match = classify_sql_error(text)
    assert match.strength == "strong", text
    assert match.dbms == dbms, (text, match.dbms)
    assert match.signature
    assert is_strong_sql_error(text) is True


@pytest.mark.parametrize("text", [
    "Internal Server Error: syntax error occurred while rendering template",
    "Oracle Database 是甲骨文公司推出的关系型数据库管理系统, 本文介绍其历史",
    "database error: cache miss",
    "please check the SQL syntax of your query in the docs",
])
def test_weak_words_alone_never_confirm(text):
    """曾经的实现把 'oracle'/'syntax error' 当签名做整段 in 匹配 → 文档页即假阳性。"""
    match = classify_sql_error(text)
    assert match.strength != "strong", (text, match)
    assert is_strong_sql_error(text) is False
    assert match.dbms is None


def test_plain_response_has_no_signal():
    assert classify_sql_error("<html><body>results for 1</body></html>").strength == "none"
    assert classify_sql_error("").strength == "none"


def test_reflected_payload_is_not_an_error_signal():
    """回显守卫: 目标把我们的 payload 原样吐回来时, 不能判成报错注入。

    没有这道守卫, 任何"把参数回显到页面"的应用都会因为 payload 自带 `updatexml` 而被判成
    报错注入 —— 这是真实踩到的假阳性 (靶机 `/user?id=` 就这么被误判过一次)。
    双重保险: ① `updatexml`/`extractvalue` 这类 **payload 自带的词**不再作为签名
    (报错的判据是引擎措辞 "XPATH syntax error:"); ② 即便将来签名词恰好出现在 payload 里,
    传了 `sent_payload` 时回显守卫也会把它挡掉。
    """
    payload = "1' AND updatexml(1,concat(0x7e,version()),1)-- -"
    reflected = f"<html><body>user profile {payload}</body></html>"
    assert classify_sql_error(reflected).strength != "strong"
    assert classify_sql_error(reflected, sent_payload=payload).strength != "strong"
    # 引擎措辞仍然算 (由 test_engine_error_words_still_confirm 覆盖)


def test_engine_error_words_still_confirm():
    """回显守卫不能把真正的引擎措辞也挡掉。"""
    payload = "1' AND updatexml(1,concat(0x7e,version()),1)-- -"
    real_error = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"
    match = classify_sql_error(real_error, sent_payload=payload)
    assert match.strength == "strong" and match.dbms == "mysql"


def test_injection_agent_uses_strong_only():
    """探测端与严格引擎必须用同一口径 (弱词不算)。"""
    from rangers.agents.injection import _sql_error
    assert _sql_error("ORA-01756: quoted string not properly terminated")
    assert _sql_error("syntax error in template") is None
    assert _sql_error("Oracle Database 是甲骨文公司") is None


def test_injection_judge_ignores_echoed_payload():
    from rangers.agents.injection import _judge_sqli
    from rangers.tools.payloadgen import LabeledPayload
    payload = "1' AND updatexml(1,concat(0x7e,version()),1)-- -"
    samples = {"error": [(LabeledPayload("error", payload),
                          {"text": f"<html>user profile {payload}</html>", "status": 200,
                           "elapsed_ms": 5, "headers": {}, "traffic_id": "t-1"})]}
    verdicts, notes = _judge_sqli(samples, "ok", None)
    assert verdicts["error"] == "negative", notes


# ---- 时延/布尔成对统计 --------------------------------------------------------

def test_paired_delay_confirms_on_stable_signal():
    stats = paired_delay_signal([(10, 1010), (12, 1005), (8, 1015)], declared_delay_ms=1000)
    assert stats["confirmed"] is True
    assert stats["stats"]["pairs"] == 3


def test_paired_delay_rejects_random_latency():
    """噪音负例: 单次采样看起来有延时, 但差值离散 → 不得确认。"""
    stats = paired_delay_signal([(10, 1300), (900, 920), (50, 300)], declared_delay_ms=1000)
    assert stats["confirmed"] is False
    assert "未达" in stats["reason"] or "离散" in stats["reason"]


def test_paired_delay_rejects_globally_slow_site():
    """噪音负例: 站点整体变慢 (控制样本自己就抖) → 不得确认。"""
    stats = paired_delay_signal([(10, 1010), (1500, 1400), (20, 1030)], declared_delay_ms=1000)
    assert stats["confirmed"] is False


def test_paired_delay_requires_enough_samples():
    stats = paired_delay_signal([(10, 1010)], declared_delay_ms=1000)
    assert stats["confirmed"] is False and "样本不足" in stats["reason"]


def test_paired_delay_detection_threshold_is_lower_than_validation():
    """探测初判门槛 (< 声明延时) 与严格验证门槛不同, 但走同一函数与统计口径。"""
    pairs = [(0, 1500), (5, 1520), (8, 1490)]
    assert paired_delay_signal(pairs)["confirmed"] is True                      # 初判: 有任何稳定时延
    assert paired_delay_signal(pairs, declared_delay_ms=5000)["confirmed"] is False  # 严格: 必须对上声明延时


def test_paired_boolean_confirms_on_stable_difference():
    stats = paired_boolean_verdict([("x" * 100, "x" * 60), ("x" * 101, "x" * 59),
                                    ("x" * 100, "x" * 60)])
    assert stats["confirmed"] is True
    assert stats["stats"]["min_diff"] > NOISE_LEN


def test_paired_boolean_rejects_single_noisy_pair():
    """噪音负例: 三组里有一组差异不到噪声下限 → 不得确认。"""
    stats = paired_boolean_verdict([("x" * 100, "x" * 60), ("x" * 100, "x" * 95),
                                    ("x" * 100, "x" * 60)])
    assert stats["confirmed"] is False
    assert "噪声" in stats["reason"]


def test_paired_boolean_rejects_random_page_variation():
    """噪音负例: 页面自身长度就随机 (两侧极差 >= 最小差异) → 不得确认。"""
    stats = paired_boolean_verdict([("x" * 100, "x" * 60), ("x" * 200, "x" * 160),
                                    ("x" * 100, "x" * 60)])
    assert stats["confirmed"] is False
    assert "随机" in stats["reason"]


# ---- 编码/变形矩阵 ------------------------------------------------------------

def test_variants_produce_equivalent_rewrites():
    payload = "1' AND 1=1"
    produced = {item.strategy: item.payload for item in variants(payload)}
    assert produced["case"] == "1' AnD 1=1"                  # 大小写交替
    assert "/**/" in produced["comment"]                      # 注释当空白
    assert produced["url-double"].startswith("1%2527")        # 双重 URL 编码
    assert produced["fullwidth"] != payload and "＇" in produced["fullwidth"]
    assert all(item.strategy == "waf-bypass" or True for item in variants(payload))
    assert all(item.technique == "waf-bypass" for item in variants(payload))
    # 除 hpp (请求级变形, payload 不变) 外, 任何变形都必须与原文不同
    assert all(item.payload != payload for item in variants(payload) if item.strategy != "hpp")


def test_variants_never_realphabetize_non_keywords():
    """大小写变形只针对 SQL 关键字, 不能把参数值也改了。"""
    item = next(v for v in variants("abcXYZ AND 1=1") if v.strategy == "case")
    assert item.payload.startswith("abcXYZ ")


def test_hpp_variant_keeps_payload_and_marks_strategy():
    item = next(v for v in variants("1' AND 1=1") if v.strategy == "hpp")
    assert item.payload == "1' AND 1=1"      # 变形发生在请求层, 不在 payload 上
    assert item.technique == "waf-bypass"


def test_hpp_duplicates_the_query_parameter(tmp_path):
    from rangers.agents.domain import duplicate_query_param
    request = Request("GET", "http://t/s?q=1&r=2")
    duplicated = duplicate_query_param(request, "q", "1' AND 1=1")
    pairs = [part.split("=", 1) for part in duplicated.url.split("?", 1)[1].split("&")]
    assert [k for k, _ in pairs].count("q") == 2      # 同名参数出现两次
    assert pairs[0][1] == "1"                          # 原值保留在前
    assert pairs[-1][1] == quote("1' AND 1=1", safe="")  # payload 在后


# ---- 方言阶梯 ----------------------------------------------------------------

@pytest.mark.parametrize("dbms,zero,delay", [
    ("postgresql", "pg_sleep(0)", "pg_sleep(5)"),
    ("mssql", "WAITFOR DELAY '0:0:0'", "WAITFOR DELAY '0:0:5'"),
    ("oracle", "receive_message(('a'),0)", "receive_message(('a'),5)"),
])
def test_dialect_time_pairs_are_ordered_control_then_probe(dbms, zero, delay):
    """成对样本的约定是偶数下标=control、奇数下标=probe; 方言片段顺序写反会静默失效
    (差值变成负数, 判定永远不成立) —— 所以这里锁死顺序。"""
    time_payloads = [item for item in generate("sqli", dbms=dbms) if item.technique == "time"]
    assert [item.role for item in time_payloads] == ["control", "probe"]
    assert zero in time_payloads[0].payload
    assert delay in time_payloads[1].payload


def test_unknown_or_mysql_dbms_falls_back_to_default_ladder():
    default = [item.payload for item in generate("sqli")]
    for dbms in (None, "unknown", "mysql"):
        assert [item.payload for item in generate("sqli", dbms=dbms)] == default


def test_default_time_pairs_use_declared_delay():
    time_payloads = [item for item in generate("sqli") if item.technique == "time"]
    assert f"SLEEP({TIME_DELAY_SECONDS})" in time_payloads[1].payload
    assert "SLEEP(0)" in time_payloads[0].payload


def test_validation_accepts_dialect_zero_delay_control():
    """严格引擎的时延对照必须认方言写法 (不能写死 MySQL 的 SLEEP(0))。"""
    assert _declared_delay_ms("1' AND WAITFOR DELAY '0:0:5'--") == 5000
    assert _declared_delay_ms("1' AND pg_sleep(2)--") == 2000
    assert _declared_delay_ms("1' AND SLEEP(0)-- -") == 0

    evidence = {"parameter": "q", "location": "query",
                "control_value": "1' AND WAITFOR DELAY '0:0:0'--",
                "probe_value": "1' AND WAITFOR DELAY '0:0:5'--",
                "delay_ms": 5000}
    base = Request("GET", "http://t/s?q=" + quote(evidence["control_value"], safe=""))
    probe = mutate(base, "query", "q", evidence["probe_value"])
    pairs = [[{"request": base.as_dict()}, {"request": probe.as_dict()}]]
    assert _sql_controls(pairs, evidence, timed=True) is True


def test_validation_rejects_mismatched_delay():
    evidence = {"parameter": "q", "location": "query",
                "control_value": "SLEEP(0)", "probe_value": "SLEEP(5)", "delay_ms": 1000}
    base = Request("GET", "http://t/s?q=SLEEP%280%29")
    probe = mutate(base, "query", "q", evidence["probe_value"])
    pairs = [[{"request": base.as_dict()}, {"request": probe.as_dict()}]]
    assert _sql_controls(pairs, evidence, timed=True) is False   # 声明 1000ms 但 payload 是 5s
