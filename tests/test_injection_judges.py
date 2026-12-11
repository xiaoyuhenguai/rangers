"""注入判定的接线: 拦截类响应不进阴性样本 / XSS 只在可执行上下文判阳性 / 签名分级生效。

这些是 `agents/injection.py` 与三个检测模块(wafdetect / xsscontext / detection)之间的
契约 —— 模块各自有测试, 这里测的是"接对了没有"。
"""
from __future__ import annotations

from rangers.agents.injection import _blocks_testing, _judge_sqli, _judge_xss, _waf_detect
from rangers.tools.payloadgen import LabeledPayload
from rangers.tools.wafdetect import detect


def _lp(technique: str, payload: str, role: str = "") -> LabeledPayload:
    return LabeledPayload(technique, payload, role=role)


def _res(text: str, status: int = 200, elapsed: int = 10, headers: dict | None = None) -> dict:
    return {"text": text, "status": status, "elapsed_ms": elapsed,
            "headers": headers or {}, "traffic_id": "t-1"}


# ---- 拦截类响应 --------------------------------------------------------------

def test_bare_403_blocks_testing_without_being_reported_as_waf():
    """裸 403: 不误报 WAF (否则所有站点都被标成有防护), 但绝不能当成"没漏洞"的证据。"""
    verdict = _waf_detect(_res("Forbidden", status=403), _res("ok"))
    assert verdict.present is False
    assert verdict.retryable is True
    assert _blocks_testing(verdict) is True


def test_sql_error_response_is_not_a_block():
    """500 + SQL 报错是**漏洞信号**, 不是拦截 —— 误判会把它排除出样本。"""
    verdict = _waf_detect(_res("sqlite3.OperationalError: unrecognized token", status=500),
                          _res("ok"))
    assert _blocks_testing(verdict) is False


def test_normal_response_is_not_a_block():
    assert _blocks_testing(_waf_detect(_res("results for 1"), _res("results for 1"))) is False


def test_cloudflare_challenge_is_a_block():
    verdict = _waf_detect(_res("Just a moment...", status=403, headers={"cf-ray": "abc"}), _res("ok"))
    assert verdict.present is True
    assert verdict.vendor == "cloudflare"
    assert _blocks_testing(verdict) is True


# ---- 网关错误页不能当阴性样本 --------------------------------------------------

def test_gateway_error_without_db_error_is_inconclusive():
    """502/504 网关错误页什么都没证明: 拿它当 negative 等于把"站点坏了"记成"没漏洞"。"""
    from rangers.agents.injection import _inconclusive_reason
    from rangers.tools.payloadgen import LabeledPayload
    lp = LabeledPayload("quote", "'")
    reason = _inconclusive_reason(_res("<html>502 Bad Gateway</html>", status=502), lp)
    assert reason and "网关错误" in reason


def test_gateway_error_with_sql_error_stays_conclusive():
    """报错注入经常就是 500 —— 5xx 里含数据库报错是漏洞信号, 不能当网关错误排除。"""
    from rangers.agents.injection import _inconclusive_reason
    from rangers.tools.payloadgen import LabeledPayload
    lp = LabeledPayload("error", "1' AND updatexml(1,concat(0x7e,version()),1)-- -")
    body = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"
    assert _inconclusive_reason(_res(body, status=500), lp) is None


def test_normal_and_404_responses_are_conclusive():
    from rangers.agents.injection import _inconclusive_reason
    from rangers.tools.payloadgen import LabeledPayload
    lp = LabeledPayload("quote", "'")
    assert _inconclusive_reason(_res("results for 1"), lp) is None
    assert _inconclusive_reason(_res("not found", status=404), lp) is None


def test_waf_bypass_inapplicable_when_no_waf_observed():
    verdicts, notes = _judge_sqli({"quote": [(_lp("quote", "'"), _res("ok"))]}, "ok", None)
    assert verdicts["waf-bypass"] == "inapplicable"
    assert "未观测到" in notes["waf-bypass"]


def test_waf_bypass_positive_when_variant_penetrates():
    samples = {
        "quote": [(_lp("quote", "'"), _res("Forbidden", status=403, headers={"cf-ray": "abc"}))],
        "waf-bypass": [(_lp("waf-bypass", "1'/**/AND/**/1=1"),
                        _res("You have an error in your SQL syntax"))],
    }
    waf = detect(status=403, headers={"cf-ray": "abc"}, body="Just a moment...")
    verdicts, notes = _judge_sqli(samples, "ok", waf)
    assert verdicts["waf-bypass"] == "positive"
    assert "穿透" in notes["waf-bypass"]


def test_waf_bypass_blocked_when_all_variants_intercepted():
    samples = {"quote": [(_lp("quote", "'"), _res("Forbidden", status=403))]}
    waf = detect(status=403, headers={"cf-ray": "abc"}, body="Just a moment...")
    verdicts, notes = _judge_sqli(samples, "ok", waf)
    assert verdicts["waf-bypass"] == "blocked"
    assert notes["waf-bypass"]


# ---- 签名分级 ----------------------------------------------------------------

def test_strong_signature_makes_the_technique_positive():
    samples = {"quote": [(_lp("quote", "'"),
                          _res("ORA-01756: quoted string not properly terminated"))]}
    verdicts, notes = _judge_sqli(samples, "ok", None)
    assert verdicts["quote"] == "positive"
    assert "强报错签名" in notes["quote"]


def test_weak_words_do_not_make_it_positive():
    samples = {"quote": [(_lp("quote", "'"), _res("syntax error while rendering template"))]}
    verdicts, notes = _judge_sqli(samples, "ok", None)
    assert verdicts["quote"] == "negative"
    assert "弱特征" in notes["quote"]


def test_boolean_needs_all_pairs_to_agree():
    """三组成对里只要有一组差异不到噪声下限, 整体不成立 (不允许"三组里成立两组")。"""
    samples = {"boolean": [
        (_lp("boolean", "1 AND 1=1", "control"), _res("x" * 100)),
        (_lp("boolean", "1 AND 1=2", "probe"), _res("x" * 60)),
        (_lp("boolean", "1' AND '1'='1", "control"), _res("x" * 100)),
        (_lp("boolean", "1' AND '1'='2", "probe"), _res("x" * 60)),
        (_lp("boolean", "1 AND 1=1-- -", "control"), _res("x" * 100)),
        (_lp("boolean", "1 AND 1=2-- -", "probe"), _res("x" * 95)),   # 差异不足噪声下限
    ]}
    verdicts, notes = _judge_sqli(samples, "ok", None)
    assert verdicts["boolean"] == "negative"
    assert "噪声" in notes["boolean"]


def test_boolean_needs_enough_pairs():
    samples = {"boolean": [
        (_lp("boolean", "1 AND 1=1", "control"), _res("x" * 100)),
        (_lp("boolean", "1 AND 1=2", "probe"), _res("x" * 60)),
    ]}
    verdicts, notes = _judge_sqli(samples, "ok", None)
    assert verdicts["boolean"] == "negative"
    assert "样本不足" in notes["boolean"]


def test_time_needs_stable_paired_delay():
    samples = {"time": [
        (_lp("time", "SLEEP(0)", "control"), _res("ok", elapsed=5)),
        (_lp("time", "SLEEP(5)", "probe"), _res("ok", elapsed=1500)),
        (_lp("time", "SLEEP(0)", "control"), _res("ok", elapsed=6)),
        (_lp("time", "SLEEP(5)", "probe"), _res("ok", elapsed=1520)),
        (_lp("time", "SLEEP(0)", "control"), _res("ok", elapsed=4)),
        (_lp("time", "SLEEP(5)", "probe"), _res("ok", elapsed=1490)),
    ]}
    verdicts, notes = _judge_sqli(samples, "ok", None)
    assert verdicts["time"] == "positive"
    assert "中位延时差" in notes["time"]


# ---- XSS 上下文 --------------------------------------------------------------

def test_xss_raw_reflection_in_html_text_is_positive():
    samples = {"reflected": [(_lp("reflected", "<script>alert(1)</script>"),
                              _res("<html>results for <script>alert(1)</script></html>"))]}
    verdicts, notes = _judge_xss(samples)
    assert verdicts["reflected"] == "positive"
    assert "html-text" in notes["reflected"]


def test_xss_entity_encoded_reflection_is_negative():
    """实体化反射看着"反射了", 浏览器不会执行 —— 旧的字面串匹配在这两种情形之间无从区分。"""
    body = "<html>results for &lt;script&gt;alert(1)&lt;/script&gt;</html>"
    samples = {"reflected": [(_lp("reflected", "<script>alert(1)</script>"), _res(body))]}
    verdicts, notes = _judge_xss(samples)
    assert verdicts["reflected"] == "negative"
    assert "不可执行" in notes["reflected"]


def test_xss_bare_text_reflection_is_not_positive():
    """裸文本反射 (payload 不含可执行结构) 不是 XSS —— xsscontext 的收紧行为。"""
    samples = {"reflected": [(_lp("reflected", "1"), _res("<html>results for 1</html>"))]}
    verdicts, _ = _judge_xss(samples)
    assert verdicts["reflected"] == "negative"


def test_xss_quoted_attribute_reflection_needs_breakout():
    payload = '" onmouseover=alert(1) x="'
    body = f'<input type=text value="{payload}">'
    samples = {"reflected": [(_lp("reflected", payload), _res(body))]}
    verdicts, notes = _judge_xss(samples)
    assert verdicts["reflected"] == "positive"
    assert "attr-quoted-double" in notes["reflected"]


def test_xss_dom_is_always_inapplicable():
    samples = {"dom": [(_lp("dom", "#<img src=x onerror=alert(1)>"), _res("ok"))]}
    verdicts, notes = _judge_xss(samples)
    assert verdicts["dom"] == "inapplicable"
    assert "browser_verify_xss" in notes["dom"]


def test_context_payloads_when_generic_payload_needs_breakout():
    """通用 payload 落在双引号属性里无效 → 按落点生成"先闭合"的 payload 再试。"""
    from rangers.agents.injection import _context_payloads, _load_xss_analyzer
    payload = "<script>alert(1)</script>"          # 属性里不可能执行
    body = f'<input type=text value="{payload}">'
    samples = {"reflected": [(_lp("reflected", payload), _res(body))]}
    plan = _context_payloads(samples, _load_xss_analyzer())
    assert plan, "应当给出按落点生成的候选 payload"
    assert all(item.technique == "filter-bypass" for item in plan)
    assert any('"' in item.payload for item in plan), [item.payload for item in plan]


def test_context_payloads_empty_when_reflection_already_executable():
    from rangers.agents.injection import _context_payloads, _load_xss_analyzer
    payload = "<img src=x onerror=alert(1)>"
    body = f"<html>results for {payload}</html>"
    samples = {"reflected": [(_lp("reflected", payload), _res(body))]}
    assert _context_payloads(samples, _load_xss_analyzer()) == []


def test_context_payloads_empty_when_no_reflection():
    from rangers.agents.injection import _context_payloads, _load_xss_analyzer
    samples = {"reflected": [(_lp("reflected", "<img src=x onerror=alert(1)>"),
                              _res("<html>nothing here</html>"))]}
    assert _context_payloads(samples, _load_xss_analyzer()) == []


# ---- 方言指纹接线 ------------------------------------------------------------

def test_dialect_fingerprint_switches_on_strong_evidence():
    from rangers.agents.injection import _fingerprint_dbms
    dbms, signals = _fingerprint_dbms(["ERROR: unterminated quoted string at or near \"'\""], None)
    assert dbms == "postgresql" and signals


def test_dialect_fingerprint_rejects_bare_version_string():
    """裸版本号是 medium 置信度但不是报错页证据 → 不足以把整条阶梯换掉。"""
    from rangers.agents.injection import _fingerprint_dbms
    dbms, _ = _fingerprint_dbms(["build info: 3.45.1"], None)
    assert dbms is None


def test_dialect_fingerprint_ignores_framework_hints():
    from rangers.agents.injection import _fingerprint_dbms
    dbms, _ = _fingerprint_dbms(["hello"], {"x-powered-by": "PHP/7.4"})
    assert dbms is None


def test_sqlite_ladder_skips_note_only_error_based():
    """sqlite 的 error_based 是"无经典报错注入"的说明文字, 不能拼进 payload。"""
    from rangers.tools.payloadgen import ladder
    techniques = {technique for technique, _ in ladder("sqli", dbms="sqlite")}
    assert "error" not in techniques
    assert {"quote", "boolean", "time"} <= techniques
