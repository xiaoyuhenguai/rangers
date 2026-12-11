"""rangers/tools/xsscontext.py 的行为契约测试。

覆盖三类东西:
  1. 正例: 反射落点的上下文识别 (HTML 文本 / 属性 / JS 串 / textarea / 注释 / JSON / CSS);
  2. 噪音负例: 没反射 / 实体化 / URL 编码 / 只反射片段 / 混合编码 —— 逐个断言 executable is False,
     避免"能匹配上字面串就报可利用"的老毛病;
  3. 契约: 纯函数 (确定性、不改入参)、payload_plan 的分层语义、多处反射取最可利用的一处。
"""

from __future__ import annotations

from rangers.tools import xsscontext
from rangers.tools.xsscontext import Reflection, analyze, payload_plan

IMG = "<img src=x onerror=alert(1)>"
SVG = "<svg onload=alert(1)>"


# --------------------------------------------------------------------------------------
# 正例: 落点上下文
# --------------------------------------------------------------------------------------

def test_html_text_raw_is_executable():
    body = f"<html><body><div>{IMG}</div></body></html>"
    ref = analyze(body, IMG)
    assert ref.found is True
    assert ref.context == "html-text"
    assert ref.encoding == "raw"
    assert ref.executable is True
    assert ref.break_out_of is None
    assert IMG in ref.suggestions
    assert payload_plan(ref) == ref.suggestions
    assert ref.index == body.index(IMG)
    assert ref.coverage == 1.0


def test_plain_text_is_not_misjudged_as_js_inline():
    """需求 1 的核心: 出现在 <script> 之外的普通文本里, 不能判成 js-inline。"""
    body = "<html><body><p>alert(1)</p></body></html>"
    ref = analyze(body, "alert(1)")
    assert ref.context == "html-text"
    assert ref.encoding == "raw"
    # 只是普通文本, 没有可执行标签 => 保守判不可执行
    assert ref.executable is False
    assert ref.suggestions  # 但还是要给出该上下文可用的 payload


def test_attribute_double_quoted_reflection():
    payload = '">' + IMG                       # 自带引号 => 已经闭合属性值
    body = f'<input type="text" value="{payload}" autocomplete="off">'
    ref = analyze(body, payload)
    assert ref.context == "attr-quoted-double"
    assert ref.encoding == "raw"
    assert ref.executable is True
    assert ref.break_out_of == '"'
    assert ref.attribute == "value"
    assert '" onmouseover=alert(1) x="' in ref.suggestions
    assert '"><img src=x onerror=alert(1)>' in ref.suggestions


def test_attribute_double_quoted_without_breakout_needs_quote():
    body = '<input value="zzz123">'
    ref = analyze(body, "zzz123")
    assert ref.context == "attr-quoted-double"
    assert ref.executable is False
    assert ref.break_out_of == '"'
    # 合成的 plan 必须带上闭合引号, 且不会重复前缀
    plan = payload_plan(ref)
    assert '" onmouseover=alert(1) x="' in plan
    assert not any(item.startswith('""') for item in plan)


def test_attribute_single_quoted_reflection():
    body = f"<input value='{IMG}'>"
    ref = analyze(body, IMG)
    assert ref.context == "attr-quoted-single"
    assert ref.break_out_of == "'"
    assert "' onmouseover=alert(1) x='" in ref.suggestions


def test_attribute_unquoted_reflection():
    body = '<input value=zzz123>'
    ref = analyze(body, "zzz123")
    assert ref.context == "attr-unquoted"
    assert ref.executable is False
    assert ref.break_out_of == " "
    assert " onmouseover=alert(1) x=" in ref.suggestions


def test_event_handler_attribute_is_executable_without_breakout():
    body = f'<img src=x onerror="{IMG}">'
    ref = analyze(body, IMG)
    assert ref.context == "attr-quoted-double"
    assert ref.attribute == "onerror"
    assert ref.attribute_executable is True
    assert ref.executable is True
    assert "alert(1)" in ref.suggestions


def test_javascript_url_attribute_is_executable():
    body = '<a href="javascript:alert(1)">click</a>'
    ref = analyze(body, "javascript:alert(1)")
    assert ref.context == "attr-quoted-double"
    assert ref.attribute == "href"
    assert ref.attribute_executable is True
    assert ref.executable is True


def test_new_event_attribute_inside_tag_is_executable():
    body = "<div onmouseover=alert(1)>x</div>"
    ref = analyze(body, "onmouseover=alert(1)")
    assert ref.context == "tag-attribute"
    assert ref.executable is True
    assert ref.break_out_of == ">"


def test_script_single_quoted_string_needs_breakout():
    body = f"<script>var a = '{IMG}';</script>"
    ref = analyze(body, IMG)
    assert ref.context == "js-string-single"
    assert ref.encoding == "raw"
    # 需求 2: 落在 js 字符串里且 payload 没闭合 => executable=False, 但 evidence 说明"需闭合后可能可利用"
    assert ref.executable is False
    assert ref.break_out_of == "'"
    assert "需闭合" in ref.evidence
    assert "';alert(1);//" in ref.suggestions
    assert "';alert(1);//" in payload_plan(ref)


def test_script_single_quoted_string_with_quote_is_executable():
    body = "<script>var a = '';alert(1);//';</script>"
    ref = analyze(body, "';alert(1);//")
    assert ref.context == "js-string-single"
    assert ref.executable is True
    assert ref.break_out_of == "'"


def test_script_double_quoted_string():
    body = f'<script>var a = "{IMG}";</script>'
    ref = analyze(body, IMG)
    assert ref.context == "js-string-double"
    assert ref.executable is False
    assert ref.break_out_of == '"'
    assert '";alert(1);//' in ref.suggestions


def test_script_inline_code_is_executable():
    body = "<script>var a = alert(1);</script>"
    ref = analyze(body, "alert(1)")
    assert ref.context == "js-inline"
    assert ref.executable is True
    assert ref.break_out_of is None


def test_script_inline_plain_text_is_not_executable():
    """落在 <script> 里但 payload 不像可执行 JS (裸文本) => 保守判不可执行。"""
    body = "<script>var a = 1; zzz123</script>"
    ref = analyze(body, "zzz123")
    assert ref.context == "js-inline"
    assert ref.encoding == "raw"
    assert ref.executable is False
    assert "alert(1)" in ref.suggestions


def test_textarea_reflection_needs_close_tag():
    body = f"<textarea>{IMG}</textarea>"
    ref = analyze(body, IMG)
    assert ref.context == "textarea"
    assert ref.executable is False
    assert ref.break_out_of == "</textarea>"
    assert "</textarea><img src=x onerror=alert(1)>" in ref.suggestions
    assert "</textarea><img src=x onerror=alert(1)>" in payload_plan(ref)


def test_textarea_reflection_with_close_tag_is_executable():
    payload = "</textarea>" + IMG
    body = f"<textarea>{payload}</textarea>"
    ref = analyze(body, payload)
    assert ref.context == "textarea"
    assert ref.executable is True


def test_title_reflection():
    body = f"<title>{IMG}</title>"
    ref = analyze(body, IMG)
    assert ref.context == "title"
    assert ref.break_out_of == "</title>"
    assert ref.executable is False


def test_comment_reflection_needs_arrow():
    body = "<!-- zzz123 --><p>ok</p>"
    ref = analyze(body, "zzz123")
    assert ref.context == "comment"
    assert ref.executable is False
    assert ref.break_out_of == "-->"
    assert "--><img src=x onerror=alert(1)>" in ref.suggestions
    assert "--><img src=x onerror=alert(1)>" in payload_plan(ref)


def test_comment_reflection_with_arrow_is_executable():
    payload = "-->" + IMG                      # 自带 --> => 已经跳出注释
    body = f"<!-- {payload} --><p>ok</p>"
    ref = analyze(body, payload)
    assert ref.context == "comment"
    assert ref.executable is True


def test_css_reflection():
    body = "<style>body{color:zzz123}</style>"
    ref = analyze(body, "zzz123")
    assert ref.context == "css"
    assert ref.executable is False
    assert ref.break_out_of == "</style>"
    assert "</style><img src=x onerror=alert(1)>" in ref.suggestions


def test_json_response_reflection():
    body = '{"query": "zzz123<script>alert(1)</script>", "ok": true}'
    ref = analyze(body, "zzz123<script>alert(1)</script>")
    assert ref.context == "json-value"
    assert ref.encoding == "raw"
    # 独立 JSON 文档自身不会执行 (要消费端渲染), 但落点与候选片段要指对
    assert ref.executable is False
    assert "</script><img src=x onerror=alert(1)>" in ref.suggestions


def test_html_embedded_json_script_reflection():
    payload = "</script>" + IMG
    body = f'<script type="application/json">{{"q": "{payload}"}}</script>'
    ref = analyze(body, payload)
    assert ref.context == "json-value"
    assert ref.executable is True
    assert ref.break_out_of == "</script>"


# --------------------------------------------------------------------------------------
# 噪音负例
# --------------------------------------------------------------------------------------

def test_not_reflected_at_all():
    body = "<html><body><p>nothing to see here</p></body></html>"
    ref = analyze(body, IMG)
    assert ref.found is False
    assert ref.context is None
    assert ref.encoding == "absent"
    assert ref.executable is False
    assert ref.break_out_of is None
    assert ref.suggestions == []
    assert payload_plan(ref) == []
    assert "未反射" in ref.evidence


def test_html_entity_encoded_reflection_is_inert():
    body = "<div>&lt;img src=x onerror=alert(1)&gt;</div>"
    ref = analyze(body, IMG)
    assert ref.found is True
    assert ref.encoding == "html-entity"
    assert ref.executable is False
    assert ref.decoded_only is True
    assert payload_plan(ref) == []
    assert "实体化" in ref.evidence


def test_url_encoded_reflection_is_inert():
    body = "<p>%3Cimg%20src%3Dx%20onerror%3Dalert%281%29%3E</p>"
    ref = analyze(body, IMG)
    assert ref.found is True
    assert ref.encoding == "url-encoded"
    assert ref.executable is False
    assert payload_plan(ref) == []


def test_js_escaped_reflection_is_inert():
    body = "<script>var a = '\\x3cimg src=x onerror=alert(1)\\x3e';</script>"
    ref = analyze(body, IMG)
    assert ref.found is True
    assert ref.encoding == "js-escaped"
    assert ref.executable is False


def test_partial_fragment_only_is_not_a_reflection():
    """只反射了 payload 里的一小段 (例如那个 1) => 不算反射。"""
    body = "<html><body>just 1 here</body></html>"
    ref = analyze(body, "<script>alert(1)</script>")
    assert ref.found is False
    assert ref.context is None
    assert ref.encoding == "absent"
    assert ref.executable is False


def test_partial_known_substring_is_not_a_reflection():
    """正文里恰好含 payload 的一小段 (onerror=alert(1), 占比 57%) => 仍不算反射。"""
    body = "<div>onerror=alert(1)</div>"
    ref = analyze(body, IMG)
    assert ref.found is False
    assert ref.encoding == "absent"
    assert ref.executable is False


def test_mixed_encoding_is_marked_mixed_and_inert():
    """`<` 被实体化但属性没编码, 且尾部缺一个字符 => encoding=mixed, 不可执行。"""
    body = "<div>&lt;img src=x onerror=alert(1)</div>"
    ref = analyze(body, IMG)
    assert ref.found is True
    assert ref.encoding == "mixed"
    assert ref.executable is False
    assert ref.coverage < 1.0
    assert payload_plan(ref) == []
    assert "部分" in ref.evidence or "片段" in ref.evidence


def test_multiple_encodings_in_one_reflection_is_mixed():
    """同一段 payload 里 `<` 被实体化、`"` 被 URL 编码 => 形态混用 => mixed。"""
    payload = '<img src="x" onerror=alert(1)>'
    body = '<div>&lt;img src=%22x%22 onerror=alert(1)></div>'
    ref = analyze(body, payload)
    assert ref.found is True
    assert ref.encoding == "mixed"
    assert ref.executable is False


def test_empty_payload_is_absent_not_crash():
    ref = analyze("<html></html>", "")
    assert ref.found is False
    assert ref.encoding == "absent"
    assert ref.executable is False
    assert isinstance(ref, Reflection)


# --------------------------------------------------------------------------------------
# 契约: 确定性 / 不改入参 / 取最可利用的一处 / marker
# --------------------------------------------------------------------------------------

def test_analyze_is_deterministic_and_does_not_mutate_inputs():
    body = f'<input value="{IMG}"><textarea>{IMG}</textarea>'
    payload = IMG
    body_copy, payload_copy = str(body), str(payload)
    first = analyze(body, payload)
    second = analyze(body, payload)
    assert first == second
    assert body == body_copy and payload == payload_copy
    # 返回的 suggestions 必须是新列表: 调用方改了不会污染下一次判定
    first.suggestions.append("junk")
    assert "junk" not in analyze(body, payload).suggestions


def test_best_occurrence_is_preferred():
    """同一 payload 反射两处 (注释里 + 文本里) => 取更可直接利用的那一处。"""
    body = f"<!-- {IMG} --><p>{IMG}</p>"
    ref = analyze(body, IMG)
    assert ref.context == "html-text"
    assert ref.executable is True
    assert ref.index == body.rindex(IMG)
    assert "2 处" in ref.evidence


def test_marker_assisted_locating():
    """payload 里的 marker 区被服务端改写时, 用前后缀通配仍能定位落点。"""
    body = "<div><img src=x onerror=alert(8f3a1c)></div>"
    ref = analyze(body, "<img src=x onerror=alert(MARKER)>", marker="MARKER")
    assert ref.found is True
    assert ref.marker_used is True
    assert ref.context == "html-text"
    assert ref.executable is True
    assert "marker" in ref.evidence
    assert "8f3a1c" in ref.reflection


def test_context_values_are_within_declared_enum():
    samples = [
        ("<p>" + IMG + "</p>", IMG),
        ('<input value="' + IMG + '">', IMG),
        ("<script>var a = '" + IMG + "';</script>", IMG),
        ("<!-- " + IMG + " -->", IMG),
        ("<textarea>" + IMG + "</textarea>", IMG),
        ('{"q": "' + IMG + '"}', IMG),
        ("<style>a{b:" + IMG + "}</style>", IMG),
    ]
    for body, payload in samples:
        ref = analyze(body, payload)
        assert ref.context in xsscontext.CONTEXTS, (body, ref.context)
        assert ref.encoding in xsscontext.ENCODINGS, (body, ref.encoding)
        assert ref.evidence


def test_suggestions_are_context_specific_and_breakout_prefixed():
    """payload_plan 的合成规则: 已自带闭合前缀的片段不要重复前缀。"""
    body = "<script>var a = 'zzz123';</script>"
    ref = analyze(body, "zzz123")
    plan = payload_plan(ref)
    assert plan[0] == "';alert(1);//"
    assert plan == list(dict.fromkeys(plan))          # 去重保序
    assert payload_plan(analyze(body, "zzz123")).count("';alert(1);//") == 1
