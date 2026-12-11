"""自定义厂商的接口协议 (wire_api): chat/completions vs OpenAI Responses。"""
from __future__ import annotations

from rangers.config import LLMProvider, RangersConfig
from rangers.llm import provider_store as ps
from rangers.llm.factory import build_model, get_model_by_spec


def _isolate(monkeypatch, tmp_path):
    home = tmp_path / "home"
    monkeypatch.setattr(ps, "STORE_DIR", home)
    monkeypatch.setattr(ps, "STORE_PATH", home / "llm-providers.json")


def test_build_model_respects_wire_api():
    relay = LLMProvider(url="https://zrocode.cc/v1", api_key="sk-x",
                        model="gpt-5.6-sol", wire_api="responses",
                        reasoning_effort="xhigh")
    model = build_model(relay, "gpt-5.6-sol", api_key="sk-x")
    assert model.use_responses_api is True
    assert model.reasoning_effort == "xhigh"
    assert model.model_name == "gpt-5.6-sol"
    assert type(model).__name__ == "ChatResponses"

    plain = LLMProvider(url="https://api.deepseek.com", api_key="sk-y",
                        model="deepseek-chat")
    assert build_model(plain, "deepseek-chat", api_key="sk-y").__class__.__name__ == "ChatDeepSeek"


def test_responses_content_blocks_are_flattened_for_text_pipeline():
    """responses 返回内容块列表; 合并后必须是纯文本 + 思维链 (UI/落盘都按文本处理)。"""
    from langchain_core.messages import AIMessageChunk

    from rangers.agent_chat.graph import _merge_chunks

    first = AIMessageChunk(content=[
        {"type": "reasoning", "summary": [{"type": "summary_text", "text": "先想"}]},
        {"type": "text", "text": "po"},
    ])
    second = AIMessageChunk(content=[{"type": "text", "text": "ng"}])
    merged = _merge_chunks([first, second])
    assert merged.content == "pong"
    assert merged.additional_kwargs["reasoning_content"] == "先想"


def test_provider_store_persists_wire_api_and_augments_config(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    rec = ps.upsert("custom", "https://zrocode.cc/v1", "sk-x",
                    models=["gpt-5.6-sol"], wire_api="responses",
                    reasoning_effort="xhigh")
    assert rec["wire_api"] == "responses" and rec["reasoning_effort"] == "xhigh"

    # 只改 key (发现模型/换令牌) 时不能把协议配置冲掉
    rec = ps.upsert("custom", "https://zrocode.cc/v1", "sk-new",
                    wire_api=None, reasoning_effort=None)
    assert rec["wire_api"] == "responses" and rec["reasoning_effort"] == "xhigh"
    assert rec["models"] == ["gpt-5.6-sol"]

    cfg = ps.augment_providers(RangersConfig())
    provider = cfg.llm.providers["custom"]
    assert provider.wire_api == "responses" and provider.reasoning_effort == "xhigh"

    model = get_model_by_spec(cfg, "custom:gpt-5.6-sol")
    assert model.use_responses_api is True


def test_unknown_wire_api_is_rejected(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    try:
        ps.upsert("bad", "https://x.example.com/v1", "sk-x", wire_api="grpc")
    except ValueError as exc:
        assert "接口类型" in str(exc)
    else:                                     # pragma: no cover
        raise AssertionError("非法 wire_api 应被拒绝")


def test_auto_uses_cached_choice_or_defaults_to_chat_with_background_probe(monkeypatch):
    from rangers.llm import probe

    provider = LLMProvider(url="https://x.example.com/v1", api_key="k",
                           model="m", wire_api="auto")

    scheduled = []
    monkeypatch.setattr(probe, "cached_wire_api", lambda p, m: None)
    monkeypatch.setattr(probe, "schedule", lambda p, m, k: scheduled.append((p.url, m)))
    model = build_model(provider, "m", api_key="k")
    assert type(model).__name__ == "ChatDeepSeek"      # 未探测前先按 chat 走, 不阻塞
    assert scheduled == [("https://x.example.com/v1", "m")]

    monkeypatch.setattr(probe, "cached_wire_api", lambda p, m: "responses")
    assert type(build_model(provider, "m", api_key="k")).__name__ == "ChatResponses"


def _serve(statuses: dict[str, int]):
    """极简假网关: 按路径返回指定状态码, 用于协议探测。"""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    seen: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            seen.append(self.path)
            body = b"{}"
            self.send_response(statuses.get(self.path, 404))
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}/v1", seen


def test_auto_probe_picks_responses_when_chat_is_missing(monkeypatch):
    from rangers.llm import probe

    monkeypatch.setattr(probe, "_CACHE", {})
    monkeypatch.setattr(probe, "_persist", lambda *a, **k: None)
    srv, base, seen = _serve({"/v1/responses": 200})
    try:
        provider = LLMProvider(url=base, api_key="sk-x", model="m", wire_api="auto")
        assert probe.resolve_wire_api(provider, "m", "sk-x", timeout=3) == "responses"
        assert seen == ["/v1/chat/completions", "/v1/responses"]
    finally:
        srv.shutdown()


def test_auto_probe_keeps_chat_when_it_works_or_account_is_broke(monkeypatch):
    from rangers.llm import probe

    monkeypatch.setattr(probe, "_persist", lambda *a, **k: None)

    # chat 直接可用 → 不再探测 responses
    monkeypatch.setattr(probe, "_CACHE", {})
    srv, base, seen = _serve({"/v1/chat/completions": 200})
    try:
        provider = LLMProvider(url=base, api_key="sk-x", model="m", wire_api="auto")
        assert probe.resolve_wire_api(provider, "m", "sk-x", timeout=3) == "chat"
        assert seen == ["/v1/chat/completions"]
    finally:
        srv.shutdown()

    # 402 是账号余额问题, 端点本身存在 → 保持 chat, 不做无谓切换
    monkeypatch.setattr(probe, "_CACHE", {})
    srv, base, seen = _serve({"/v1/chat/completions": 402, "/v1/responses": 200})
    try:
        provider = LLMProvider(url=base, api_key="sk-x", model="m", wire_api="auto")
        assert probe.resolve_wire_api(provider, "m", "sk-x", timeout=3) == "chat"
        assert seen == ["/v1/chat/completions"]
    finally:
        srv.shutdown()


def test_resolve_falls_back_when_provider_is_removed():
    """厂商可拆卸: 删掉默认厂商/角色指向的厂商后, 不能整轮评估直接崩。"""
    import pytest

    cfg = RangersConfig()
    cfg.llm.providers.pop("deepseek")
    cfg.llm.providers["relay"] = LLMProvider(url="https://relay.example.com/v1",
                                             api_key="sk-x", model="m1")
    provider, model = cfg.llm.resolve("chat")
    assert provider.url == "https://relay.example.com/v1" and model == "m1"

    cfg.llm.roles["planner"] = "gone:x"          # 角色还指着已删厂商
    provider, _ = cfg.llm.resolve("planner")
    assert provider.url == "https://relay.example.com/v1"

    cfg.llm.providers.clear()
    with pytest.raises(ValueError, match="没有可用的模型厂商"):
        cfg.llm.resolve("chat")


def test_builtin_hiding_is_a_tombstone_and_readding_clears_it(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    cfg = RangersConfig()
    assert "deepseek" in cfg.llm.providers

    assert ps.hide_builtin("deepseek") is True
    assert ps.hide_builtin("deepseek") is False          # 幂等
    assert ps.disabled_builtins() == ["deepseek"]
    assert "deepseek" not in ps.augment_providers(cfg).llm.providers

    assert ps.show_builtin("deepseek") is True
    assert "deepseek" in ps.augment_providers(cfg).llm.providers

    # 自定义厂商的删除走 remove(), 与墓碑互不影响
    ps.upsert("relay2", "https://relay2.example.com/v1", "sk-y", models=["m2"])
    assert ps.remove("relay2") is True
    assert "relay2" not in ps.list_custom()


def test_reasoning_text_supports_both_shapes():
    """思维链两条通道: DeepSeek 的 additional_kwargs 与 Responses 的 reasoning 内容块。"""
    from langchain_core.messages import AIMessageChunk

    from rangers.llm.responses import reasoning_text

    block = AIMessageChunk(content=[{"type": "reasoning", "summary": [
        {"type": "summary_text", "text": "先比小数"}]}])
    assert reasoning_text(block) == "先比小数"

    plain = AIMessageChunk(content="", additional_kwargs={"reasoning_content": "deepseek 思维链"})
    assert reasoning_text(plain) == "deepseek 思维链"


def test_reasoning_text_stream_delta_is_not_dropped():
    """langchain 只认 reasoning_summary_text.delta; DeepSeek 发的是 reasoning_text.delta。"""
    import types

    from langchain_openai.chat_models import base as openai_base

    convert = openai_base._convert_responses_chunk_to_generation_chunk
    chunk = types.SimpleNamespace(type="response.reasoning_text.delta", delta="想一下",
                                  output_index=0, summary_index=0)
    _, _, _, generation = convert(chunk, 0, 0, 0)
    assert generation is not None
    blocks = generation.message.content
    assert blocks[0]["type"] == "reasoning"
    assert blocks[0]["summary"][0]["text"] == "想一下"


def test_reasoning_text_supports_both_shapes():
    """思维链两条通道: DeepSeek 的 additional_kwargs 与 Responses 的 reasoning 内容块。"""
    from langchain_core.messages import AIMessageChunk

    from rangers.llm.responses import reasoning_text

    block = AIMessageChunk(content=[{"type": "reasoning", "summary": [
        {"type": "summary_text", "text": "先比小数"}]}])
    assert reasoning_text(block) == "先比小数"

    plain = AIMessageChunk(content="", additional_kwargs={"reasoning_content": "deepseek 思维链"})
    assert reasoning_text(plain) == "deepseek 思维链"


def test_reasoning_text_stream_delta_is_not_dropped():
    """langchain 只认 reasoning_summary_text.delta; DeepSeek 发的是 reasoning_text.delta。"""
    import types

    from langchain_openai.chat_models import base as openai_base

    convert = openai_base._convert_responses_chunk_to_generation_chunk
    chunk = types.SimpleNamespace(type="response.reasoning_text.delta", delta="想一下",
                                  output_index=0, summary_index=0)
    _, _, _, generation = convert(chunk, 0, 0, 0)
    assert generation is not None
    blocks = generation.message.content
    assert blocks[0]["type"] == "reasoning"
    assert blocks[0]["summary"][0]["text"] == "想一下"


def test_target_refused_detection():
    """封 IP / 限流熔断的判据: 只看目标是否在拒绝, 不看模型用错工具。"""
    from rangers.agent_chat.graph import REFUSAL_LIMIT, _target_refused

    assert REFUSAL_LIMIT >= 3
    assert _target_refused({"status": 403}) is True
    assert _target_refused({"status": 429}) is True
    assert _target_refused({"error": "Connection reset by peer"}) is True
    assert _target_refused({"error": "Too Many Requests"}) is True
    assert _target_refused({"status": 401}) is False      # 账号问题, 不是目标拒绝
    assert _target_refused({"status": 200, "ok": True}) is False
    assert _target_refused({}) is False


def test_target_refused_detection():
    """封 IP / 限流熔断的判据: 只看目标是否在拒绝, 不看模型用错工具。"""
    from rangers.agent_chat.graph import REFUSAL_LIMIT, _target_refused

    assert REFUSAL_LIMIT >= 3
    assert _target_refused({"status": 403}) is True
    assert _target_refused({"status": 429}) is True
    assert _target_refused({"error": "Connection reset by peer"}) is True
    assert _target_refused({"error": "Too Many Requests"}) is True
    assert _target_refused({"status": 401}) is False      # 账号问题, 不是目标拒绝
    assert _target_refused({"status": 200, "ok": True}) is False
    assert _target_refused({}) is False


def test_unauth_read_requires_anonymous_repeats_and_sensitive_fields():
    """匿名批量读取的判据: 无凭据 + ≥2 组重复 + 声明的敏感字段 + 记录量级。"""
    import json as _json

    from rangers.core.validation import _declared_verdict_unauth_read

    body = _json.dumps({"data": [{"name": "张三", "loginname": "zs"},
                                 {"name": "李四", "loginname": "ls"}],
                        "total": 2}).encode()
    sample = {"request": {"headers": {}}, "body": body, "status": 200}
    pairs = [(sample, sample), (sample, sample)]
    status, reason = _declared_verdict_unauth_read(None, {
        "sensitive_fields": ["name", "loginname"], "records_pointer": "/data",
        "min_records": 2}, pairs)
    assert status == "confirmed" and "2" in reason

    # 带 Cookie 就不是匿名了
    try:
        _declared_verdict_unauth_read(None, {"sensitive_fields": ["name"]}, [
            ({"request": {"headers": {"Cookie": "sid=1"}}, "body": body, "status": 200},
             sample), (sample, sample)])
    except ValueError as exc:
        assert "凭据" in str(exc)
    else:                                   # pragma: no cover
        raise AssertionError("带凭据应被拒绝")

    # 声明了字段但响应里没有 → 拒绝
    try:
        _declared_verdict_unauth_read(None, {"sensitive_fields": ["phone"]}, pairs)
    except ValueError as exc:
        assert "phone" in str(exc)
    else:                                   # pragma: no cover
        raise AssertionError("字段缺失应被拒绝")


def test_unauth_read_requires_anonymous_repeats_and_sensitive_fields():
    """匿名批量读取的判据: 无凭据 + ≥2 组重复 + 声明的敏感字段 + 记录量级。"""
    import json as _json

    from rangers.core.validation import _declared_verdict_unauth_read

    body = _json.dumps({"data": [{"name": "张三", "loginname": "zs"},
                                 {"name": "李四", "loginname": "ls"}],
                        "total": 2}).encode()
    sample = {"request": {"headers": {}}, "body": body, "status": 200}
    pairs = [(sample, sample), (sample, sample)]
    status, reason = _declared_verdict_unauth_read(None, {
        "sensitive_fields": ["name", "loginname"], "records_pointer": "/data",
        "min_records": 2}, pairs)
    assert status == "confirmed" and "2" in reason

    # 带 Cookie 就不是匿名了
    try:
        _declared_verdict_unauth_read(None, {"sensitive_fields": ["name"]}, [
            ({"request": {"headers": {"Cookie": "sid=1"}}, "body": body, "status": 200},
             sample), (sample, sample)])
    except ValueError as exc:
        assert "凭据" in str(exc)
    else:                                   # pragma: no cover
        raise AssertionError("带凭据应被拒绝")

    # 声明了字段但响应里没有 → 拒绝
    try:
        _declared_verdict_unauth_read(None, {"sensitive_fields": ["phone"]}, pairs)
    except ValueError as exc:
        assert "phone" in str(exc)
    else:                                   # pragma: no cover
        raise AssertionError("字段缺失应被拒绝")


def test_unauth_write_requires_anonymous_success_and_side_effect():
    """匿名写入: 无凭据 + 2 组重放 + 成功标记 + 副作用/重复证据。"""
    from rangers.core.validation import _declared_verdict_unauth_write

    ok = {"request": {"headers": {}}, "status": 200,
          "body": '{"msg":"新增成功","status":0}'.encode()}
    pairs = [(ok, ok), (ok, ok)]

    status, reason = _declared_verdict_unauth_write(None, {
        "success_marker": "新增成功", "duplicate_traffic": "t-dup"}, pairs)
    assert status == "confirmed"

    # 没有副作用证据 → 拒绝
    try:
        _declared_verdict_unauth_write(None, {"success_marker": "新增成功"}, pairs)
    except ValueError as exc:
        assert "副作用" in str(exc)
    else:                                   # pragma: no cover
        raise AssertionError("缺副作用证据应被拒绝")

    # 成功文案对不上 → 拒绝并提示核对实际文案
    try:
        _declared_verdict_unauth_write(None, {
            "success_marker": "注册成功", "duplicate_traffic": "t"}, pairs)
    except ValueError as exc:
        assert "成功标记" in str(exc)
    else:                                   # pragma: no cover
        raise AssertionError("标记不符应被拒绝")
