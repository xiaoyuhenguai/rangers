"""REPL 冒烟: 无 key 拒绝、transcript/usage 落盘逻辑。"""
from pathlib import Path

from langchain_core.messages import AIMessage, HumanMessage, ToolMessage

from rangers.agent_chat.repl import _append_transcript, _record_usage
from rangers.config import LLMConfig, LLMProvider, RangersConfig
from rangers.core.state import StateRepo


def _cfg_no_key() -> RangersConfig:
    return RangersConfig(llm=LLMConfig(providers={
        "deepseek": LLMProvider(url="https://api.deepseek.com", model="m",
                                weak_model="w", api_key_env="NOPE_KEY"),
    }))


def test_run_repl_without_key_prints_hint_and_returns(tmp_path, capsys):
    from rangers.agent_chat.repl import run_repl

    repo = StateRepo(tmp_path / "s.sqlite")
    try:
        run_repl(repo, tmp_path, _cfg_no_key())
    finally:
        repo.close()
    out = capsys.readouterr().out
    assert "api_key" in out
    assert "rangers.toml" in out


def test_append_transcript_and_usage(tmp_path, repo):
    msgs = [
        AIMessage(content="", tool_calls=[{"name": "http_request",
                                           "args": {"url": "http://x/"}, "id": "c1"}]),
        ToolMessage(content='{"status": 200}', tool_call_id="c1", name="http_request"),
        AIMessage(content="完成"),
    ]
    path = tmp_path / "t.md"
    _append_transcript(path, "测一下", msgs)
    text = path.read_text(encoding="utf-8")
    assert "## 你" in text and "测一下" in text
    assert "http_request" in text and "完成" in text

    _record_usage(repo, msgs)  # 无 usage_metadata → 不记
    assert all(e["kind"] != "llm.usage" for e in repo.list_events())

    with_meta = AIMessage(content="x",
                          usage_metadata={"input_tokens": 20, "output_tokens": 22,
                                          "total_tokens": 42})
    _record_usage(repo, [with_meta])
    assert any(e["kind"] == "llm.usage" for e in repo.list_events())
