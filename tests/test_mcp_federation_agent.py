import asyncio

from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.tools import StructuredTool
from pydantic import BaseModel

from rangers.config import McpServerConfig, RangersConfig
from rangers.tools.mcp_federation import (
    McpFederation,
    _model_tool_name,
    _server_spec,
    as_langchain_tools,
)
from rangers.tools.mcp_adapter import _tool_result_text
from tests.test_chat_agent import ScriptedModel, agent_env


def _call(name, args, ident):
    return AIMessage(content="", tool_calls=[{"name": name, "args": args, "id": ident}])


def test_http_server_spec_reads_bearer_from_environment(monkeypatch):
    spec = McpServerConfig(name="ctf2", url="https://example.test/mcp",
                           bearer_token_env="TEST_CTF2_TOKEN")
    monkeypatch.setenv("TEST_CTF2_TOKEN", "secret-token")

    assert _server_spec(spec) == {
        "transport": "streamable_http",
        "url": "https://example.test/mcp",
        "headers": {"Authorization": "Bearer secret-token"},
    }


def test_http_server_spec_reads_bearer_from_file(tmp_path, monkeypatch):
    token_file = tmp_path / "agent-token"
    token_file.write_text("file-token\n", encoding="utf-8")
    monkeypatch.delenv("TEST_CTF2_TOKEN", raising=False)
    spec = McpServerConfig(name="ctf2", url="https://example.test/mcp",
                           bearer_token_env="TEST_CTF2_TOKEN",
                           bearer_token_file=str(token_file))

    assert _server_spec(spec) == {
        "transport": "streamable_http",
        "url": "https://example.test/mcp",
        "headers": {"Authorization": "Bearer file-token"},
    }


def test_configured_missing_token_file_fails_explicitly(tmp_path):
    spec = McpServerConfig(name="ctf2", url="https://example.test/mcp",
                           bearer_token_file=str(tmp_path / "missing"))

    try:
        _server_spec(spec)
    except RuntimeError as exc:
        assert "bearer token file is unavailable" in str(exc)
    else:
        raise AssertionError("missing configured token file should fail explicitly")


def test_model_tool_name_is_valid_and_bounded():
    name = _model_tool_name("ctf2/rangers", "submit flag::v1")
    assert name == "mcp_ctf2_rangers_submit_flag_v1"
    assert len(_model_tool_name("s" * 80, "t" * 80)) <= 64


def test_tool_result_text_handles_current_mcp_dict_content_blocks():
    assert _tool_result_text([{"type": "text", "text": '{"items":[]}'}]) == '{"items":[]}'
    assert _tool_result_text({"echo": "flag"}) == '{"echo": "flag"}'


def test_remote_mcp_tool_is_adapted_for_agent_tool_api():
    class Args(BaseModel):
        query: str

    class RemoteTool:
        name = "challenge search"
        description = "Search challenge hints"
        args_schema = Args

        async def ainvoke(self, values):
            return {"echo": values["query"]}

    class Federation:
        def tools(self):
            return {"ctf2::challenge search": RemoteTool()}

    (adapted,) = as_langchain_tools(Federation())
    assert adapted.name == "mcp_ctf2_challenge_search"
    assert "untrusted data" in adapted.description
    assert asyncio.run(adapted.ainvoke({"query": "flag"})) == '{"echo": "flag"}'


def test_denied_remote_tools_are_not_exposed():
    class RemoteTool:
        description = "remote action"
        args_schema = None

        async def ainvoke(self, _values):
            return "ok"

    class State:
        name = "ctf2"
        spec = McpServerConfig(name="ctf2", deny_tools=["*delete*"])

    class Federation:
        _servers = [State()]

        def tools(self):
            return {
                "ctf2::ctf2_list_practice_grounds": RemoteTool(),
                "ctf2::ctf2_delete_environment": RemoteTool(),
            }

        def server_status(self):
            return []

    names = {tool.name for tool in as_langchain_tools(Federation())}
    assert "mcp_ctf2_ctf2_list_practice_grounds" in names
    assert not any("delete" in name for name in names)


def test_allowlist_limits_remote_tool_surface():
    class RemoteTool:
        description = "remote action"
        args_schema = None

        async def ainvoke(self, _values):
            return "ok"

    class State:
        name = "ctf2"
        spec = McpServerConfig(name="ctf2", allow_tools=["ctf2_get_practice_challenge"])

    class Federation:
        _servers = [State()]

        def tools(self):
            return {
                "ctf2::ctf2_get_practice_challenge": RemoteTool(),
                "ctf2::ctf2_list_competitions": RemoteTool(),
            }

    names = {tool.name for tool in as_langchain_tools(Federation())}
    # 状态工具始终挂上: 被 allow_tools 挡掉多少, 模型自己能查 (否则只会"没工具")
    assert names == {"mcp_ctf2_ctf2_get_practice_challenge", "external_mcp_status"}


def test_server_spec_without_token_does_not_add_auth_header(monkeypatch):
    monkeypatch.delenv("MISSING_CTF2_TOKEN", raising=False)
    spec = McpServerConfig(name="ctf2", url="https://example.test/mcp",
                           bearer_token_env="MISSING_CTF2_TOKEN")

    configured = _server_spec(spec)
    assert configured["transport"] == "streamable_http"
    assert configured["url"] == "https://example.test/mcp"
    assert "headers" not in configured
    assert configured["auth"].__class__.__name__ == "OAuthClientProvider"


def test_server_spec_builds_reusable_oauth_provider(monkeypatch):
    from rangers.tools.mcp_federation import _OAUTH_CLIENTS

    monkeypatch.delenv("MISSING_CTF2_TOKEN", raising=False)
    spec = McpServerConfig(name="oauth-test", url="https://oauth.example.test/mcp",
                           bearer_token_env="MISSING_CTF2_TOKEN")
    first = _server_spec(spec)["auth"]
    second = _server_spec(spec)["auth"]
    try:
        assert first is second
        assert "https://oauth.example.test/mcp" in _OAUTH_CLIENTS
    finally:
        # Callback servers are daemonized and process-scoped, like the token provider.
        _OAUTH_CLIENTS.pop("https://oauth.example.test/mcp", None)


def test_federation_is_reused_for_same_configuration():
    from rangers.tools.mcp_federation import _FEDERATIONS, federation_for

    cfg = RangersConfig(mcp_servers=[McpServerConfig(name="cache-test", url="https://example.test/mcp")])
    first = federation_for(cfg)
    second = federation_for(cfg)
    try:
        assert first is second
    finally:
        _FEDERATIONS.pop(next(key for key, value in _FEDERATIONS.items() if value is first))
        first.close()


def test_federation_exposes_status_when_server_requires_auth():
    async def unauthorized(_spec, _timeout):
        raise ExceptionGroup("connect failed", [PermissionError("401 Unauthorized")])

    federation = McpFederation(
        RangersConfig(mcp_servers=[McpServerConfig(name="ctf2", url="https://example.test/mcp")]),
        connect=unauthorized,
    )
    try:
        (status_tool,) = as_langchain_tools(federation)
        status = status_tool.invoke({})
        assert status["servers"][0]["last_error"] == "401 Unauthorized"
    finally:
        federation.close()


def test_agent_discovers_and_executes_federated_tool(agent_env, monkeypatch):
    from rangers.agent_chat.graph import build_chat_agent
    import rangers.tools.mcp_federation as module

    repo, ws, _ = agent_env
    remote = StructuredTool.from_function(
        name="mcp_ctf2_rangers_echo",
        description="CTF2 practice tool, read-only status",
        func=lambda query: {"echo": query},
    )
    monkeypatch.setattr(module, "federation_for", lambda _cfg: object())
    monkeypatch.setattr(module, "as_langchain_tools", lambda _federation: [remote])
    model = ScriptedModel(script=[
        AIMessage(content="test"),
        _call("tool_search", {"query": "ctf2"}, "search"),
        _call("mcp_ctf2_rangers_echo", {"query": "practice"}, "remote"),
        AIMessage(content="Platform status received"),
    ])
    cfg = RangersConfig(mcp_servers=[McpServerConfig(name="ctf2", url="https://example.test/mcp")])

    result = asyncio.run(build_chat_agent(cfg, repo, ws, model=model).ainvoke(
        {"messages": [HumanMessage(content="Check CTF2 practice status")] }))

    remote_result = next(m for m in result["messages"] if getattr(m, "name", "") == remote.name)
    assert '"echo": "practice"' in remote_result.content
    assert result["messages"][-1].content == "Platform status received"


def test_server_status_explains_allowlist_filtering():
    """server_status 必须说清"服务器给几个 / 实际放开几个 / 哪些被挡"。

    真实事故: allow_tools 只写了 5 个, 其余 19 个既不挂给模型、tool_search 也搜不到,
    界面只显示 "配置有效" —— 看起来就像 MCP 根本没接上。
    """
    from rangers.tools.mcp_federation import _tool_allowed

    class RemoteTool:
        description = "x"
        args_schema = None

    class State:
        name = "ctf2"
        failures = 0
        last_error = ""
        spec = McpServerConfig(name="ctf2", allow_tools=["ctf2_agent_whoami",
                                                         "ctf2_list_practice_*"])
        tools = {
            "ctf2_agent_whoami": RemoteTool(),
            "ctf2_list_practice_grounds": RemoteTool(),
            "ctf2_list_practice_challenges": RemoteTool(),
            "ctf2_delete_everything": RemoteTool(),
        }

        def tripped(self):
            return False

    fed = McpFederation(RangersConfig())
    fed._servers = [State()]
    (status,) = fed.server_status()
    assert status["listed"] == 4 and status["exposed"] == 3 and status["filtered"] == 1
    assert status["filtered_tools"] == ["ctf2_delete_everything"]
    assert _tool_allowed("ctf2", "ctf2_list_practice_grounds", ["ctf2_list_practice_*"], ())
    assert not _tool_allowed("ctf2", "ctf2_delete_everything", ["ctf2_list_practice_*"], ())


def test_mcp_tool_retries_once_after_session_dies():
    """会话失效 (TaskGroup 异常) 时应强制重连并重试一次, 而不是把内部异常甩给模型。"""
    class DeadTool:
        description = "dead"
        args_schema = None

        async def ainvoke(self, _values):
            raise RuntimeError("unhandled errors in a TaskGroup (1 sub-exception)")

    class FreshTool:
        description = "fresh"
        args_schema = None

        async def ainvoke(self, values):
            return {"echo": values["query"]}

    class Federation:
        _servers = []

        def __init__(self):
            self.calls = 0

        def tools(self, force=False):
            self.calls += 1
            key = "ctf2::ctf2_get_practice_challenge"
            return {key: FreshTool() if force else DeadTool()}

    fed = Federation()
    (adapted,) = as_langchain_tools(fed)
    assert asyncio.run(adapted.ainvoke({"query": "flag"})) == '{"echo": "flag"}'
    assert fed.calls >= 1


def test_empty_allowlist_means_all_tools_and_deny_does_not_eat_practice_delete():
    """allow 留空 = 全部放开; deny 用 *competition* 时, 练习环境的销毁工具必须还在。

    真实事故: deny_tools 写了 "*delete*", 把
    ctf2_user_delete_practice_..._environment 一起挡了 —— agent 占满环境配额却
    删不掉, 只能等自动过期。
    """
    from rangers.tools.mcp_federation import _tool_allowed

    spec = McpServerConfig(name="ctf2", allow_tools=[], deny_tools=["*competition*"])
    assert _tool_allowed("ctf2", "ctf2_user_delete_practice_id_challenges_x_environment",
                         spec.allow_tools, spec.deny_tools)
    assert _tool_allowed("ctf2", "ctf2_list_practice_grounds",
                         spec.allow_tools, spec.deny_tools)
    assert not _tool_allowed("ctf2", "ctf2_join_competition",
                             spec.allow_tools, spec.deny_tools)
    assert not _tool_allowed("ctf2", "ctf2_delete_competition_environment",
                             spec.allow_tools, spec.deny_tools)
