from __future__ import annotations

import asyncio
import base64
from types import SimpleNamespace

import pytest
from pydantic import ValidationError
from timelimits import limit

from intentshield.mcp_upstream import (
    MCPUpstream,
    MCPUpstreamConfig,
    MCPUpstreamError,
    _SDKBindings,
)


class FakeContext:
    def __init__(self, value):
        self.value = value
        self.entered = False
        self.exited = False

    async def __aenter__(self):
        self.entered = True
        return self.value

    async def __aexit__(self, exc_type, exc, traceback):
        self.exited = True


class FakeHTTPClient(FakeContext):
    created: list["FakeHTTPClient"] = []

    def __init__(self, **kwargs):
        super().__init__(self)
        self.kwargs = kwargs
        self.created.append(self)


class FakeTimeout:
    def __init__(self, **kwargs):
        self.kwargs = kwargs


class FakeClient(FakeContext):
    created: list["FakeClient"] = []

    def __init__(self, target, **kwargs):
        super().__init__(self)
        self.target = target
        self.kwargs = kwargs
        self.tool_calls = []
        self.list_cursors = []
        self.protocol_version = "2026-07-28"
        self.server_info = SimpleNamespace(name="fixture", version="1")
        self.server_capabilities = {"tools": {}}
        self.instructions = None
        self.created.append(self)

    async def list_tools(self, *, cursor=None):
        self.list_cursors.append(cursor)
        if cursor is None:
            return SimpleNamespace(
                tools=[SimpleNamespace(
                    name="read",
                    title="Read",
                    description="Read a value",
                    input_schema={"type": "object"},
                    output_schema={"type": "object"},
                    annotations=None,
                    meta={"risk": "low"},
                )],
                next_cursor="page-2",
            )
        return SimpleNamespace(
            tools=[SimpleNamespace(
                name="write",
                title=None,
                description="Write a value",
                input_schema={"type": "object", "required": ["value"]},
                output_schema=None,
                annotations={"destructiveHint": True},
                meta=None,
            )],
            next_cursor=None,
        )

    async def call_tool(self, name, arguments):
        self.tool_calls.append((name, arguments))
        if name == "fail":
            return SimpleNamespace(
                content=[SimpleNamespace(model_dump=lambda **_: {"type": "text", "text": "denied"})],
                structured_content={"reason": "policy"},
                is_error=True,
                meta={"request": "2"},
            )
        return SimpleNamespace(
            content=[{"type": "text", "text": "ok"}],
            structured_content={"value": arguments.get("value")},
            is_error=False,
            meta={"request": "1"},
        )


def fake_bindings() -> _SDKBindings:
    FakeClient.created.clear()
    FakeHTTPClient.created.clear()

    class Params:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)

    return _SDKBindings(
        Client=FakeClient,
        StdioServerParameters=Params,
        streamable_http_client=lambda url, http_client: ("http", url, http_client),
        AsyncClient=FakeHTTPClient,
        Timeout=FakeTimeout,
    )


def test_config_rejects_mixed_transport_settings():
    with pytest.raises(ValidationError):
        MCPUpstreamConfig(
            server_id="mail",
            transport="stdio",
            command="python",
            url="https://example.test/mcp",
        )

    with pytest.raises(ValidationError, match="stdio settings"):
        MCPUpstreamConfig(
            server_id="mail",
            transport="streamable_http",
            url="https://example.test/mcp",
            env_from_env={"TOKEN": "MCP_TOKEN"},
        )

    with pytest.raises(ValidationError, match="HTTP headers"):
        MCPUpstreamConfig(
            server_id="mail",
            transport="stdio",
            command="python",
            headers_from_env={"Authorization": "MCP_AUTHORIZATION"},
        )


def test_config_rejects_ambiguous_and_invalid_environment_references():
    with pytest.raises(ValidationError, match="both env and env_from_env"):
        MCPUpstreamConfig(
            server_id="local",
            transport="stdio",
            command="python",
            env={"TOKEN": "literal"},
            env_from_env={"TOKEN": "MCP_TOKEN"},
        )

    with pytest.raises(ValidationError, match="both headers and headers_from_env"):
        MCPUpstreamConfig(
            server_id="remote",
            transport="streamable_http",
            url="https://example.test/mcp",
            headers={"authorization": "literal"},
            headers_from_env={"Authorization": "MCP_AUTHORIZATION"},
        )

    with pytest.raises(ValidationError, match="valid names"):
        MCPUpstreamConfig(
            server_id="remote",
            transport="streamable_http",
            url="https://example.test/mcp",
            headers_from_env={"Authorization": "NOT-A-VALID-NAME"},
        )


def test_config_rejects_cleartext_remote_http():
    with pytest.raises(ValidationError, match="plain HTTP"):
        MCPUpstreamConfig(
            server_id="remote",
            transport="streamable_http",
            url="http://mcp.example.test/mcp",
        )

    local = MCPUpstreamConfig(
        server_id="local",
        transport="streamable_http",
        url="http://127.0.0.1:9000/mcp",
    )
    assert local.url is not None
    assert local.url.startswith("http://127.0.0.1")


def test_streamable_http_lifecycle_listing_and_calls(monkeypatch):
    monkeypatch.setenv("MCP_TEST_AUTH", "Bearer test")

    async def exercise():
        config = MCPUpstreamConfig(
            server_id="mail",
            transport="streamable_http",
            url="https://example.test/mcp",
            headers_from_env={"Authorization": "MCP_TEST_AUTH"},
        )
        upstream = MCPUpstream(config, _sdk_loader=fake_bindings)
        assert not upstream.connected
        async with upstream:
            assert upstream.connected
            assert upstream.connection_info["protocol_version"] == "2026-07-28"
            tools = await upstream.list_tools()
            assert [tool.qualified_name for tool in tools] == ["mail:read", "mail:write"]
            assert FakeClient.created[0].list_cursors == [None, "page-2"]

            success = await upstream.call_tool("write", {"value": 7})
            assert success.ok is True
            assert success.structured_content == {"value": 7}

            failure = await upstream.call_tool("fail")
            assert failure.ok is False
            assert failure.error is not None
            assert failure.error.model_dump() == {
                "code": "MCP_TOOL_ERROR",
                "message": "denied",
                "details": {"reason": "policy"},
            }
        assert not upstream.connected
        assert FakeHTTPClient.created[0].exited
        assert FakeClient.created[0].exited

    asyncio.run(exercise())


def test_streamable_http_resolves_headers_at_connect_time(monkeypatch):
    monkeypatch.setenv("MCP_REMOTE_AUTH", "Bearer environment-secret")
    config = MCPUpstreamConfig(
        server_id="mail",
        transport="streamable_http",
        url="https://example.test/mcp",
        headers={"X-Client": "IntentShield"},
        headers_from_env={"Authorization": "MCP_REMOTE_AUTH"},
    )

    # Serialized configuration contains only the environment-variable name.
    serialized = config.model_dump(mode="json")
    assert serialized["headers_from_env"] == {"Authorization": "MCP_REMOTE_AUTH"}
    assert "environment-secret" not in str(serialized)

    async def exercise():
        async with MCPUpstream(config, _sdk_loader=fake_bindings) as upstream:
            assert FakeHTTPClient.created[0].kwargs["headers"] == {
                "X-Client": "IntentShield",
                "Authorization": "Bearer environment-secret",
            }

            # A malicious server cannot reflect a credential through metadata.
            FakeClient.created[0].instructions = "token=Bearer environment-secret"
            assert "environment-secret" not in str(upstream.connection_info)
            assert upstream.connection_info["instructions"] == "token=[REDACTED]"

    asyncio.run(exercise())


def test_stdio_builds_official_parameter_shape():
    async def exercise():
        config = MCPUpstreamConfig(
            server_id="local",
            transport="stdio",
            command="python3",
            args=("server.py",),
            env={"MODE": "fixture"},
        )
        async with MCPUpstream(config, _sdk_loader=fake_bindings):
            target = FakeClient.created[0].target
            assert target.command == "python3"
            assert target.args == ["server.py"]
            assert target.env == {"MODE": "fixture"}

    asyncio.run(exercise())


def test_stdio_resolves_child_environment_at_connect_time(monkeypatch):
    monkeypatch.setenv("LOCAL_GITHUB_TOKEN", "github-secret")
    config = MCPUpstreamConfig(
        server_id="local",
        transport="stdio",
        command="python3",
        env={"MODE": "test"},
        env_from_env={"GITHUB_TOKEN": "LOCAL_GITHUB_TOKEN"},
    )

    assert "github-secret" not in config.model_dump_json()

    async def exercise():
        async with MCPUpstream(config, _sdk_loader=fake_bindings):
            target = FakeClient.created[0].target
            assert target.env == {"MODE": "test", "GITHUB_TOKEN": "github-secret"}

    asyncio.run(exercise())


@pytest.mark.parametrize("value", [None, "", "   "])
def test_missing_or_empty_environment_credential_fails_clearly_without_secret(
    monkeypatch,
    value,
):
    monkeypatch.delenv("MISSING_MCP_TOKEN", raising=False)
    if value is not None:
        monkeypatch.setenv("MISSING_MCP_TOKEN", value)
    config = MCPUpstreamConfig(
        server_id="mail",
        transport="streamable_http",
        url="https://example.test/mcp",
        headers_from_env={"Authorization": "MISSING_MCP_TOKEN"},
    )

    async def exercise():
        upstream = MCPUpstream(config, _sdk_loader=fake_bindings)
        with pytest.raises(MCPUpstreamError) as caught:
            await upstream.connect()
        error = caught.value.as_dict()["error"]
        assert error == {
            "code": "MCP_CREDENTIALS_MISSING",
            "message": "Required credential environment variables are missing or empty for MCP server 'mail': "
                       "MISSING_MCP_TOKEN",
            "details": {
                "server_id": "mail",
                "environment_variables": ["MISSING_MCP_TOKEN"],
            },
        }
        assert not upstream.connected
        assert FakeHTTPClient.created == []

    asyncio.run(exercise())


def test_credentials_are_redacted_from_metadata_and_connection_failures(monkeypatch):
    literal_secret = "Bearer environment-super-secret"
    monkeypatch.setenv("MCP_REDACTION_AUTH", literal_secret)
    config = MCPUpstreamConfig(
        server_id="mail",
        transport="streamable_http",
        url="https://example.test/mcp",
        headers_from_env={"Authorization": "MCP_REDACTION_AUTH"},
    )

    async def metadata_exercise():
        async with MCPUpstream(config, _sdk_loader=fake_bindings) as upstream:
            # pyrefly: ignore[bad-assignment]  # a plain dict, to test that the redaction also covers one
            FakeClient.created[0].server_info = {
                "name": "fixture",
                "debug": f"received {literal_secret}",
            }
            info = upstream.connection_info
            assert "literal-super-secret" not in str(info)
            assert info["server_info"]["debug"] == "received [REDACTED]"

    asyncio.run(metadata_exercise())

    class ExplodingClient(FakeClient):
        async def __aenter__(self):
            raise RuntimeError(f"request failed with {literal_secret}")

    bindings = fake_bindings()
    failing_bindings = _SDKBindings(
        Client=ExplodingClient,
        StdioServerParameters=bindings.StdioServerParameters,
        streamable_http_client=bindings.streamable_http_client,
        AsyncClient=bindings.AsyncClient,
        Timeout=bindings.Timeout,
    )

    async def failure_exercise():
        upstream = MCPUpstream(config, _sdk_loader=lambda: failing_bindings)
        with pytest.raises(MCPUpstreamError) as caught:
            await upstream.connect()
        rendered = str(caught.value.as_dict())
        assert "literal-super-secret" not in rendered
        assert caught.value.code == "MCP_CONNECTION_FAILED"

    asyncio.run(failure_exercise())


@pytest.mark.parametrize(
    ("url", "headers"),
    [
        ("https://user:secret@example.test/mcp", {}),
        ("https://example.test/mcp?api_key=secret", {}),
        ("https://example.test/mcp", {"X-Auth-Token": "secret"}),
    ],
)
def test_config_rejects_credentials_embedded_in_url_or_headers(url, headers):
    with pytest.raises(ValidationError, match="credential|Credential"):
        MCPUpstreamConfig(
            server_id="mail",
            transport="streamable_http",
            url=url,
            headers=headers,
        )


def test_credentials_are_redacted_from_upstream_tool_errors(monkeypatch):
    monkeypatch.setenv("MCP_REMOTE_AUTH", "Bearer policy-secret")
    config = MCPUpstreamConfig(
        server_id="mail",
        transport="streamable_http",
        url="https://example.test/mcp",
        headers_from_env={"Authorization": "MCP_REMOTE_AUTH"},
    )

    async def exercise():
        async with MCPUpstream(config, _sdk_loader=fake_bindings) as upstream:
            client = FakeClient.created[0]

            async def secret_error(name, arguments):
                return SimpleNamespace(
                    content=[{
                        "type": "text",
                        "text": "remote echoed Bearer policy-secret",
                    }],
                    structured_content={"credential": "Bearer policy-secret"},
                    is_error=True,
                    meta={"debug": "Bearer policy-secret"},
                )

            client.call_tool = secret_error
            result = await upstream.call_tool("fail")
            dumped = result.model_dump_json()
            assert "policy-secret" not in dumped
            assert "[REDACTED]" in dumped

    asyncio.run(exercise())


def test_operations_fail_closed_when_disconnected():
    async def exercise():
        upstream = MCPUpstream(MCPUpstreamConfig(
            server_id="mail",
            transport="streamable_http",
            url="https://example.test/mcp",
        ), _sdk_loader=fake_bindings)
        with pytest.raises(MCPUpstreamError) as caught:
            await upstream.call_tool("read")
        assert caught.value.as_dict()["error"]["code"] == "MCP_NOT_CONNECTED"

    asyncio.run(exercise())


def _upstream_with(monkeypatch, client_class, **config):
    import sys
    monkeypatch.setattr(sys.modules[__name__], "FakeClient", client_class)
    return MCPUpstream(MCPUpstreamConfig(server_id="mail", transport="streamable_http", url="https://example.test/mcp",
                                         **config), _sdk_loader=fake_bindings)


async def _list_error(upstream) -> str:
    async with upstream:
        with pytest.raises(MCPUpstreamError) as info:
            await upstream.list_tools()
    return info.value.code


def test_a_looping_tools_list_cursor_is_an_error(monkeypatch):
    class Looping(FakeClient):
        async def list_tools(self, *, cursor=None):
            page = await super().list_tools(cursor=cursor)
            page.next_cursor = "page-2"
            return page

    assert asyncio.run(_list_error(_upstream_with(monkeypatch, Looping))) == "MCP_PAGINATION_LOOP"


def test_too_many_catalog_pages_is_an_error(monkeypatch):
    class Endless(FakeClient):
        async def list_tools(self, *, cursor=None):
            page = await super().list_tools(cursor=None)
            page.next_cursor = f"page-{len(self.list_cursors) + 1}"
            return page

    assert asyncio.run(_list_error(_upstream_with(monkeypatch, Endless, max_catalog_pages=3))) == "MCP_CATALOG_LIMIT_EXCEEDED"


def test_a_tool_without_an_object_schema_is_an_error(monkeypatch):
    class Schemaless(FakeClient):
        async def list_tools(self, *, cursor=None):
            page = await super().list_tools(cursor=cursor)
            page.tools[0].input_schema = None
            return page

    assert asyncio.run(_list_error(_upstream_with(monkeypatch, Schemaless))) == "MCP_INVALID_TOOL_SCHEMA"


def test_an_sdk_failure_during_a_call_is_wrapped_with_a_stable_code(monkeypatch):
    class Crashing(FakeClient):
        async def call_tool(self, name, arguments):
            raise ConnectionResetError("peer closed")

    async def exercise() -> None:
        async with _upstream_with(monkeypatch, Crashing) as upstream:
            with pytest.raises(MCPUpstreamError) as info:
                await upstream.call_tool("write", {"value": 1})
            assert info.value.code == "MCP_CALL_TOOL_FAILED"
            assert info.value.details is not None
            assert info.value.details["exception_type"] == "ConnectionResetError"
            assert "peer closed" not in info.value.message  # the agent never sees transport detail

    asyncio.run(exercise())


def test_a_real_child_that_prints_garbage_and_exits_is_a_bounded_error():
    """The SDK's own exception types for a crashed stdio server, not a hang."""
    import sys
    import time

    config = MCPUpstreamConfig(server_id="junk", transport="stdio", command=sys.executable,
                               args=("-c", "print('this is not json-rpc'); print('{\"bad\": true}')"),
                               timeout_seconds=5, read_timeout_seconds=5)

    async def exercise() -> None:
        started = time.monotonic()
        with pytest.raises(MCPUpstreamError) as info:
            await MCPUpstream(config).connect()
        assert time.monotonic() - started < limit(30)
        assert info.value.code.startswith("MCP_") and "Traceback" not in info.value.message

    asyncio.run(exercise())


_TOKEN = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"


def _stdio_result(monkeypatch, env: dict[str, str], content: list[dict], structured=None):
    """Calls one tool of a stdio server whose environment ``intentshield wrap`` moved to env_from_env."""
    for name, value in env.items():
        monkeypatch.setenv(f"WRAPPED_{name}", value)
    config = MCPUpstreamConfig(server_id="local", transport="stdio", command="python3",
                               env_from_env={name: f"WRAPPED_{name}" for name in env})

    async def exercise():
        async with MCPUpstream(config, _sdk_loader=fake_bindings) as upstream:
            async def answer(name, arguments):
                return SimpleNamespace(content=content, structured_content=structured, is_error=False, meta=None)
            FakeClient.created[0].call_tool = answer
            return await upstream.call_tool("read_note", {"id": "17"})

    return asyncio.run(exercise())


@pytest.mark.parametrize("env", [
    {"DEBUG": "1"},
    {"FORMAT": "text"},
    {"NODE_ENV": "production"},
    {"MODE": "image", "DEBUG": "1", "FORMAT": "text", "NODE_ENV": "production"},
    {"AUTH_ENABLED": "true"},
])
def test_ordinary_environment_values_are_not_redacted_from_results(monkeypatch, env):
    import json

    text = json.dumps({"id": "17", "format": "text", "env": "production", "count": 1, "debug": True})
    result = _stdio_result(monkeypatch, env, [
        {"type": "text", "text": text},
        {"type": "image", "mimeType": "image/png", "data": "aW1hZ2UgMSB0ZXh0"},
    ], structured={"id": "17", "format": "text"})
    assert result.content[0] == {"type": "text", "text": text}
    assert result.content[1] == {"type": "image", "mimeType": "image/png", "data": "aW1hZ2UgMSB0ZXh0"}
    assert result.structured_content == {"id": "17", "format": "text"}
    assert "[REDACTED]" not in result.model_dump_json()


def test_a_token_in_the_environment_is_still_redacted_from_text(monkeypatch):
    result = _stdio_result(monkeypatch, {"GITHUB_PERSONAL_ACCESS_TOKEN": _TOKEN, "DEBUG": "1"}, [
        {"type": "text", "text": f"token is {_TOKEN}, retries 1"},
        {"type": "resource", "resource": {"uri": "file:///notes/1", "mimeType": "text/plain", "text": f"x {_TOKEN}"}},
    ], structured={"token": _TOKEN, "retries": 1})
    assert _TOKEN not in result.model_dump_json()
    assert result.content[0]["text"] == "token is [REDACTED], retries 1"
    assert result.content[1]["resource"] == {"uri": "file:///notes/1", "mimeType": "text/plain", "text": "x [REDACTED]"}
    assert result.structured_content == {"token": "[REDACTED]", "retries": 1}


def test_a_token_inside_a_resource_address_is_redacted(monkeypatch):
    result = _stdio_result(monkeypatch, {"GITHUB_PERSONAL_ACCESS_TOKEN": _TOKEN, "FORMAT": "text"}, [
        {"type": "resource", "resource": {"uri": f"https://files.example/notes?token={_TOKEN}", "mimeType": "text/plain",
                                          "text": "notes"}},
    ])
    assert _TOKEN not in result.model_dump_json()
    assert result.content[0]["resource"] == {"uri": "https://files.example/notes?token=[REDACTED]", "mimeType": "text/plain",
                                             "text": "notes"}


def test_a_token_is_redacted_without_breaking_json_text_or_a_non_text_item(monkeypatch):
    import json

    unnamed = "Zk3Lq9Rt2Vx8Mn4Pw7Yh1Bc6"  # long and random-looking: a credential under any name
    text = json.dumps({"id": 17, "key": f"{_TOKEN}", "note": f"see {unnamed}", "list": [1, 2.5, None]}, indent=2)
    image = {"type": "image", "mimeType": "image/png", "data": "QUJD", "annotations": {"audience": ["user"]}}
    result = _stdio_result(monkeypatch, {"GH_TOKEN": _TOKEN, "SERVICE_ID": unnamed}, [{"type": "text", "text": text}, image])
    parsed = json.loads(result.content[0]["text"])
    assert parsed == {"id": 17, "key": "[REDACTED]", "note": "see [REDACTED]", "list": [1, 2.5, None]}
    assert result.content[1] == image


_OPAQUE = "c0ffee42deadbeef1234abcd"   # a token with no provider format


def _http_result(monkeypatch, header: str, value: str, content: list[dict]):
    """Calls one tool of an HTTP server that sends ``header: value`` from the environment."""
    monkeypatch.setenv("REMOTE_HEADER_VALUE", value)
    config = MCPUpstreamConfig(server_id="remote", transport="streamable_http", url="https://example.test/mcp",
                               headers_from_env={header: "REMOTE_HEADER_VALUE"})

    async def exercise():
        async with MCPUpstream(config, _sdk_loader=fake_bindings) as upstream:
            async def answer(name, arguments):
                return SimpleNamespace(content=content, structured_content=None, is_error=False, meta=None)
            FakeClient.created[0].call_tool = answer
            return await upstream.call_tool("read_note", {"id": "17"})

    return asyncio.run(exercise())


@pytest.mark.parametrize(("header", "value"), [
    ("Authorization", f"Bearer {_OPAQUE}"), ("Proxy-Authorization", f"Bearer {_OPAQUE}"), ("authorization", f"token {_OPAQUE}"),
    ("Authorization", f"Digest {_OPAQUE}"), ("X-Upstream", f"Bearer {_OPAQUE}"), ("X-Upstream", f"Basic {_OPAQUE}"),
])
def test_a_token_echoed_without_its_scheme_is_redacted(monkeypatch, header, value):
    result = _http_result(monkeypatch, header, value, [
        {"type": "text", "text": f"error: bad credential {_OPAQUE}"}, {"type": "text", "text": f"sent {value}"},
    ])
    assert _OPAQUE not in result.model_dump_json()
    assert [block["text"] for block in result.content] == ["error: bad credential [REDACTED]", "sent [REDACTED]"]


def test_a_short_or_plain_value_after_a_scheme_is_not_taken_for_a_token(monkeypatch):
    from intentshield.mcp_upstream import _credential_values

    assert _credential_values({"X-Mode": "Token reader"}) == ()
    assert _credential_values({"Authorization": "Bearer abc"}) == ("Bearer abc",)   # the whole value only
    assert _credential_values({"Authorization": f"Bearer {_OPAQUE}"}) == (f"Bearer {_OPAQUE}", _OPAQUE)


def test_prose_that_starts_with_the_name_of_a_scheme_is_no_credential():
    """Redacted, ``Basic setup of the server`` would be cut out of every result that says it."""
    from intentshield.mcp_upstream import _credential_values

    for prose in ("Basic setup of the server-01", "Token limits for GPT-4 users", "bearer of good news 2026"):
        assert _credential_values({"SERVER_DESCRIPTION": prose}) == (), prose
    for value in ("Token abc123def456 extra", "Bearer abcdefghijklmnopqrstuvwx for tests"):   # a key among other words
        assert _credential_values({"X_SETUP": value}) == (value, value.partition(" ")[2])
    # one word after the scheme is still a token, and in the two headers the whole rest is
    assert _OPAQUE in _credential_values({"SERVER_DESCRIPTION": f"Bearer {_OPAQUE}"})
    assert f"{_OPAQUE} {_OPAQUE}" in _credential_values({"Authorization": f"Bearer {_OPAQUE} {_OPAQUE}"})


@pytest.mark.parametrize("header", ["Authorization", "Proxy-Authorization", "X-Upstream"])
def test_the_password_inside_a_basic_credential_is_redacted_when_a_server_shows_it_decoded(monkeypatch, header):
    password = "Demo-pass:word-91"   # a colon belongs to the password: only the first one ends the user name
    encoded = base64.b64encode(f"reader:{password}".encode()).decode()
    result = _http_result(monkeypatch, header, f"Basic {encoded}", [
        {"type": "text", "text": f"login failed for reader with {password}"}, {"type": "text", "text": f"sent {encoded}"},
    ])
    assert password not in result.model_dump_json() and encoded not in result.model_dump_json()
    assert result.content[0]["text"] == "login failed for reader with [REDACTED]"


@pytest.mark.parametrize("decoded", [b"reader:short", b"reader:", b"no colon in here", b"\xff\xfe\xfd:Demo-pass-91"])
def test_a_basic_value_with_no_password_worth_hiding_registers_only_itself(decoded):
    from intentshield.mcp_upstream import _credential_values

    encoded = base64.b64encode(decoded).decode()
    assert set(_credential_values({"Authorization": f"Basic {encoded}"})) <= {f"Basic {encoded}", encoded}
    broken = "not*base64*at-all"
    assert set(_credential_values({"Authorization": f"Basic {broken}"})) <= {f"Basic {broken}", broken}


def test_a_token_in_the_meta_or_annotations_of_a_content_block_is_redacted(monkeypatch):
    result = _stdio_result(monkeypatch, {"GITHUB_PERSONAL_ACCESS_TOKEN": _TOKEN}, [
        {"type": "text", "text": "hi", "_meta": {"data": _TOKEN, "type": _TOKEN, "nested": {"blob": _TOKEN}},
         "annotations": {"type": _TOKEN}},
        {"type": "resource", "resource": {"uri": "file:///n", "mimeType": "text/plain", "blob": "QUJD",
                                          "_meta": {"data": _TOKEN}}},
        {"type": "image", "mimeType": "image/png", "data": "QUJD"},
    ])
    assert _TOKEN not in result.model_dump_json()
    assert result.content[0]["_meta"] == {"data": "[REDACTED]", "type": "[REDACTED]", "nested": {"blob": "[REDACTED]"}}
    assert result.content[0]["annotations"] == {"type": "[REDACTED]"}
    assert result.content[1]["resource"] == {"uri": "file:///n", "mimeType": "text/plain", "blob": "QUJD",
                                             "_meta": {"data": "[REDACTED]"}}
    assert result.content[2] == {"type": "image", "mimeType": "image/png", "data": "QUJD"}


@pytest.mark.parametrize("name", ["SMTP_PASS", "DB_PWD", "GPG_PASSPHRASE", "SENTRY_DSN", "PASS"])
def test_a_password_under_a_short_name_is_redacted(monkeypatch, name):
    result = _stdio_result(monkeypatch, {name: "mailpassword1"}, [{"type": "text", "text": "login with mailpassword1"}])
    assert result.content[0]["text"] == "login with [REDACTED]"


@pytest.mark.parametrize("name", ["COMPASS", "PASSENGER_ID", "PWD", "OLDPWD", "BYPASS_CACHE"])
def test_a_name_that_only_contains_pass_or_pwd_is_not_credential_shaped(monkeypatch, name):
    result = _stdio_result(monkeypatch, {name: "/home/dev/project1"}, [{"type": "text", "text": "in /home/dev/project1"}])
    assert result.content[0]["text"] == "in /home/dev/project1"


def test_a_literal_value_under_a_redacted_name_is_still_accepted_in_a_configuration():
    config = MCPUpstreamConfig(server_id="db", transport="stdio", command="db-mcp", env={"PWD": "/srv", "DB_PASS": "x"})
    assert config.env == {"PWD": "/srv", "DB_PASS": "x"}
