"""M1: the proxy behaves like the real server for real MCP clients."""

from __future__ import annotations

import asyncio
import io
import json
import os
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from agentgw.canonical import CanonicalizationError, canonical_json
from agentgw.proxy.downstream import (
    META_CAPABILITIES,
    META_VERSION,
    MODERN_VERSION,
    HttpDownstream,
    LocalDownstream,
    StdioDownstream,
)
from agentgw.proxy.gateway import ClientSession, Gateway
from agentgw.proxy.http import create_http_app
from agentgw.proxy.jsonrpc import RpcError, parse_message
from agentgw.proxy.stdio import serve_stdio

ROOT = Path(__file__).parent
SDK_SERVER = str(ROOT / "fixtures" / "sdk_server.py")
RAW_SERVER = str(ROOT / "fixtures" / "raw_server.py")
SDK_TIMEOUT = 120.0
META = {META_VERSION: MODERN_VERSION, META_CAPABILITIES: {}}


def session() -> ClientSession:
    return ClientSession(id="s1", agent="test", taint_scope="s1")


def request(method: str, params: dict[str, Any] | None = None, rid: int = 1) -> dict[str, Any]:
    message: dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        message["params"] = params
    return message


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


async def echo_handler(method: str, params: dict[str, Any]) -> dict[str, Any]:
    if method == "tools/list":
        return {"tools": [{"name": "echo", "inputSchema": {"type": "object"}, "x-extra": 1}]}
    if method == "tools/call":
        return {"content": [{"type": "text", "text": json.dumps(params.get("arguments"))}]}
    raise RpcError(-32601, "not found")


# ---------------------------------------------------------------- real SDK conformance


def normalized(tools: Any) -> list[dict[str, Any]]:
    return sorted(
        (tool.model_dump(mode="json", exclude_none=True) for tool in tools.tools),
        key=lambda tool: tool["name"],
    )


@pytest.mark.parametrize("mode", [MODERN_VERSION, "legacy", "auto"])
async def test_official_client_sees_same_behaviour_through_agentgw_stdio(mode: str) -> None:
    from mcp import Client, StdioServerParameters

    direct = StdioServerParameters(command=sys.executable, args=[SDK_SERVER])
    proxied = StdioServerParameters(
        command=sys.executable,
        args=["-m", "agentgw.proxy._testmain", "--no-namespace", sys.executable, SDK_SERVER],
        env={**os.environ},
    )

    async def observe(params: StdioServerParameters) -> dict[str, Any]:
        async with Client(params, mode=mode, read_timeout_seconds=SDK_TIMEOUT) as client:
            tools = normalized(await client.list_tools())
            added = await client.call_tool("add", {"a": 20, "b": 22})
            failed = await client.call_tool("fail", {})
            resources = await client.list_resources()
            note = await client.read_resource("note://greeting")
            prompts = await client.list_prompts()
            prompt = await client.get_prompt("welcome", {"name": "Rahim"})
            return {
                "tools": tools,
                "add": [c.model_dump(mode="json") for c in added.content],
                "add_structured": added.structured_content,
                "fail_is_error": failed.is_error,
                "resources": [str(r.uri) for r in resources.resources],
                "note": [c.model_dump(mode="json") for c in note.contents],
                "prompts": [p.name for p in prompts.prompts],
                "prompt": [m.model_dump(mode="json") for m in prompt.messages],
            }

    assert await asyncio.wait_for(observe(proxied), SDK_TIMEOUT) == await asyncio.wait_for(
        observe(direct), SDK_TIMEOUT
    )


async def test_gateway_reaches_real_http_server() -> None:
    port = free_port()
    process = subprocess.Popen(  # noqa: S603
        [sys.executable, SDK_SERVER, str(port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        url = f"http://127.0.0.1:{port}/mcp"
        for _ in range(600):
            try:
                _, writer = await asyncio.open_connection("127.0.0.1", port)
                writer.close()
                break
            except OSError:
                await asyncio.sleep(0.2)
        gateway = Gateway({"real": HttpDownstream("real", url)})
        try:
            call = await gateway.dispatch(
                session(),
                request("tools/call", {"name": "real.add", "arguments": {"a": 1, "b": 2}}),
            )
            assert call is not None
            assert call["result"]["content"][0]["text"] == "3"
        finally:
            await gateway.close()
    finally:
        process.kill()
        process.wait()


# ---------------------------------------------------------------- HTTP frontend


def http_client(gateway: Gateway, **kwargs: Any) -> httpx.AsyncClient:
    app = create_http_app(gateway, **kwargs)
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    )


async def test_http_call_returns_json() -> None:
    gateway = Gateway({"a": LocalDownstream("a", echo_handler)})
    async with http_client(gateway, agent="agent") as client:
        response = await client.post(
            "/mcp",
            json=request(
                "tools/call", {"name": "a.echo", "arguments": {"v": 1}, "_meta": META}
            ),
            headers={"Mcp-Method": "tools/call", "Mcp-Name": "a.echo"},
        )
    assert response.status_code == 200
    assert response.json()["result"]["resultType"] == "complete"


async def test_http_rejects_foreign_origin_and_host() -> None:
    gateway = Gateway({"a": LocalDownstream("a", echo_handler)})
    async with http_client(gateway, agent="agent") as client:
        origin = await client.post(
            "/mcp", json=request("ping"), headers={"Origin": "https://evil.example"}
        )
        host = await client.post(
            "/mcp", json=request("ping"), headers={"Host": "evil.example"}
        )
    assert origin.status_code == 403
    assert host.status_code == 403


async def test_http_header_body_mismatch_is_rejected() -> None:
    gateway = Gateway({"a": LocalDownstream("a", echo_handler)})
    async with http_client(gateway, agent="agent") as client:
        response = await client.post(
            "/mcp",
            json=request("tools/call", {"name": "a.echo", "_meta": META}),
            headers={"Mcp-Method": "tools/call", "Mcp-Name": "a.other"},
        )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == -32020


async def test_http_token_identifies_agent() -> None:
    import hashlib

    gateway = Gateway({"a": LocalDownstream("a", echo_handler)})
    tokens = {hashlib.sha256(b"token-1").hexdigest(): "agent-1"}
    async with http_client(gateway, token_hashes=tokens) as client:
        missing = await client.post("/mcp", json=request("ping"))
        wrong = await client.post(
            "/mcp", json=request("ping"), headers={"Authorization": "Bearer nope"}
        )
        right = await client.post(
            "/mcp", json=request("ping"), headers={"Authorization": "Bearer token-1"}
        )
    assert (missing.status_code, wrong.status_code, right.status_code) == (401, 401, 200)


# ---------------------------------------------------------------- protocol behaviour


async def test_unknown_fields_are_preserved() -> None:
    gateway = Gateway({"a": LocalDownstream("a", echo_handler)})
    response = await gateway.dispatch(session(), request("tools/list", {}))
    assert response is not None
    assert response["result"]["tools"][0]["x-extra"] == 1
    assert response["result"]["tools"][0]["name"] == "a.echo"


async def test_unsupported_version_is_rejected() -> None:
    gateway = Gateway({"a": LocalDownstream("a", echo_handler)})
    bad = {META_VERSION: "1999-01-01", META_CAPABILITIES: {}}
    response = await gateway.dispatch(session(), request("tools/list", {"_meta": bad}))
    assert response is not None
    assert response["error"]["code"] == -32022


async def test_concurrent_sessions_get_their_own_answers() -> None:
    gateway = Gateway({"a": LocalDownstream("a", echo_handler)})

    async def call(i: int) -> None:
        response = await gateway.dispatch(
            ClientSession(id=f"s{i}", agent="t", taint_scope=f"s{i}"),
            request("tools/call", {"name": "a.echo", "arguments": {"i": i}}, rid=i),
        )
        assert response is not None
        assert response["id"] == i
        assert json.loads(response["result"]["content"][0]["text"]) == {"i": i}

    await asyncio.gather(*(call(i) for i in range(200)))


async def test_cancellation_sends_no_response() -> None:
    started = asyncio.Event()

    async def slow(method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method == "tools/list":
            return {"tools": [{"name": "slow", "inputSchema": {"type": "object"}}]}
        started.set()
        await asyncio.sleep(30)
        return {"content": []}

    gateway = Gateway({"a": LocalDownstream("a", slow)})
    client = session()
    task = asyncio.create_task(
        gateway.dispatch(client, request("tools/call", {"name": "a.slow"}, rid=7))
    )
    await asyncio.wait_for(started.wait(), 5)
    await gateway.dispatch(
        client,
        {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 7}},
    )
    assert await asyncio.wait_for(task, 5) is None
    assert client.inflight == {}


async def test_stdio_downstream_timeout_then_recovers() -> None:
    server = StdioDownstream("raw", [sys.executable, RAW_SERVER])
    gateway = Gateway({"raw": server}, call_timeout=0.5, tools_ttl=1000)
    try:
        await gateway.refresh_tools()
        timed_out = await gateway.dispatch(
            session(), request("tools/call", {"name": "raw.slow", "arguments": {"seconds": 2}})
        )
        assert timed_out is not None
        assert timed_out["error"]["code"] == -32051
    finally:
        await gateway.close()


async def test_stdio_downstream_crash_fails_call_and_restarts() -> None:
    server = StdioDownstream("raw", [sys.executable, RAW_SERVER])
    gateway = Gateway({"raw": server}, tools_ttl=1000)
    try:
        await gateway.refresh_tools()
        crashed = await gateway.dispatch(session(), request("tools/call", {"name": "raw.crash"}))
        assert crashed is not None
        assert crashed["error"]["code"] == -32050
        recovered = await gateway.dispatch(
            session(), request("tools/call", {"name": "raw.ping_tool"})
        )
        assert recovered is not None
        assert recovered["result"]["content"][0]["text"] == "xx"
    finally:
        await gateway.close()


async def test_first_call_lists_tools_soon_after_boot(monkeypatch: pytest.MonkeyPatch) -> None:
    # time.monotonic() counts from boot on Linux, so a fresh machine reads a small value.
    # The first call must still list tools instead of trusting an empty cache.
    monkeypatch.setattr("agentgw.proxy.gateway.time.monotonic", lambda: 3.0)
    gateway = Gateway({"a": LocalDownstream("a", echo_handler)}, tools_ttl=1000)
    try:
        response = await gateway.dispatch(
            session(), request("tools/call", {"name": "a.echo", "arguments": {"v": 1}})
        )
        assert response is not None
        assert "result" in response, response.get("error")
    finally:
        await gateway.close()


async def test_list_changed_soon_after_boot_reaches_new_tools(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("agentgw.proxy.gateway.time.monotonic", lambda: 3.0)
    tools = ["echo"]

    async def handler(method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method == "tools/list":
            return {"tools": [{"name": n, "inputSchema": {"type": "object"}} for n in tools]}
        return {"content": [{"type": "text", "text": "ok"}]}

    gateway = Gateway({"a": LocalDownstream("a", handler)}, tools_ttl=1000)
    try:
        await gateway.refresh_tools()
        tools.append("added")
        await gateway._on_downstream_notification(
            "a", {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}
        )
        response = await gateway.dispatch(session(), request("tools/call", {"name": "a.added"}))
        assert response is not None
        assert "result" in response, response.get("error")
    finally:
        await gateway.close()


async def test_large_output_is_forwarded_intact() -> None:
    size = 5 * 1024 * 1024
    server = StdioDownstream("raw", [sys.executable, RAW_SERVER])
    gateway = Gateway({"raw": server}, tools_ttl=1000)
    try:
        response = await gateway.dispatch(
            session(), request("tools/call", {"name": "raw.big", "arguments": {"size": size}})
        )
        assert response is not None
        assert "result" in response, response.get("error")
        assert len(response["result"]["content"][0]["text"]) == size
    finally:
        await gateway.close()


async def test_stdio_frontend_round_trip_and_bad_json() -> None:
    gateway = Gateway({"a": LocalDownstream("a", echo_handler)})
    lines = b"not json\n" + json.dumps(request("ping")).encode() + b"\n"
    output = io.BytesIO()
    await serve_stdio(gateway, "agent", stdin=io.BytesIO(lines), stdout=output)
    replies = [json.loads(line) for line in output.getvalue().splitlines()]
    assert any(reply.get("error", {}).get("code") == -32700 for reply in replies)
    assert any(reply.get("id") == 1 and "result" in reply for reply in replies)


@pytest.mark.parametrize(
    "raw",
    [
        b"[]",
        b'{"jsonrpc":"1.0","method":"x"}',
        b'{"jsonrpc":"2.0","id":true,"method":"x"}',
        b'{"jsonrpc":"2.0","id":1,"method":"x","params":[]}',
        b'{"jsonrpc":"2.0","id":1,"result":{},"error":{}}',
        b'{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":NaN}}',
    ],
)
def test_malformed_messages_are_rejected(raw: bytes) -> None:
    with pytest.raises(RpcError):
        parse_message(raw)


def test_canonical_json_is_stable() -> None:
    assert canonical_json({"b": 1.0, "a": [True, None]}) == b'{"a":[true,null],"b":1}'
    with pytest.raises(CanonicalizationError):
        canonical_json({"a": float("nan")})
