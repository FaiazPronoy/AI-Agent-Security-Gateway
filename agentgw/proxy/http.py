"""Serve the gateway over MCP Streamable HTTP.

Responses are single JSON documents, which the transport allows. The agent is identified by
bearer token or by a fixed operator setting, never by a value the client merely asserts.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from urllib.parse import urlsplit

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from agentgw.proxy.downstream import META_VERSION
from agentgw.proxy.gateway import ClientSession, Gateway
from agentgw.proxy.jsonrpc import (
    HEADER_MISMATCH,
    INVALID_REQUEST,
    MAX_MESSAGE_BYTES,
    Message,
    RpcError,
    error_message,
    is_request,
    parse_message,
)

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "testserver"}


def _hostname(value: str) -> str | None:
    try:
        return urlsplit(f"//{value}").hostname
    except ValueError:
        return None


def create_http_app(
    gateway: Gateway,
    *,
    agent: str | None = None,
    token_hashes: Mapping[str, str] | None = None,
    token_source: Callable[[], Mapping[str, str]] | None = None,
    allowed_hosts: set[str] | None = None,
    on_close: Callable[[], Awaitable[None]] | None = None,
) -> FastAPI:
    """Build the MCP endpoint.

    `token_hashes` maps SHA-256 of a bearer token to an agent. `token_source` returns that
    map on every request instead, so a revoked token stops working without a restart. With
    tokens, a request without a valid token is refused even if a fixed agent is also set.
    """
    if agent is None and not token_hashes and token_source is None:
        raise ValueError("HTTP mode needs a fixed agent or at least one agent token")
    hosts = LOCAL_HOSTS | (allowed_hosts or set())
    fixed_tokens = dict(token_hashes or {})

    def known_tokens() -> Mapping[str, str]:
        return token_source() if token_source is not None else fixed_tokens
    sessions: dict[str, ClientSession] = {}

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        if on_close is not None:
            # Inside the server's own loop, so child servers stop cleanly.
            await on_close()

    app = FastAPI(
        title="AgentGW MCP endpoint", docs_url=None, redoc_url=None, openapi_url=None,
        lifespan=lifespan,
    )

    def identify(request: Request) -> str | None:
        tokens = known_tokens()
        header = request.headers.get("authorization", "")
        if header.lower().startswith("bearer "):
            digest = hashlib.sha256(header[7:].strip().encode("utf-8")).hexdigest()
            for known, name in tokens.items():
                if hmac.compare_digest(known, digest):
                    return name
            return None
        # A fixed agent applies only where no tokens exist. Otherwise anyone could skip the
        # token by leaving the header out.
        return agent if not tokens else None

    def session_for(agent_name: str) -> ClientSession:
        # MCP 2026-07-28 has no session ID, so a client could otherwise shed taint by
        # opening a new connection. HTTP taint is therefore scoped to the agent.
        key = f"agent:{agent_name}"
        session = sessions.get(key)
        if session is None:
            session = ClientSession(id=key, agent=agent_name, taint_scope=key)
            sessions[key] = session
            gateway.register(session)
        return session

    def header_error(message: Message, request: Request) -> RpcError | None:
        params = message.get("params") or {}
        meta = params.get("_meta") if isinstance(params, dict) else None
        if not isinstance(meta, dict) or META_VERSION not in meta:
            return None
        method_header = request.headers.get("mcp-method")
        if method_header is not None and method_header != message.get("method"):
            return RpcError(HEADER_MISMATCH, "Mcp-Method header does not match the body")
        name_header = request.headers.get("mcp-name")
        target = params.get("name") or params.get("uri")
        if name_header is not None and isinstance(target, str) and name_header != target:
            return RpcError(HEADER_MISMATCH, "Mcp-Name header does not match the body")
        return None

    @app.post("/mcp")
    async def post_mcp(request: Request) -> Response:
        origin = request.headers.get("origin")
        if origin is not None:
            parsed = urlsplit(origin).hostname
            if parsed not in hosts:
                return JSONResponse({"error": "origin not allowed"}, status_code=403)
        if _hostname(request.headers.get("host", "")) not in hosts:
            return JSONResponse({"error": "host not allowed"}, status_code=403)
        agent_name = identify(request)
        if agent_name is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        declared = request.headers.get("content-length", "0")
        if declared.isdigit() and int(declared) > MAX_MESSAGE_BYTES:
            return JSONResponse(
                error_message(None, RpcError(INVALID_REQUEST, "message exceeds size limit")),
                status_code=413,
            )
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > MAX_MESSAGE_BYTES:
                return JSONResponse(
                    error_message(None, RpcError(INVALID_REQUEST, "message exceeds size limit")),
                    status_code=413,
                )
        try:
            message = parse_message(bytes(body))
        except RpcError as exc:
            return JSONResponse(error_message(None, exc), status_code=400)
        mismatch = header_error(message, request)
        if mismatch is not None:
            return JSONResponse(error_message(message.get("id"), mismatch), status_code=400)
        session = session_for(agent_name)
        response = await gateway.dispatch(session, message)
        if response is None:
            return Response(status_code=202)
        headers: dict[str, str] = {}
        if is_request(message) and message.get("method") == "initialize":
            headers["Mcp-Session-Id"] = uuid.uuid4().hex
        return JSONResponse(response, headers=headers)

    @app.get("/mcp")
    async def get_mcp() -> Response:
        return Response(status_code=405, headers={"Allow": "POST, DELETE"})

    @app.delete("/mcp")
    async def delete_mcp() -> Response:
        # Taint deliberately outlives the transport session.
        return Response(status_code=204)

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    return app
