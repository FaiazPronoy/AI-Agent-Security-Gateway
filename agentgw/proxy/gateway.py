"""The transport-independent MCP gateway.

AgentGW presents one MCP server to the client and acts as a client to each real server.
Security decisions are delegated to an Enforcer, so this file only deals with protocol.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

from agentgw.proxy.downstream import (
    LEGACY_VERSION,
    META_VERSION,
    MODERN_VERSION,
    Downstream,
)
from agentgw.proxy.jsonrpc import (
    DOWNSTREAM_UNAVAILABLE,
    INTERNAL_ERROR,
    INVALID_PARAMS,
    METHOD_NOT_FOUND,
    UNSUPPORTED_PROTOCOL_VERSION,
    Message,
    RpcError,
    error_message,
    is_notification,
    is_request,
    result_message,
)

log = logging.getLogger("agentgw.gateway")

LEGACY_VERSIONS = (LEGACY_VERSION, "2025-06-18", "2025-03-26", "2024-11-05")
SERVER_INFO = {"name": "agentgw", "version": "0.2.0"}
SERVER_INFO_KEY = "io.modelcontextprotocol/serverInfo"
MAX_LIST_PAGES = 100
USER_INPUT_METHOD = "agentgw/userInput"
MAX_USER_INPUT_CHARS = 64 * 1024
CAPABILITIES: dict[str, Any] = {
    "tools": {"listChanged": False},
    "resources": {"listChanged": False, "subscribe": False},
    "prompts": {"listChanged": False},
}

Send = Callable[[Message], Awaitable[None]]


# The tool cache has never been filled, or was invalidated. Not 0.0: time.monotonic()
# counts from boot on Linux, so soon after boot it can be smaller than tools_ttl.
NEVER_LISTED = float("-inf")


@dataclass(frozen=True)
class ToolRoute:
    exposed: str
    server: str
    name: str
    definition: dict[str, Any]


@dataclass
class ClientSession:
    """One client connection. `taint_scope` keys the provenance state for AgentGW's checks."""

    id: str
    agent: str
    taint_scope: str
    send: Send | None = None
    inflight: dict[Any, asyncio.Task[Any]] = field(default_factory=dict)
    cancelled: set[Any] = field(default_factory=set)


@dataclass
class CallOutcome:
    """The enforcer's answer: forward the call, or return `result` instead."""

    forward: bool
    result: dict[str, Any] | None = None
    context: Any = None


class Enforcer(Protocol):
    def on_tools(self, routes: list[ToolRoute]) -> list[ToolRoute]: ...

    def before_call(
        self, session: ClientSession, route: ToolRoute | None, name: str, arguments: dict[str, Any]
    ) -> CallOutcome: ...

    def after_call(
        self,
        session: ClientSession,
        route: ToolRoute,
        arguments: dict[str, Any],
        result: dict[str, Any],
        context: Any,
    ) -> dict[str, Any]: ...

    def on_call_failed(
        self, session: ClientSession, route: ToolRoute, error: RpcError, context: Any
    ) -> None: ...

    def allow_content(self, session: ClientSession, kind: str, server: str, ref: str) -> bool: ...

    def after_content(
        self, session: ClientSession, kind: str, server: str, ref: str, result: dict[str, Any]
    ) -> dict[str, Any]: ...

    def on_user_input(self, session: ClientSession, text: str) -> dict[str, Any]: ...


class PassthroughEnforcer:
    """No security checks. Used only to prove protocol transparency in tests."""

    def on_tools(self, routes: list[ToolRoute]) -> list[ToolRoute]:
        return routes

    def before_call(
        self, session: ClientSession, route: ToolRoute | None, name: str, arguments: dict[str, Any]
    ) -> CallOutcome:
        return CallOutcome(forward=True)

    def after_call(
        self,
        session: ClientSession,
        route: ToolRoute,
        arguments: dict[str, Any],
        result: dict[str, Any],
        context: Any,
    ) -> dict[str, Any]:
        return result

    def on_call_failed(
        self, session: ClientSession, route: ToolRoute, error: RpcError, context: Any
    ) -> None:
        return None

    def allow_content(self, session: ClientSession, kind: str, server: str, ref: str) -> bool:
        return True

    def after_content(
        self, session: ClientSession, kind: str, server: str, ref: str, result: dict[str, Any]
    ) -> dict[str, Any]:
        return result

    def on_user_input(self, session: ClientSession, text: str) -> dict[str, Any]:
        return {"accepted": False, "values": 0, "reason": "no enforcer"}


class Gateway:
    def __init__(
        self,
        downstreams: Mapping[str, Downstream],
        enforcer: Enforcer | None = None,
        *,
        namespace: bool = True,
        call_timeout: float = 60.0,
        tools_ttl: float = 5.0,
    ) -> None:
        if not namespace and len(downstreams) > 1:
            raise ValueError("namespacing is required with more than one server")
        self.downstreams = dict(downstreams)
        self.enforcer: Enforcer = enforcer or PassthroughEnforcer()
        self.namespace = namespace
        self.call_timeout = call_timeout
        self.tools_ttl = tools_ttl
        self._routes: dict[str, ToolRoute] = {}
        self._routes_at = NEVER_LISTED
        self._routes_lock = asyncio.Lock()
        self._resources: dict[str, str] = {}
        self._prompts: dict[str, tuple[str, str]] = {}
        self._sessions: dict[str, ClientSession] = {}
        self._progress: dict[tuple[str, str | int], ClientSession] = {}
        for downstream in self.downstreams.values():
            downstream.on_notification = self._on_downstream_notification

    async def close(self) -> None:
        await asyncio.gather(
            *(d.close() for d in self.downstreams.values()), return_exceptions=True
        )

    def register(self, session: ClientSession) -> None:
        self._sessions[session.id] = session

    def unregister(self, session: ClientSession) -> None:
        self._sessions.pop(session.id, None)

    def _expose(self, server: str, name: str) -> str:
        return f"{server}.{name}" if self.namespace else name

    async def _on_downstream_notification(self, server: str, message: Message) -> None:
        method = message.get("method")
        if method == "notifications/tools/list_changed":
            self._routes_at = NEVER_LISTED
        elif method == "notifications/progress":
            # Progress goes only to the session whose call carried this token. Sending it to
            # every client would leak one agent's activity to another.
            params = message.get("params")
            token = params.get("progressToken") if isinstance(params, dict) else None
            if not isinstance(token, str | int) or isinstance(token, bool):
                return
            session = self._progress.get((server, token))
            if session is not None and session.send is not None:
                await session.send(message)

    # ------------------------------------------------------------------ dispatch

    async def dispatch(self, session: ClientSession, message: Message) -> Message | None:
        """Handle one client message and return the response, if it has one."""
        if is_notification(message):
            await self._handle_notification(session, message)
            return None
        if not is_request(message):
            return None
        request_id = message["id"]
        task = asyncio.current_task()
        if task is not None:
            session.inflight[request_id] = task
        try:
            result = await self._handle_request(session, message)
            return result_message(request_id, result)
        except RpcError as exc:
            return error_message(request_id, exc)
        except asyncio.CancelledError:
            if request_id in session.cancelled and task is not None:
                task.uncancel()
                return None  # The protocol says a cancelled request gets no response.
            raise
        except Exception:
            log.exception("unhandled error in %s", message.get("method"))
            return error_message(request_id, RpcError(INTERNAL_ERROR, "internal gateway error"))
        finally:
            session.inflight.pop(request_id, None)
            session.cancelled.discard(request_id)

    async def _handle_notification(self, session: ClientSession, message: Message) -> None:
        if message.get("method") == "notifications/cancelled":
            params = message.get("params") or {}
            request_id = params.get("requestId")
            try:
                task = session.inflight.get(request_id)
            except TypeError:
                return
            if task is not None:
                session.cancelled.add(request_id)
                task.cancel()

    async def _handle_request(self, session: ClientSession, message: Message) -> dict[str, Any]:
        method = message["method"]
        params: dict[str, Any] = message.get("params") or {}
        modern = self._check_version(params)
        if method == "initialize":
            return self._initialize(params)
        if method == "server/discover":
            return self._envelope(
                {"supportedVersions": [MODERN_VERSION], "capabilities": CAPABILITIES},
                True,
                cacheable=True,
            )
        if method == "ping":
            return self._envelope({}, modern)
        handlers = {
            "tools/list": self._tools_list,
            "tools/call": self._tools_call,
            "resources/list": self._resources_list,
            "resources/templates/list": self._templates_list,
            "resources/read": self._resources_read,
            "prompts/list": self._prompts_list,
            "prompts/get": self._prompts_get,
            USER_INPUT_METHOD: self._user_input,
        }
        handler = handlers.get(method)
        if handler is None:
            raise RpcError(METHOD_NOT_FOUND, f"method not found: {method}")
        result = await handler(session, params)
        cacheable = method not in ("tools/call", "prompts/get", USER_INPUT_METHOD)
        return self._envelope(result, modern, cacheable=cacheable)

    @staticmethod
    def _check_version(params: dict[str, Any]) -> bool:
        meta = params.get("_meta")
        if not isinstance(meta, dict) or META_VERSION not in meta:
            return False
        version = meta[META_VERSION]
        if version != MODERN_VERSION:
            raise RpcError(
                UNSUPPORTED_PROTOCOL_VERSION,
                "unsupported protocol version",
                {"supported": [MODERN_VERSION], "requested": version},
            )
        return True

    @staticmethod
    def _initialize(params: dict[str, Any]) -> dict[str, Any]:
        requested = params.get("protocolVersion")
        version = requested if requested in LEGACY_VERSIONS else LEGACY_VERSION
        return {"protocolVersion": version, "capabilities": CAPABILITIES, "serverInfo": SERVER_INFO}

    @staticmethod
    def _envelope(
        result: dict[str, Any], modern: bool, *, cacheable: bool = False
    ) -> dict[str, Any]:
        out = dict(result)
        if modern:
            out.setdefault("resultType", "complete")
            if cacheable:
                # ttlMs 0 makes clients re-list, so they cannot act on a stale tool list.
                out["ttlMs"] = 0
                out["cacheScope"] = "private"
            meta = dict(out.get("_meta") or {})
            meta[SERVER_INFO_KEY] = SERVER_INFO
            out["_meta"] = meta
        else:
            out.pop("ttlMs", None)
            out.pop("cacheScope", None)
            if out.get("resultType") == "input_required":
                raise RpcError(
                    INTERNAL_ERROR, "this tool needs MCP 2026-07-28 multi-round requests"
                )
            out.pop("resultType", None)
            if isinstance(out.get("_meta"), dict):
                meta = {k: v for k, v in out["_meta"].items() if k != SERVER_INFO_KEY}
                if meta:
                    out["_meta"] = meta
                else:
                    out.pop("_meta")
        return out

    # ------------------------------------------------------------------ listing

    async def _list_all(self, server: Downstream, method: str, key: str) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        cursor: str | None = None
        for _ in range(MAX_LIST_PAGES):
            params = {"cursor": cursor} if cursor else {}
            result = await server.request(method, params, self.call_timeout)
            page = result.get(key, [])
            if isinstance(page, list):
                items.extend(item for item in page if isinstance(item, dict))
            next_cursor = result.get("nextCursor")
            if not isinstance(next_cursor, str) or not next_cursor:
                return items
            cursor = next_cursor
        raise RpcError(INTERNAL_ERROR, f"{server.name} returned too many pages")

    async def _gather_lists(
        self, method: str, key: str, capability: str
    ) -> list[tuple[str, list[dict[str, Any]]]]:
        async def one(server: Downstream) -> tuple[str, list[dict[str, Any]]]:
            try:
                await server.ensure_ready()
                if capability not in server.capabilities:
                    return server.name, []
                return server.name, await self._list_all(server, method, key)
            except RpcError as exc:
                if exc.code == METHOD_NOT_FOUND:
                    return server.name, []
                log.warning("%s failed for %s: %s", method, server.name, exc.message)
                return server.name, []

        return list(await asyncio.gather(*(one(d) for d in self.downstreams.values())))

    async def refresh_tools(self) -> list[ToolRoute]:
        async with self._routes_lock:
            listed = await self._gather_lists("tools/list", "tools", "tools")
            routes: list[ToolRoute] = []
            for server, tools in listed:
                for tool in tools:
                    name = tool.get("name")
                    if isinstance(name, str):
                        exposed = self._expose(server, name)
                        routes.append(
                            ToolRoute(exposed, server, name, {**tool, "name": exposed})
                        )
            visible = self.enforcer.on_tools(routes)
            self._routes = {route.exposed: route for route in visible}
            self._routes_at = time.monotonic()
            return visible

    async def _tools_list(
        self, session: ClientSession, params: dict[str, Any]
    ) -> dict[str, Any]:
        routes = await self.refresh_tools()
        return {"tools": [route.definition for route in routes]}

    async def _resolve_tool(self, name: str) -> ToolRoute | None:
        if time.monotonic() - self._routes_at > self.tools_ttl:
            await self.refresh_tools()
        return self._routes.get(name)

    async def _tools_call(
        self, session: ClientSession, params: dict[str, Any]
    ) -> dict[str, Any]:
        name = params.get("name")
        if not isinstance(name, str):
            raise RpcError(INVALID_PARAMS, "tools/call requires a tool name")
        arguments = params.get("arguments", {})
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise RpcError(INVALID_PARAMS, "tool arguments must be an object")
        route = await self._resolve_tool(name)
        outcome = self.enforcer.before_call(session, route, name, arguments)
        if not outcome.forward:
            if outcome.result is None:
                raise RpcError(INTERNAL_ERROR, "enforcer returned no result")
            return outcome.result
        if route is None:
            raise RpcError(INVALID_PARAMS, f"unknown tool: {name}")
        forwarded = {k: v for k, v in params.items() if k != "name"}
        forwarded["name"] = route.name
        progress_key = self._claim_progress(session, route.server, forwarded)
        try:
            result = await self.downstreams[route.server].request(
                "tools/call", forwarded, self.call_timeout
            )
        except RpcError as exc:
            self.enforcer.on_call_failed(session, route, exc, outcome.context)
            raise
        finally:
            if progress_key is not None:
                self._progress.pop(progress_key, None)
        return self.enforcer.after_call(session, route, arguments, result, outcome.context)

    def _claim_progress(
        self, session: ClientSession, server: str, forwarded: dict[str, Any]
    ) -> tuple[str, str | int] | None:
        """Remember which session asked for progress. A token in use is dropped, not shared."""
        meta = forwarded.get("_meta")
        if not isinstance(meta, dict) or "progressToken" not in meta:
            return None
        token = meta["progressToken"]
        key = (server, token)
        if (
            isinstance(token, bool)
            or not isinstance(token, str | int)
            or key in self._progress
        ):
            forwarded["_meta"] = {k: v for k, v in meta.items() if k != "progressToken"}
            return None
        self._progress[key] = session
        return key

    async def _user_input(
        self, session: ClientSession, params: dict[str, Any]
    ) -> dict[str, Any]:
        """The client host passes on what the user typed. A model cannot send this method,
        because it can only ask the host for tool calls."""
        text = params.get("text")
        if not isinstance(text, str) or not text.strip():
            raise RpcError(INVALID_PARAMS, f"{USER_INPUT_METHOD} requires non-empty text")
        if len(text) > MAX_USER_INPUT_CHARS:
            raise RpcError(INVALID_PARAMS, "user input is too long")
        return self.enforcer.on_user_input(session, text)

    async def _resources_list(
        self, session: ClientSession, params: dict[str, Any]
    ) -> dict[str, Any]:
        listed = await self._gather_lists("resources/list", "resources", "resources")
        owners: dict[str, str] = {}
        duplicated: set[str] = set()
        resources: list[dict[str, Any]] = []
        for server, items in listed:
            for item in items:
                uri = item.get("uri")
                if not isinstance(uri, str):
                    continue
                if uri in owners:
                    duplicated.add(uri)  # An ambiguous URI could read the wrong server.
                    continue
                owners[uri] = server
                resources.append(item)
        for uri in duplicated:
            owners.pop(uri, None)
        self._resources = owners
        return {"resources": [r for r in resources if r["uri"] not in duplicated]}

    async def _templates_list(
        self, session: ClientSession, params: dict[str, Any]
    ) -> dict[str, Any]:
        listed = await self._gather_lists(
            "resources/templates/list", "resourceTemplates", "resources"
        )
        return {"resourceTemplates": [item for _, items in listed for item in items]}

    async def _resources_read(
        self, session: ClientSession, params: dict[str, Any]
    ) -> dict[str, Any]:
        uri = params.get("uri")
        if not isinstance(uri, str):
            raise RpcError(INVALID_PARAMS, "resources/read requires a uri")
        if uri not in self._resources:
            await self._resources_list(session, {})
        server = self._resources.get(uri)
        if server is None:
            raise RpcError(INVALID_PARAMS, "resource not found or ambiguous", {"uri": uri})
        if not self.enforcer.allow_content(session, "resource", server, uri):
            raise RpcError(INVALID_PARAMS, "resource denied by policy", {"uri": uri})
        result = await self.downstreams[server].request(
            "resources/read", params, self.call_timeout
        )
        return self.enforcer.after_content(session, "resource", server, uri, result)

    async def _prompts_list(
        self, session: ClientSession, params: dict[str, Any]
    ) -> dict[str, Any]:
        listed = await self._gather_lists("prompts/list", "prompts", "prompts")
        routes: dict[str, tuple[str, str]] = {}
        prompts: list[dict[str, Any]] = []
        for server, items in listed:
            for item in items:
                name = item.get("name")
                if isinstance(name, str):
                    exposed = self._expose(server, name)
                    routes[exposed] = (server, name)
                    prompts.append({**item, "name": exposed})
        self._prompts = routes
        return {"prompts": prompts}

    async def _prompts_get(
        self, session: ClientSession, params: dict[str, Any]
    ) -> dict[str, Any]:
        name = params.get("name")
        if not isinstance(name, str):
            raise RpcError(INVALID_PARAMS, "prompts/get requires a name")
        if name not in self._prompts:
            await self._prompts_list(session, {})
        route = self._prompts.get(name)
        if route is None:
            raise RpcError(INVALID_PARAMS, f"unknown prompt: {name}")
        server, real_name = route
        if not self.enforcer.allow_content(session, "prompt", server, name):
            raise RpcError(INVALID_PARAMS, "prompt denied by policy")
        forwarded = {**params, "name": real_name}
        try:
            result = await self.downstreams[server].request(
                "prompts/get", forwarded, self.call_timeout
            )
        except KeyError as exc:  # pragma: no cover
            raise RpcError(DOWNSTREAM_UNAVAILABLE, "server not found") from exc
        return self.enforcer.after_content(session, "prompt", server, name, result)
