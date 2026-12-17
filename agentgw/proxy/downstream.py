"""Connections from AgentGW to real MCP servers.

Each connection negotiates its own protocol generation, so a client on one MCP revision
can use a server on another.
"""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import json
import logging
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable, Sequence
from typing import Any

import httpx

from agentgw.proxy.jsonrpc import (
    DOWNSTREAM_TIMEOUT,
    DOWNSTREAM_UNAVAILABLE,
    MAX_MESSAGE_BYTES,
    METHOD_NOT_FOUND,
    Message,
    RpcError,
    encode,
    error_message,
    is_notification,
    is_request,
    parse_message,
)

log = logging.getLogger("agentgw.downstream")

MODERN_VERSION = "2026-07-28"
LEGACY_VERSION = "2025-11-25"
META_PREFIX = "io.modelcontextprotocol/"
META_VERSION = f"{META_PREFIX}protocolVersion"
META_CAPABILITIES = f"{META_PREFIX}clientCapabilities"
META_CLIENT_INFO = f"{META_PREFIX}clientInfo"
CLIENT_INFO = {"name": "agentgw", "version": "0.2.0"}

NotificationHandler = Callable[[str, Message], Awaitable[None]]


class Downstream(ABC):
    """One real MCP server."""

    def __init__(self, name: str, *, start_timeout: float = 60.0) -> None:
        self.name = name
        self.start_timeout = start_timeout
        self.modern = False
        self.capabilities: dict[str, Any] = {}
        self.on_notification: NotificationHandler | None = None
        self._ready = False
        self._start_lock = asyncio.Lock()

    async def ensure_ready(self) -> None:
        if self._ready:
            return
        async with self._start_lock:
            if self._ready:
                return
            try:
                async with asyncio.timeout(self.start_timeout):
                    await self._open()
                    await self._negotiate()
            except TimeoutError as exc:
                await self._abort()
                raise RpcError(
                    DOWNSTREAM_UNAVAILABLE, f"server '{self.name}' did not start in time"
                ) from exc
            except (OSError, httpx.HTTPError) as exc:
                await self._abort()
                raise RpcError(
                    DOWNSTREAM_UNAVAILABLE, f"server '{self.name}' is unavailable"
                ) from exc
            self._ready = True

    async def _negotiate(self) -> None:
        discover_params = {
            "_meta": {
                META_VERSION: MODERN_VERSION,
                META_CAPABILITIES: {},
                META_CLIENT_INFO: CLIENT_INFO,
            }
        }
        try:
            result = await self._send_request("server/discover", discover_params, 30.0)
            if MODERN_VERSION in result.get("supportedVersions", []):
                self.modern = True
                self.capabilities = result.get("capabilities", {})
                return
        except RpcError as exc:
            if exc.code == DOWNSTREAM_UNAVAILABLE:
                raise
        result = await self._send_request(
            "initialize",
            {"protocolVersion": LEGACY_VERSION, "capabilities": {}, "clientInfo": CLIENT_INFO},
            30.0,
        )
        self.modern = False
        self.capabilities = result.get("capabilities", {})
        self._on_legacy_initialized(result)
        await self._send_notification("notifications/initialized", {})

    def _on_legacy_initialized(self, result: dict[str, Any]) -> None:  # noqa: B027
        """Hook for transports that must remember negotiated state."""

    def shape_params(self, params: dict[str, Any] | None) -> dict[str, Any]:
        """Set protocol metadata for this server's generation, whatever the client spoke."""
        shaped = dict(params or {})
        meta = {
            key: value
            for key, value in dict(shaped.get("_meta") or {}).items()
            if not key.startswith(META_PREFIX)
        }
        if self.modern:
            meta[META_VERSION] = MODERN_VERSION
            meta[META_CAPABILITIES] = {}
            meta[META_CLIENT_INFO] = CLIENT_INFO
        if meta:
            shaped["_meta"] = meta
        else:
            shaped.pop("_meta", None)
        return shaped

    async def request(
        self, method: str, params: dict[str, Any] | None = None, timeout: float = 60.0
    ) -> dict[str, Any]:
        await self.ensure_ready()
        return await self._send_request(method, self.shape_params(params), timeout)

    async def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        await self.ensure_ready()
        await self._send_notification(method, self.shape_params(params))

    @abstractmethod
    async def _open(self) -> None: ...

    @abstractmethod
    async def _send_request(
        self, method: str, params: dict[str, Any], timeout: float
    ) -> dict[str, Any]: ...

    @abstractmethod
    async def _send_notification(self, method: str, params: dict[str, Any]) -> None: ...

    @abstractmethod
    async def _abort(self) -> None: ...

    async def close(self) -> None:
        self._ready = False
        await self._abort()


class StdioDownstream(Downstream):
    """An MCP server run as a child process. It restarts on the next call after a crash."""

    def __init__(
        self,
        name: str,
        command: Sequence[str],
        *,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
        start_timeout: float = 60.0,
    ) -> None:
        super().__init__(name, start_timeout=start_timeout)
        self.command = list(command)
        self.env = env
        self.cwd = cwd
        self._proc: asyncio.subprocess.Process | None = None
        self._pending: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self._ids = itertools.count(1)
        self._write_lock = asyncio.Lock()
        self._tasks: list[asyncio.Task[None]] = []

    async def _open(self) -> None:
        self._proc = await asyncio.create_subprocess_exec(
            *self.command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=self.env,
            cwd=self.cwd,
            limit=MAX_MESSAGE_BYTES,
        )
        self._tasks = [
            asyncio.create_task(self._read_loop(self._proc)),
            asyncio.create_task(self._drain_stderr(self._proc)),
        ]

    async def _drain_stderr(self, proc: asyncio.subprocess.Process) -> None:
        assert proc.stderr is not None  # noqa: S101
        with contextlib.suppress(ValueError, OSError):
            while line := await proc.stderr.readline():
                log.debug("%s stderr: %s", self.name, line[:500].decode("utf-8", "replace"))

    async def _read_loop(self, proc: asyncio.subprocess.Process) -> None:
        assert proc.stdout is not None  # noqa: S101
        reason = f"server '{self.name}' exited"
        try:
            while line := await proc.stdout.readline():
                if not line.strip():
                    continue
                try:
                    message = parse_message(line)
                except RpcError:
                    log.warning("%s sent a malformed message", self.name)
                    continue
                await self._on_message(message)
        except ValueError:
            reason = f"server '{self.name}' sent a message over the size limit"
        except OSError:
            pass
        finally:
            self._mark_dead(proc, reason)

    async def _on_message(self, message: Message) -> None:
        if is_request(message):
            # Server-initiated requests (sampling, elicitation, roots) would let a tool
            # drive the model or read client state, so AgentGW refuses them.
            refusal = RpcError(METHOD_NOT_FOUND, "refused by AgentGW: server-initiated request")
            with contextlib.suppress(OSError, RuntimeError):
                await self._write(error_message(message["id"], refusal))
        elif is_notification(message):
            if self.on_notification is not None:
                await self.on_notification(self.name, message)
        else:
            future = self._pending.pop(message["id"], None) if isinstance(
                message["id"], int
            ) else None
            if future is None or future.done():
                return
            if "error" in message:
                error = message["error"] if isinstance(message["error"], dict) else {}
                future.set_exception(
                    RpcError(
                        int(error.get("code", -32603)),
                        str(error.get("message", "server error")),
                        error.get("data"),
                    )
                )
            elif isinstance(message["result"], dict):
                future.set_result(message["result"])
            else:
                future.set_exception(RpcError(-32603, "server returned a non-object result"))

    def _mark_dead(self, proc: asyncio.subprocess.Process, reason: str) -> None:
        if self._proc is proc:
            self._ready = False
            self._proc = None
        with contextlib.suppress(ProcessLookupError):
            if proc.returncode is None:
                proc.kill()
        pending, self._pending = self._pending, {}
        for future in pending.values():
            if not future.done():
                future.set_exception(RpcError(DOWNSTREAM_UNAVAILABLE, reason))

    async def _write(self, message: Message) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None:
            raise RpcError(DOWNSTREAM_UNAVAILABLE, f"server '{self.name}' is not running")
        async with self._write_lock:
            try:
                proc.stdin.write(encode(message) + b"\n")
                await proc.stdin.drain()
            except (OSError, RuntimeError) as exc:
                raise RpcError(
                    DOWNSTREAM_UNAVAILABLE, f"server '{self.name}' is not running"
                ) from exc

    async def _send_request(
        self, method: str, params: dict[str, Any], timeout: float
    ) -> dict[str, Any]:
        request_id = next(self._ids)
        future: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
        self._pending[request_id] = future
        try:
            await self._write(
                {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
            )
            async with asyncio.timeout(timeout):
                return await future
        except TimeoutError as exc:
            await self._cancel_remote(request_id, "timeout")
            raise RpcError(DOWNSTREAM_TIMEOUT, f"server '{self.name}' timed out") from exc
        except asyncio.CancelledError:
            await asyncio.shield(self._cancel_remote(request_id, "client cancelled"))
            raise
        finally:
            self._pending.pop(request_id, None)

    async def _cancel_remote(self, request_id: int, reason: str) -> None:
        with contextlib.suppress(RpcError):
            await self._send_notification(
                "notifications/cancelled", {"requestId": request_id, "reason": reason}
            )

    async def _send_notification(self, method: str, params: dict[str, Any]) -> None:
        await self._write({"jsonrpc": "2.0", "method": method, "params": params})

    async def _abort(self) -> None:
        proc, self._proc = self._proc, None
        self._ready = False
        if proc is not None:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(proc.wait(), 5)
            self._mark_dead(proc, f"server '{self.name}' was closed")
        for task in self._tasks:
            task.cancel()
        for task in self._tasks:
            with contextlib.suppress(asyncio.CancelledError):
                await task
        self._tasks = []
        if proc is not None and proc.stdin is not None:
            with contextlib.suppress(OSError, RuntimeError):
                proc.stdin.close()


class HttpDownstream(Downstream):
    """An MCP server reached over Streamable HTTP."""

    def __init__(
        self,
        name: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        start_timeout: float = 60.0,
    ) -> None:
        super().__init__(name, start_timeout=start_timeout)
        self.url = url
        self.headers = dict(headers or {})
        self._client: httpx.AsyncClient | None = None
        self._ids = itertools.count(1)
        self._session_id: str | None = None
        self._legacy_version: str | None = None

    async def _open(self) -> None:
        self._client = httpx.AsyncClient(timeout=None, follow_redirects=False)  # noqa: S113

    def _on_legacy_initialized(self, result: dict[str, Any]) -> None:
        version = result.get("protocolVersion")
        self._legacy_version = version if isinstance(version, str) else LEGACY_VERSION

    def _request_headers(self, method: str, params: dict[str, Any]) -> dict[str, str]:
        headers = {
            **self.headers,
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        meta = params.get("_meta") or {}
        version = meta.get(META_VERSION) if isinstance(meta, dict) else None
        if version:
            headers["MCP-Protocol-Version"] = str(version)
            headers["Mcp-Method"] = method
            name = params.get("name") or params.get("uri")
            if isinstance(name, str) and name.isascii():
                headers["Mcp-Name"] = name
        elif self._legacy_version:
            headers["MCP-Protocol-Version"] = self._legacy_version
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        return headers

    async def _send_request(
        self, method: str, params: dict[str, Any], timeout: float
    ) -> dict[str, Any]:
        client = self._client
        if client is None:
            raise RpcError(DOWNSTREAM_UNAVAILABLE, f"server '{self.name}' is not connected")
        request_id = next(self._ids)
        body = encode({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params})
        try:
            async with (
                asyncio.timeout(timeout),
                client.stream(
                    "POST",
                    self.url,
                    content=body,
                    headers=self._request_headers(method, params),
                ) as response,
            ):
                if session := response.headers.get("mcp-session-id"):
                    self._session_id = session
                if response.status_code >= 400 and "json" not in response.headers.get(
                    "content-type", ""
                ):
                    raise RpcError(
                        DOWNSTREAM_UNAVAILABLE,
                        f"server '{self.name}' returned HTTP {response.status_code}",
                    )
                if "text/event-stream" in response.headers.get("content-type", ""):
                    return await self._read_sse(response, request_id)
                payload = await self._read_limited(response)
                return self._unwrap(parse_message(payload))
        except TimeoutError as exc:
            with contextlib.suppress(RpcError, httpx.HTTPError):
                await self._send_notification(
                    "notifications/cancelled", {"requestId": request_id, "reason": "timeout"}
                )
            raise RpcError(DOWNSTREAM_TIMEOUT, f"server '{self.name}' timed out") from exc
        except httpx.HTTPError as exc:
            self._ready = False
            raise RpcError(
                DOWNSTREAM_UNAVAILABLE, f"server '{self.name}' is unavailable"
            ) from exc

    @staticmethod
    async def _read_limited(response: httpx.Response) -> bytes:
        chunks: list[bytes] = []
        total = 0
        async for chunk in response.aiter_bytes():
            total += len(chunk)
            if total > MAX_MESSAGE_BYTES:
                raise RpcError(DOWNSTREAM_UNAVAILABLE, "server response exceeds size limit")
            chunks.append(chunk)
        return b"".join(chunks)

    async def _read_sse(self, response: httpx.Response, request_id: int) -> dict[str, Any]:
        data: list[str] = []
        total = 0
        async for line in response.aiter_lines():
            total += len(line)
            if total > MAX_MESSAGE_BYTES:
                raise RpcError(DOWNSTREAM_UNAVAILABLE, "server response exceeds size limit")
            if line.startswith("data:"):
                data.append(line[5:].lstrip())
            elif not line and data:
                joined, data = "\n".join(data), []
                total = 0
                try:
                    message = parse_message(joined)
                except RpcError:
                    continue
                if is_notification(message):
                    if self.on_notification is not None:
                        await self.on_notification(self.name, message)
                elif message.get("id") == request_id and "method" not in message:
                    return self._unwrap(message)
        raise RpcError(DOWNSTREAM_UNAVAILABLE, "server closed the stream without a response")

    @staticmethod
    def _unwrap(message: Message) -> dict[str, Any]:
        if "error" in message:
            error = message["error"] if isinstance(message["error"], dict) else {}
            raise RpcError(
                int(error.get("code", -32603)),
                str(error.get("message", "server error")),
                error.get("data"),
            )
        result = message.get("result")
        if not isinstance(result, dict):
            raise RpcError(-32603, "server returned a non-object result")
        return result

    async def _send_notification(self, method: str, params: dict[str, Any]) -> None:
        client = self._client
        if client is None:
            raise RpcError(DOWNSTREAM_UNAVAILABLE, f"server '{self.name}' is not connected")
        body = json.dumps({"jsonrpc": "2.0", "method": method, "params": params})
        try:
            await client.post(
                self.url,
                content=body,
                headers=self._request_headers(method, params),
                timeout=10.0,
            )
        except httpx.HTTPError as exc:
            raise RpcError(
                DOWNSTREAM_UNAVAILABLE, f"server '{self.name}' is unavailable"
            ) from exc

    async def _abort(self) -> None:
        client, self._client = self._client, None
        self._session_id = None
        self._ready = False
        if client is not None:
            with contextlib.suppress(httpx.HTTPError):
                await client.aclose()


LocalHandler = Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]]


class LocalDownstream(Downstream):
    """An in-process server, used by tests, the demo and the benchmark."""

    def __init__(self, name: str, handler: LocalHandler) -> None:
        super().__init__(name)
        self.handler = handler

    async def _open(self) -> None:
        return None

    async def _negotiate(self) -> None:
        self.modern = True
        self.capabilities = {"tools": {}, "resources": {}, "prompts": {}}

    async def _send_request(
        self, method: str, params: dict[str, Any], timeout: float
    ) -> dict[str, Any]:
        try:
            async with asyncio.timeout(timeout):
                return await self.handler(method, params)
        except TimeoutError as exc:
            raise RpcError(DOWNSTREAM_TIMEOUT, f"server '{self.name}' timed out") from exc

    async def _send_notification(self, method: str, params: dict[str, Any]) -> None:
        return None

    async def _abort(self) -> None:
        return None
