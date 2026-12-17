"""Serve the gateway to an MCP client over stdin and stdout."""

from __future__ import annotations

import asyncio
import contextlib
import sys
import threading
import uuid
from typing import BinaryIO

from agentgw.proxy.gateway import ClientSession, Gateway
from agentgw.proxy.jsonrpc import (
    INVALID_REQUEST,
    MAX_MESSAGE_BYTES,
    Message,
    RpcError,
    encode,
    error_message,
    parse_message,
)


def _read_stdin(
    stream: BinaryIO, loop: asyncio.AbstractEventLoop, queue: asyncio.Queue[bytes | None]
) -> None:
    # A thread is used because Windows cannot attach stdin pipes to the asyncio loop.
    try:
        while line := stream.readline(MAX_MESSAGE_BYTES + 1):
            loop.call_soon_threadsafe(queue.put_nowait, line)
    except (OSError, ValueError):
        pass
    finally:
        with contextlib.suppress(RuntimeError):
            loop.call_soon_threadsafe(queue.put_nowait, None)


async def serve_stdio(
    gateway: Gateway,
    agent: str,
    *,
    stdin: BinaryIO | None = None,
    stdout: BinaryIO | None = None,
) -> None:
    input_stream = stdin or sys.stdin.buffer
    output_stream = stdout or sys.stdout.buffer
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue[bytes | None] = asyncio.Queue()
    write_lock = asyncio.Lock()

    async def send(message: Message) -> None:
        data = encode(message) + b"\n"
        async with write_lock:
            await asyncio.to_thread(_write, output_stream, data)

    # One stdio connection is one taint scope, so state cannot leak between clients.
    session_id = uuid.uuid4().hex
    session = ClientSession(id=session_id, agent=agent, taint_scope=session_id, send=send)
    gateway.register(session)
    threading.Thread(target=_read_stdin, args=(input_stream, loop, queue), daemon=True).start()
    tasks: set[asyncio.Task[None]] = set()

    async def handle(message: Message) -> None:
        response = await gateway.dispatch(session, message)
        if response is not None:
            with contextlib.suppress(OSError, ValueError):
                await send(response)

    try:
        while (line := await queue.get()) is not None:
            if not line.strip():
                continue
            try:
                if len(line) > MAX_MESSAGE_BYTES:
                    raise RpcError(INVALID_REQUEST, "message exceeds size limit")
                message = parse_message(line)
            except RpcError as exc:
                await send(error_message(None, exc))
                continue
            if message.get("method") == "notifications/cancelled":
                await gateway.dispatch(session, message)
                continue
            task = asyncio.create_task(handle(message))
            # dispatch() registers the task on its first step. Yield once so a cancel
            # sent immediately after this request can find it.
            await asyncio.sleep(0)
            tasks.add(task)
            task.add_done_callback(tasks.discard)
        if tasks:
            await asyncio.wait(tasks, timeout=5)
    finally:
        for task in tasks:
            task.cancel()
        gateway.unregister(session)


def _write(stream: BinaryIO, data: bytes) -> None:
    stream.write(data)
    stream.flush()
