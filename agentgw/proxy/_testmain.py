"""Run a passthrough gateway around one stdio server. Used only by conformance tests."""

from __future__ import annotations

import asyncio
import sys

from agentgw.proxy.downstream import StdioDownstream
from agentgw.proxy.gateway import Gateway
from agentgw.proxy.stdio import serve_stdio


async def main(argv: list[str]) -> None:
    namespace = "--no-namespace" not in argv
    command = [arg for arg in argv if arg != "--no-namespace"]
    gateway = Gateway(
        {"server": StdioDownstream("server", command, start_timeout=120)}, namespace=namespace
    )
    try:
        await serve_stdio(gateway, "conformance")
    finally:
        await gateway.close()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1:]))
