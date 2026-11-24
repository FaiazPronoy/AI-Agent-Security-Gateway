"""A real MCP server built with the official SDK, used to test transparency."""

import sys

from mcp.server.mcpserver import MCPServer

server = MCPServer("fixture", version="1.0")


@server.tool()
def add(a: int, b: int) -> int:
    """Add two integers."""
    return a + b


@server.tool()
def echo(text: str) -> str:
    """Return the text unchanged."""
    return text


@server.tool()
def fail() -> str:
    """Always raise an error."""
    raise ValueError("deliberate failure")


@server.resource("note://greeting")
def greeting() -> str:
    """A fixed note."""
    return "hello from resource"


@server.prompt()
def welcome(name: str) -> str:
    """Build a greeting prompt."""
    return f"Welcome, {name}"


if __name__ == "__main__":
    if len(sys.argv) > 1:
        server.run(
            "streamable-http", host="127.0.0.1", port=int(sys.argv[1]), stateless_http=True,
            json_response=True,
        )
    else:
        server.run("stdio")
