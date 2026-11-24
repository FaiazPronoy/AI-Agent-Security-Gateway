"""A dependency-free stdio MCP server with controllable failure modes."""

import json
import sys
import time

TOOLS = [
    {"name": name, "description": name, "inputSchema": {"type": "object"}}
    for name in ("ping_tool", "slow", "crash", "big")
]


def reply(request_id, result):
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": request_id, "result": result}) + "\n")
    sys.stdout.flush()


for line in sys.stdin:
    message = json.loads(line)
    method = message.get("method")
    request_id = message.get("id")
    if request_id is None:
        continue
    if method == "server/discover":
        sys.stdout.write(
            json.dumps(
                {"jsonrpc": "2.0", "id": request_id,
                 "error": {"code": -32601, "message": "not found"}}
            ) + "\n"
        )
        sys.stdout.flush()
    elif method == "initialize":
        reply(request_id, {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}},
                           "serverInfo": {"name": "raw", "version": "1"}})
    elif method == "tools/list":
        reply(request_id, {"tools": TOOLS})
    elif method == "tools/call":
        name = message["params"]["name"]
        if name == "crash":
            sys.exit(3)
        if name == "slow":
            time.sleep(float(message["params"].get("arguments", {}).get("seconds", 5)))
        size = int(message["params"].get("arguments", {}).get("size", 2)) if name == "big" else 2
        reply(request_id, {"content": [{"type": "text", "text": "x" * size}], "isError": False})
