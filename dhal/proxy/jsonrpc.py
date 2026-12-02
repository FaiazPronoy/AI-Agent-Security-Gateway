"""Strict JSON-RPC 2.0 parsing and message builders for the MCP wire format."""

from __future__ import annotations

import json
import re
from typing import Any

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
HEADER_MISMATCH = -32020
UNSUPPORTED_PROTOCOL_VERSION = -32022
DOWNSTREAM_UNAVAILABLE = -32050
DOWNSTREAM_TIMEOUT = -32051

MAX_MESSAGE_BYTES = 32 * 1024 * 1024

Message = dict[str, Any]


class RpcError(Exception):
    """A JSON-RPC error that can be returned to the peer."""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data

    def to_error(self) -> dict[str, Any]:
        error: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.data is not None:
            error["data"] = self.data
        return error


def _reject_constant(name: str) -> Any:
    raise ValueError(f"invalid JSON constant: {name}")


_SURROGATE_ESCAPE = re.compile(rb"\\u[dD][89a-fA-F]", re.ASCII)


def _has_lone_surrogate(value: Any) -> bool:
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            return True
        return False
    if isinstance(value, dict):
        return any(_has_lone_surrogate(k) or _has_lone_surrogate(v) for k, v in value.items())
    if isinstance(value, list):
        return any(_has_lone_surrogate(item) for item in value)
    return False


def parse_message(raw: bytes | str) -> Message:
    """Parse one JSON-RPC message. Raises RpcError for anything malformed."""
    if len(raw) > MAX_MESSAGE_BYTES:
        raise RpcError(INVALID_REQUEST, "message exceeds size limit")
    try:
        value = json.loads(raw, parse_constant=_reject_constant)
    except (ValueError, RecursionError) as exc:
        raise RpcError(PARSE_ERROR, "invalid JSON") from exc
    # JSON may escape half of a surrogate pair. Such a string cannot be encoded, hashed or
    # forwarded, so it would reach the audit step and fail there. It is rejected here instead.
    data = raw if isinstance(raw, bytes) else raw.encode("utf-8", "surrogatepass")
    if _SURROGATE_ESCAPE.search(data) and _has_lone_surrogate(value):
        raise RpcError(PARSE_ERROR, "invalid JSON: unpaired surrogate")
    if not isinstance(value, dict):
        raise RpcError(INVALID_REQUEST, "message must be a JSON object")
    if value.get("jsonrpc") != "2.0":
        raise RpcError(INVALID_REQUEST, "jsonrpc must be '2.0'")
    if "id" in value and (
        isinstance(value["id"], bool) or not isinstance(value["id"], str | int)
    ):
        raise RpcError(INVALID_REQUEST, "id must be a string or integer")
    if "method" in value:
        if not isinstance(value["method"], str):
            raise RpcError(INVALID_REQUEST, "method must be a string")
        if "params" in value and not isinstance(value["params"], dict):
            raise RpcError(INVALID_PARAMS, "params must be an object")
    elif "id" not in value or ("result" in value) == ("error" in value):
        raise RpcError(INVALID_REQUEST, "not a valid request, notification or response")
    return value


def is_request(message: Message) -> bool:
    return "method" in message and "id" in message


def is_notification(message: Message) -> bool:
    return "method" in message and "id" not in message


def is_response(message: Message) -> bool:
    return "method" not in message


def result_message(request_id: Any, result: dict[str, Any]) -> Message:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def error_message(request_id: Any, error: RpcError) -> Message:
    return {"jsonrpc": "2.0", "id": request_id, "error": error.to_error()}


def encode(message: Message) -> bytes:
    return json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
