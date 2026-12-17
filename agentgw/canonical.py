"""Deterministic JSON encoding, used for every hash and signature in AgentGW.

Follows the shape of RFC 8785: sorted keys, no whitespace, UTF-8, and integral floats
written as integers. Strings are deliberately not Unicode-normalized, because two strings
that look the same but differ in bytes must produce different hashes.
"""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any


class CanonicalizationError(ValueError):
    """The value cannot be represented canonically."""


def _prepare(value: Any) -> Any:
    if isinstance(value, bool) or value is None or isinstance(value, str | int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CanonicalizationError("non-finite numbers have no canonical form")
        return int(value) if value.is_integer() and abs(value) < 2**53 else value
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalizationError("object keys must be strings")
            out[key] = _prepare(item)
        return out
    if isinstance(value, list | tuple):
        return [_prepare(item) for item in value]
    raise CanonicalizationError(f"unsupported type: {type(value).__name__}")


def canonical_json(value: Any) -> bytes:
    """Return the canonical UTF-8 encoding of a JSON-compatible value."""
    try:
        prepared = _prepare(value)
        text = json.dumps(
            prepared, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        )
        return text.encode("utf-8")
    except RecursionError as exc:
        raise CanonicalizationError("value is nested too deeply") from exc
    except UnicodeEncodeError as exc:
        raise CanonicalizationError("value contains an unpaired surrogate") from exc


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_hash(value: Any) -> str:
    """Return the SHA-256 hex digest of a value's canonical encoding."""
    return sha256_hex(canonical_json(value))
