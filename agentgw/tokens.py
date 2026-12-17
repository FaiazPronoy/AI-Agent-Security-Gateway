"""Bearer tokens that tie an HTTP client to one agent identity.

Only SHA-256 hashes are stored. The token itself is shown once, when it is created.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agentgw.keys import restrict_file

AGENT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


class TokenError(ValueError):
    """The token store or a request to it is invalid."""


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class AgentTokens:
    def __init__(self, state: Path) -> None:
        self.path = state / "keys" / "agent_tokens.json"
        self._cache: tuple[int, dict[str, str]] = (-2, {})

    def current(self) -> dict[str, str]:
        """Token hashes as of the file on disk now, so a revoke takes effect at once."""
        try:
            stamp = self.path.stat().st_mtime_ns
        except OSError:
            stamp = -1
        if stamp != self._cache[0]:
            self._cache = (stamp, self.hashes() if stamp != -1 else {})
        return dict(self._cache[1])

    def _read(self) -> dict[str, dict[str, Any]]:
        if not self.path.exists():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise TokenError(f"cannot read {self.path}") from exc
        if not isinstance(data, dict):
            raise TokenError(f"{self.path} is not a token store")
        return data

    def _write(self, data: dict[str, dict[str, Any]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(data, indent=2), encoding="utf-8")
        restrict_file(temporary)
        temporary.replace(self.path)

    def create(self, agent: str) -> str:
        if not AGENT_NAME.fullmatch(agent):
            raise TokenError("agent names use letters, digits, '.', '_' and '-', up to 64")
        token = "agentgw_" + secrets.token_urlsafe(32)
        data = self._read()
        data[token_hash(token)] = {
            "agent": agent,
            "created": datetime.now(UTC).isoformat(timespec="seconds"),
        }
        self._write(data)
        return token

    def revoke(self, agent: str) -> int:
        data = self._read()
        kept = {digest: item for digest, item in data.items() if item.get("agent") != agent}
        self._write(kept)
        return len(data) - len(kept)

    def list(self) -> list[dict[str, str]]:
        return [
            {"agent": str(item.get("agent")), "created": str(item.get("created")),
             "id": digest[:12]}
            for digest, item in sorted(self._read().items(), key=lambda pair: str(pair[1]))
        ]

    def hashes(self) -> dict[str, str]:
        """Map each token hash to its agent, for the HTTP endpoint."""
        return {digest: str(item["agent"]) for digest, item in self._read().items()}
