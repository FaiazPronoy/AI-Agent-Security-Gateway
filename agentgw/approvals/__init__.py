"""Human approvals bound to one exact action.

An approval is an Ed25519 signature over the action hash, its expiry and a nonce. It is
single-use, and it does not match if the tool, tool definition, session or any argument
changes. The agent's MCP channel has no operation that reaches this module's decide().
"""

from __future__ import annotations

import json
import secrets
import time
import uuid
from collections.abc import Callable
from typing import Any

from agentgw.canonical import canonical_hash, canonical_json
from agentgw.keys import KeyStore, sign_b64, verify_b64
from agentgw.store import Store

KEY_NAME = "approval"
DEFAULT_TTL_SECONDS = 300.0


class ApprovalError(ValueError):
    """The approval decision is not valid."""


def action_hash(
    agent: str, scope: str, tool: str, tool_hash: str | None, arguments: dict[str, Any]
) -> str:
    return canonical_hash(
        {
            "agent": agent,
            "scope": scope,
            "tool": tool,
            "tool_hash": tool_hash,
            "arguments": arguments,
        }
    )


def _grant_payload(approval_id: str, digest: str, expires: float, nonce: str, who: str) -> bytes:
    return canonical_json(
        {
            "id": approval_id,
            "action_hash": digest,
            "expires_at": repr(expires),
            "nonce": nonce,
            "approver": who,
        }
    )


class ApprovalService:
    def __init__(
        self,
        store: Store,
        keys: KeyStore,
        *,
        ttl: float = DEFAULT_TTL_SECONDS,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.store = store
        self.keys = keys
        self.ttl = ttl
        self.clock = clock

    def request(
        self,
        digest: str,
        agent: str,
        scope: str,
        tool: str,
        arguments: dict[str, Any],
        context: dict[str, Any],
    ) -> str:
        """Return the pending approval for this exact action, creating it if needed."""
        now = self.clock()
        with self.store.lock:
            existing = self.store.db.execute(
                "SELECT id FROM approvals WHERE action_hash=? AND status IN ('pending','approved') "
                "AND expires_at>? ORDER BY created_at DESC LIMIT 1",
                (digest, now),
            ).fetchone()
            if existing is not None:
                return str(existing["id"])
            approval_id = uuid.uuid4().hex
            self.store.db.execute(
                "INSERT INTO approvals(id, action_hash, agent, scope, tool, arguments, context, "
                "status, created_at, expires_at, nonce) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    approval_id,
                    digest,
                    agent,
                    scope,
                    tool,
                    canonical_json(arguments).decode("utf-8"),
                    canonical_json(context).decode("utf-8"),
                    "pending",
                    now,
                    now + self.ttl,
                    secrets.token_hex(16),
                ),
            )
            return approval_id

    def decide(self, approval_id: str, approver: str, approve: bool) -> dict[str, Any]:
        """Record a human decision. The approver can never be the requesting agent."""
        name = approver.strip()
        if not name:
            raise ApprovalError("an approver name is required")
        now = self.clock()
        with self.store.lock:
            row = self.store.db.execute(
                "SELECT * FROM approvals WHERE id=?", (approval_id,)
            ).fetchone()
            if row is None:
                raise ApprovalError("approval not found")
            if name.casefold() == str(row["agent"]).casefold():
                raise ApprovalError("the requesting agent cannot approve its own action")
            if row["status"] != "pending":
                raise ApprovalError(f"approval is already {row['status']}")
            if float(row["expires_at"]) <= now:
                self.store.db.execute(
                    "UPDATE approvals SET status='expired', arguments=NULL WHERE id=?",
                    (approval_id,),
                )
                raise ApprovalError("approval has expired")
            if approve:
                signature = sign_b64(
                    self.keys.signing_key(KEY_NAME),
                    _grant_payload(
                        approval_id,
                        row["action_hash"],
                        float(row["expires_at"]),
                        row["nonce"],
                        name,
                    ),
                )
                updated = self.store.db.execute(
                    "UPDATE approvals SET status='approved', approver=?, decided_at=?, "
                    "signature=? WHERE id=? AND status='pending'",
                    (name, now, signature, approval_id),
                )
            else:
                updated = self.store.db.execute(
                    "UPDATE approvals SET status='rejected', approver=?, decided_at=?, "
                    "arguments=NULL WHERE id=? AND status='pending'",
                    (name, now, approval_id),
                )
            if updated.rowcount != 1:
                raise ApprovalError("approval changed while deciding")
        result = self.get(approval_id)
        if result is None:
            raise ApprovalError("approval not found")
        return result

    def consume(self, digest: str) -> str | None:
        """Atomically spend one valid grant for this exact action."""
        now = self.clock()
        public = self.keys.public_key(KEY_NAME)
        with self.store.lock:
            rows = self.store.db.execute(
                "SELECT * FROM approvals WHERE action_hash=? AND status='approved' "
                "AND expires_at>?",
                (digest, now),
            ).fetchall()
            for row in rows:
                payload = _grant_payload(
                    row["id"],
                    row["action_hash"],
                    float(row["expires_at"]),
                    row["nonce"],
                    row["approver"] or "",
                )
                if not row["signature"] or not verify_b64(public, row["signature"], payload):
                    continue
                updated = self.store.db.execute(
                    "UPDATE approvals SET status='consumed', arguments=NULL "
                    "WHERE id=? AND status='approved'",
                    (row["id"],),
                )
                if updated.rowcount == 1:
                    return str(row["id"])
        return None

    def expire_stale(self) -> int:
        with self.store.lock:
            return int(
                self.store.db.execute(
                    "UPDATE approvals SET status='expired', arguments=NULL "
                    "WHERE status IN ('pending','approved') AND expires_at<=?",
                    (self.clock(),),
                ).rowcount
            )

    @staticmethod
    def _public(row: Any) -> dict[str, Any]:
        return {
            "id": row["id"],
            "action_hash": row["action_hash"],
            "agent": row["agent"],
            "scope": row["scope"],
            "tool": row["tool"],
            "arguments": json.loads(row["arguments"]) if row["arguments"] else None,
            "context": json.loads(row["context"]),
            "status": row["status"],
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
            "approver": row["approver"],
            "decided_at": row["decided_at"],
        }

    def get(self, approval_id: str) -> dict[str, Any] | None:
        with self.store.lock:
            row = self.store.db.execute(
                "SELECT * FROM approvals WHERE id=?", (approval_id,)
            ).fetchone()
        return self._public(row) if row is not None else None

    def list(self, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        self.expire_stale()
        query = "SELECT * FROM approvals"
        params: list[Any] = []
        if status is not None:
            query += " WHERE status=?"
            params.append(status)
        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)
        with self.store.lock:
            rows = self.store.db.execute(query, params).fetchall()
        return [self._public(row) for row in rows]
