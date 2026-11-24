"""Append-only, hash-chained audit log with Ed25519-signed checkpoints."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any

from dhal.canonical import canonical_hash, canonical_json
from dhal.keys import KeyStore, key_id, sign_b64, verify_b64
from dhal.store import Store

GENESIS = "0" * 64
KEY_NAME = "audit"


class AuditUnavailable(RuntimeError):
    """The event could not be durably recorded."""


@dataclass(frozen=True)
class VerifyReport:
    ok: bool
    events: int
    checkpoints: int
    first_broken: int | None = None
    reason: str | None = None
    unsigned_tail: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def event_hash(seq: int, ts: str, event_type: str, body: Any, prev_hash: str) -> str:
    return canonical_hash(
        {"seq": seq, "ts": ts, "type": event_type, "body": body, "prev_hash": prev_hash}
    )


def _checkpoint_payload(seq: int, digest: str, ts: str) -> bytes:
    return canonical_json({"seq": seq, "hash": digest, "ts": ts})


class AuditLog:
    def __init__(self, store: Store, keys: KeyStore, *, checkpoint_every: int = 100) -> None:
        self.store = store
        self.keys = keys
        self.checkpoint_every = checkpoint_every
        self.available = True  # Tests flip this to simulate a failed audit store.

    def append(self, event_type: str, body: dict[str, Any]) -> int:
        """Durably append one event and return its sequence number."""
        if not self.available:
            raise AuditUnavailable("audit log is unavailable")
        try:
            encoded = canonical_json(body).decode("utf-8")
            normalized = json.loads(encoded)
            with self.store.lock:
                db = self.store.db
                db.execute("BEGIN IMMEDIATE")
                try:
                    last = db.execute(
                        "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1"
                    ).fetchone()
                    seq = int(last["seq"]) + 1 if last else 1
                    prev_hash = str(last["hash"]) if last else GENESIS
                    ts = datetime.now(UTC).isoformat(timespec="microseconds")
                    digest = event_hash(seq, ts, event_type, normalized, prev_hash)
                    db.execute(
                        "INSERT INTO audit_events(seq, ts, type, body, prev_hash, hash) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (seq, ts, event_type, encoded, prev_hash, digest),
                    )
                    if seq % self.checkpoint_every == 0:
                        self._write_checkpoint(seq, digest)
                    db.execute("COMMIT")
                except BaseException:
                    db.execute("ROLLBACK")
                    raise
            return seq
        except (sqlite3.Error, ValueError, OSError) as exc:
            raise AuditUnavailable(f"audit write failed: {type(exc).__name__}") from exc

    def _write_checkpoint(self, seq: int, digest: str) -> None:
        key = self.keys.signing_key(KEY_NAME)
        ts = datetime.now(UTC).isoformat(timespec="seconds")
        signature = sign_b64(key, _checkpoint_payload(seq, digest, ts))
        self.store.db.execute(
            "INSERT OR REPLACE INTO audit_checkpoints(seq, hash, ts, key_id, signature) "
            "VALUES (?, ?, ?, ?, ?)",
            (seq, digest, ts, key_id(key.public_key()), signature),
        )

    def checkpoint(self) -> int | None:
        """Sign the current head immediately, for example at shutdown."""
        with self.store.lock:
            last = self.store.db.execute(
                "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            if last is None:
                return None
            self._write_checkpoint(int(last["seq"]), str(last["hash"]))
            return int(last["seq"])

    def verify(self) -> VerifyReport:
        """Walk the whole chain and report the first event that fails."""
        public = self.keys.public_key(KEY_NAME)
        with self.store.lock:
            events = self.store.db.execute(
                "SELECT seq, ts, type, body, prev_hash, hash FROM audit_events ORDER BY seq"
            ).fetchall()
            checkpoints = self.store.db.execute(
                "SELECT seq, hash, ts, signature FROM audit_checkpoints ORDER BY seq"
            ).fetchall()

        def broken(seq: int, reason: str) -> VerifyReport:
            return VerifyReport(False, len(events), len(checkpoints), seq, reason)

        hashes: dict[int, str] = {}
        prev_hash = GENESIS
        expected = 1
        for row in events:
            seq = int(row["seq"])
            if seq != expected:
                return broken(expected, f"event {expected} is missing")
            if row["prev_hash"] != prev_hash:
                return broken(seq, "previous-hash link does not match")
            try:
                body = json.loads(row["body"])
                digest = event_hash(seq, row["ts"], row["type"], body, row["prev_hash"])
            except ValueError:
                return broken(seq, "event body is not valid")
            if digest != row["hash"]:
                return broken(seq, "event content does not match its hash")
            hashes[seq] = digest
            prev_hash = digest
            expected += 1

        last_signed = 0
        for row in checkpoints:
            seq = int(row["seq"])
            payload = _checkpoint_payload(seq, row["hash"], row["ts"])
            if not verify_b64(public, row["signature"], payload):
                return broken(seq, "checkpoint signature is invalid")
            if seq not in hashes:
                return broken(len(events) + 1, f"log was truncated before checkpoint {seq}")
            if hashes[seq] != row["hash"]:
                return broken(seq, "event does not match its signed checkpoint")
            last_signed = seq
        return VerifyReport(
            True, len(events), len(checkpoints), unsigned_tail=len(events) - last_signed
        )

    def recent(
        self, limit: int = 100, after: int = 0, event_type: str | None = None
    ) -> list[dict[str, Any]]:
        query = "SELECT seq, ts, type, body, hash FROM audit_events WHERE seq > ?"
        params: list[Any] = [after]
        if event_type is not None:
            query += " AND type = ?"
            params.append(event_type)
        query += " ORDER BY seq DESC LIMIT ?"
        params.append(limit)
        with self.store.lock:
            rows = self.store.db.execute(query, params).fetchall()
        return [
            {
                "seq": row["seq"],
                "ts": row["ts"],
                "type": row["type"],
                "hash": row["hash"],
                "body": json.loads(row["body"]),
            }
            for row in rows
        ]

    def find_decision(self, decision_id: str) -> dict[str, Any] | None:
        with self.store.lock:
            row = self.store.db.execute(
                "SELECT seq, ts, type, body, hash FROM audit_events "
                "WHERE type='decision' AND json_extract(body, '$.decision_id') = ? LIMIT 1",
                (decision_id,),
            ).fetchone()
        if row is None:
            return None
        return {
            "seq": row["seq"],
            "ts": row["ts"],
            "type": row["type"],
            "hash": row["hash"],
            "body": json.loads(row["body"]),
        }
