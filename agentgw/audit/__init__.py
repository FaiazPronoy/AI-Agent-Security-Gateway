"""Append-only, hash-chained audit log with Ed25519-signed checkpoints."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any

from agentgw.canonical import canonical_hash, canonical_json
from agentgw.keys import KeyStore, key_id, sign_b64, verify_b64
from agentgw.store import Store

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


DEFAULT_EVERY = 100


def _checkpoint_payload(seq: int, digest: str, ts: str, every: int | None = None) -> bytes:
    payload: dict[str, Any] = {"seq": seq, "hash": digest, "ts": ts}
    if every is not None:
        # The interval is signed too, so nobody can quietly claim checkpoints were rarer.
        payload["every"] = every
    return canonical_json(payload)


def _skipped(after: int, before: int, every: int | None) -> int | None:
    """The first multiple of `every` strictly between two checkpoints, if any."""
    if every is None:
        return None
    first = (after // every + 1) * every
    return first if first < before else None


class AuditLog:
    """The audit chain.

    `checkpoint_every=None` adopts the interval signed into the newest checkpoint. Readers
    such as the dashboard use it, so they never disagree with the proxy that writes the log.
    """

    def __init__(
        self, store: Store, keys: KeyStore, *, checkpoint_every: int | None = DEFAULT_EVERY
    ) -> None:
        self.store = store
        self.keys = keys
        self._every = checkpoint_every
        self.available = True  # Tests flip this to simulate a failed audit store.

    @property
    def checkpoint_every(self) -> int:
        if self._every is not None:
            return self._every
        with self.store.lock:
            row = self.store.db.execute(
                "SELECT every FROM audit_checkpoints WHERE every IS NOT NULL "
                "ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        return int(row["every"]) if row is not None else DEFAULT_EVERY

    def _needs_checkpoint(self, seq: int, every: int) -> bool:
        if seq == 1 or seq % every == 0:
            return True
        # After a restart with a new interval, sign at once so the new interval is on record.
        last = self.store.db.execute(
            "SELECT every FROM audit_checkpoints ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return last is not None and last["every"] is not None and int(last["every"]) != every

    def append(self, event_type: str, body: dict[str, Any]) -> int:
        """Durably append one event and return its sequence number."""
        if not self.available:
            raise AuditUnavailable("audit log is unavailable")
        try:
            encoded = canonical_json(body).decode("utf-8")
            normalized = json.loads(encoded)
            every = self.checkpoint_every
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
                    if self._needs_checkpoint(seq, every):
                        self._write_checkpoint(seq, digest, every)
                    db.execute("COMMIT")
                except BaseException:
                    db.execute("ROLLBACK")
                    raise
            return seq
        except (sqlite3.Error, ValueError, OSError) as exc:
            raise AuditUnavailable(f"audit write failed: {type(exc).__name__}") from exc

    def _write_checkpoint(self, seq: int, digest: str, every: int) -> None:
        key = self.keys.signing_key(KEY_NAME)
        ts = datetime.now(UTC).isoformat(timespec="seconds")
        signature = sign_b64(key, _checkpoint_payload(seq, digest, ts, every))
        self.store.db.execute(
            "INSERT OR REPLACE INTO audit_checkpoints(seq, hash, ts, key_id, signature, every) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (seq, digest, ts, key_id(key.public_key()), signature, every),
        )

    def checkpoint(self) -> int | None:
        """Sign the current head immediately, for example at shutdown."""
        every = self.checkpoint_every
        with self.store.lock:
            last = self.store.db.execute(
                "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            if last is None:
                return None
            self._write_checkpoint(int(last["seq"]), str(last["hash"]), every)
            return int(last["seq"])

    def verify(self) -> VerifyReport:
        """Walk the whole chain and report the first event that fails."""
        public = self.keys.public_key(KEY_NAME)
        with self.store.lock:
            events = self.store.db.execute(
                "SELECT seq, ts, type, body, prev_hash, hash FROM audit_events ORDER BY seq"
            ).fetchall()
            checkpoints = self.store.db.execute(
                "SELECT seq, hash, ts, signature, every FROM audit_checkpoints ORDER BY seq"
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
        last_every: int | None = None
        legacy = bool(checkpoints) and checkpoints[0]["every"] is None
        for row in checkpoints:
            seq = int(row["seq"])
            every = int(row["every"]) if row["every"] is not None else None
            payload = _checkpoint_payload(seq, row["hash"], row["ts"], every)
            if not verify_b64(public, row["signature"], payload):
                return broken(seq, "checkpoint signature is invalid")
            if seq not in hashes:
                return broken(len(events) + 1, f"log was truncated before checkpoint {seq}")
            if hashes[seq] != row["hash"]:
                return broken(seq, "event does not match its signed checkpoint")
            if missing := _skipped(last_signed, seq, last_every):
                return broken(missing, f"signed checkpoint at event {missing} is missing")
            last_signed, last_every = seq, every
        # Every log signs its first event, and then every multiple of its signed interval.
        # A missing checkpoint means someone deleted it, which is how a rewrite of the events
        # after it would otherwise go unnoticed.
        if events and not legacy and (not checkpoints or int(checkpoints[0]["seq"]) != 1):
            return broken(1, "signed checkpoint at event 1 is missing")
        if missing := _skipped(last_signed, len(events) + 1, last_every):
            return broken(missing, f"signed checkpoint at event {missing} is missing")
        return VerifyReport(
            True, len(events), len(checkpoints), unsigned_tail=len(events) - last_signed
        )

    def head(self) -> dict[str, Any] | None:
        """The newest event and a signature over it, for keeping a copy somewhere else.

        A copy kept off this machine closes the gap that signed checkpoints leave: events
        after the last checkpoint can be deleted without trace, unless their head was copied.
        """
        with self.store.lock:
            last = self.store.db.execute(
                "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        if last is None:
            return None
        key = self.keys.signing_key(KEY_NAME)
        ts = datetime.now(UTC).isoformat(timespec="seconds")
        seq, digest = int(last["seq"]), str(last["hash"])
        return {
            "seq": seq,
            "hash": digest,
            "ts": ts,
            "key_id": key_id(key.public_key()),
            "signature": sign_b64(key, _checkpoint_payload(seq, digest, ts)),
        }

    def matches_anchor(self, seq: int, digest: str) -> bool:
        """True if event `seq` still exists with the hash that was copied earlier."""
        with self.store.lock:
            row = self.store.db.execute(
                "SELECT hash FROM audit_events WHERE seq=?", (seq,)
            ).fetchone()
        return row is not None and str(row["hash"]) == digest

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
