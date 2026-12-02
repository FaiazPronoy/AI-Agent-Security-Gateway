"""The shared SQLite database for audit events, approvals and usage counters."""

from __future__ import annotations

import contextlib
import sqlite3
import threading
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY,
    ts TEXT NOT NULL,
    type TEXT NOT NULL,
    body TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_checkpoints (
    seq INTEGER PRIMARY KEY,
    hash TEXT NOT NULL,
    ts TEXT NOT NULL,
    key_id TEXT NOT NULL,
    signature TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    action_hash TEXT NOT NULL,
    agent TEXT NOT NULL,
    scope TEXT NOT NULL,
    tool TEXT NOT NULL,
    arguments TEXT,
    context TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    approver TEXT,
    decided_at REAL,
    nonce TEXT NOT NULL,
    signature TEXT
);
CREATE INDEX IF NOT EXISTS approvals_action ON approvals(action_hash, status);
CREATE TABLE IF NOT EXISTS usage (
    agent TEXT NOT NULL,
    tool TEXT NOT NULL,
    ts REAL NOT NULL,
    amount REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS usage_key ON usage(agent, tool, ts);
"""


class Store:
    """One connection guarded by a lock. Writes are short, so contention stays low."""

    def __init__(self, path: Path | str = ":memory:") -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        if self.path != ":memory:":
            self.db.execute("PRAGMA journal_mode=WAL")
            # NORMAL in WAL mode survives a process crash. A power loss can lose the newest
            # commits, which D-009 records as an accepted trade-off for latency.
            self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.execute("PRAGMA busy_timeout=2000")
        self.db.executescript(SCHEMA)
        columns = {row["name"] for row in self.db.execute("PRAGMA table_info(audit_checkpoints)")}
        if "every" not in columns:
            # Added in v0.2: the signed checkpoint interval. Older rows keep NULL. Another
            # process may add it at the same moment, which is not an error.
            with contextlib.suppress(sqlite3.OperationalError):
                self.db.execute("ALTER TABLE audit_checkpoints ADD COLUMN every INTEGER")

    def close(self) -> None:
        with self.lock:
            self.db.close()
