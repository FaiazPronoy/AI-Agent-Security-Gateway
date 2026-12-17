"""Fixes from the v0.2 review: protocol edge cases, policy membership, audit checkpoints."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest

from agentgw.audit import GENESIS, AuditLog, event_hash
from agentgw.keys import KeyStore
from agentgw.policy import Outcome, PolicyEngine, UsageLedger, parse_policy
from agentgw.proxy.downstream import LocalDownstream
from agentgw.proxy.gateway import ClientSession, Gateway
from agentgw.proxy.jsonrpc import PARSE_ERROR, RpcError, parse_message
from agentgw.store import Store

# ---------------------------------------------------------------- JSON-RPC


def test_unpaired_surrogate_is_rejected_at_parse_time() -> None:
    raw = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"x":"\\ud800"}}'
    with pytest.raises(RpcError) as caught:
        parse_message(raw)
    assert caught.value.code == PARSE_ERROR


def test_paired_surrogate_escape_is_accepted() -> None:
    raw = b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"\\ud83d\\ude00"}}'
    assert parse_message(raw)["params"]["x"] == "\U0001f600"


def test_escaped_backslash_before_u_is_not_a_surrogate() -> None:
    raw = b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"\\\\ud800"}}'
    assert parse_message(raw)["params"]["x"] == "\\ud800"


# ---------------------------------------------------------------- progress routing


async def test_progress_reaches_only_the_session_that_asked() -> None:
    release = asyncio.Event()
    downstream: LocalDownstream

    async def handler(method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method == "tools/list":
            return {"tools": [{"name": "slow", "inputSchema": {"type": "object"}}]}
        token = params["_meta"]["progressToken"]
        assert downstream.on_notification is not None
        await downstream.on_notification(
            "work",
            {"jsonrpc": "2.0", "method": "notifications/progress",
             "params": {"progressToken": token, "progress": 1}},
        )
        await release.wait()
        return {"content": [{"type": "text", "text": "done"}]}

    downstream = LocalDownstream("work", handler)
    gateway = Gateway({"work": downstream}, tools_ttl=60)
    inbox: dict[str, list[Any]] = {"a": [], "b": []}

    def session(name: str) -> ClientSession:
        async def send(message: dict[str, Any]) -> None:
            inbox[name].append(message)

        item = ClientSession(id=name, agent="x", taint_scope=name, send=send)
        gateway.register(item)
        return item

    first, second = session("a"), session("b")
    call = {
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "work.slow", "arguments": {}, "_meta": {"progressToken": "t1"}},
    }
    running = asyncio.create_task(gateway.dispatch(first, call))
    await asyncio.sleep(0.05)
    # The second client reuses the same token while the first call is still open.
    reused = asyncio.create_task(gateway.dispatch(second, {**call, "id": 2}))
    await asyncio.sleep(0.05)
    release.set()
    await asyncio.gather(running, reused)
    assert [m["params"]["progress"] for m in inbox["a"]] == [1]
    assert inbox["b"] == []


# ---------------------------------------------------------------- policy


ENUM_POLICY = """
version: 1
agents:
  a:
    tools:
      t.run:
        constraints:
          level: { enum: [1, 2] }
          to: { domains: ["example.test"], on_fail: approval }
"""


def _engine(text: str) -> PolicyEngine:
    return PolicyEngine(parse_policy(text), UsageLedger(Store()))


def test_enum_does_not_treat_true_as_one() -> None:
    engine = _engine(ENUM_POLICY)
    allowed = engine.evaluate("a", "s", "t.run", {"level": 1, "to": "ops@example.test"})
    tricked = engine.evaluate("a", "s", "t.run", {"level": True, "to": "ops@example.test"})
    assert allowed.outcome is Outcome.ALLOW
    assert tricked.outcome is Outcome.DENY


def test_on_fail_approval_asks_a_person_instead_of_refusing() -> None:
    engine = _engine(ENUM_POLICY)
    outside = engine.evaluate("a", "s", "t.run", {"level": 2, "to": "vendor@partner.invalid"})
    assert outside.outcome is Outcome.APPROVAL
    assert [r.code for r in outside.reasons] == ["constraint_needs_approval"]
    # A soft constraint never softens a hard one.
    both = engine.evaluate("a", "s", "t.run", {"level": 9, "to": "vendor@partner.invalid"})
    assert both.outcome is Outcome.DENY


# ---------------------------------------------------------------- audit checkpoints


def _log(store: Store, keys: KeyStore, every: int | None = 10) -> AuditLog:
    return AuditLog(store, keys, checkpoint_every=every)


def _fill(log: AuditLog, count: int) -> None:
    for index in range(count):
        log.append("decision", {"index": index})


def _unguard(store: Store) -> None:
    store.db.execute("DROP TRIGGER audit_no_update")
    store.db.execute("DROP TRIGGER audit_no_delete")


def test_deleting_a_periodic_checkpoint_is_detected() -> None:
    store, keys = Store(), KeyStore(None)
    log = _log(store, keys)
    _fill(log, 25)
    store.db.execute("DELETE FROM audit_checkpoints WHERE seq=20")
    report = log.verify()
    assert (report.ok, report.first_broken) == (False, 20)


def test_rewrite_hidden_by_deleting_later_checkpoints_is_detected() -> None:
    store, keys = Store(), KeyStore(None)
    log = _log(store, keys)
    _fill(log, 25)
    _unguard(store)
    store.db.execute("DELETE FROM audit_checkpoints WHERE seq>10")
    rows = store.db.execute("SELECT * FROM audit_events WHERE seq>10 ORDER BY seq").fetchall()
    previous = store.db.execute("SELECT hash FROM audit_events WHERE seq=10").fetchone()["hash"]
    for row in rows:
        body = {"index": -1}
        digest = event_hash(row["seq"], row["ts"], row["type"], body, previous)
        store.db.execute(
            "UPDATE audit_events SET body=?, prev_hash=?, hash=? WHERE seq=?",
            (json.dumps(body), previous, digest, row["seq"]),
        )
        previous = digest
    assert log.verify().first_broken == 20


def test_deleting_every_checkpoint_is_detected() -> None:
    store, keys = Store(), KeyStore(None)
    log = _log(store, keys)
    _fill(log, 5)
    store.db.execute("DELETE FROM audit_checkpoints")
    report = log.verify()
    assert (report.ok, report.first_broken) == (False, 1)


def test_signed_interval_cannot_be_edited() -> None:
    store, keys = Store(), KeyStore(None)
    log = _log(store, keys)
    _fill(log, 25)
    store.db.execute("UPDATE audit_checkpoints SET every=1000")
    assert log.verify().first_broken == 1


def test_interval_change_after_restart_still_verifies() -> None:
    store, keys = Store(), KeyStore(None)
    _fill(_log(store, keys, 10), 25)
    restarted = _log(store, keys, 4)
    _fill(restarted, 11)
    report = restarted.verify()
    assert report.ok, report
    assert _log(store, keys, 10).verify().ok


def test_a_reader_adopts_the_writers_interval() -> None:
    store, keys = Store(), KeyStore(None)
    _fill(_log(store, keys, 7), 30)
    reader = _log(store, keys, None)
    assert reader.checkpoint_every == 7
    assert reader.verify().ok


def test_legacy_log_without_signed_interval_still_verifies() -> None:
    from agentgw.audit import _checkpoint_payload
    from agentgw.keys import sign_b64

    store, keys = Store(), KeyStore(None)
    previous = GENESIS
    key = keys.signing_key("audit")
    for seq in range(1, 13):
        ts = f"2026-11-24T00:00:{seq:02d}+00:00"
        digest = event_hash(seq, ts, "decision", {"i": seq}, previous)
        store.db.execute(
            "INSERT INTO audit_events VALUES (?,?,?,?,?,?)",
            (seq, ts, "decision", json.dumps({"i": seq}), previous, digest),
        )
        if seq == 10:
            signature = sign_b64(key, _checkpoint_payload(seq, digest, ts))
            store.db.execute(
                "INSERT INTO audit_checkpoints(seq, hash, ts, key_id, signature) "
                "VALUES (?,?,?,?,?)",
                (seq, digest, ts, "legacy", signature),
            )
        previous = digest
    report = _log(store, keys, None).verify()
    assert (report.ok, report.checkpoints, report.unsigned_tail) == (True, 1, 2)


def test_anchor_detects_tail_truncation_that_checkpoints_cannot() -> None:
    store, keys = Store(), KeyStore(None)
    log = _log(store, keys)
    _fill(log, 25)
    head = log.head()
    assert head is not None and head["seq"] == 25
    assert log.matches_anchor(head["seq"], head["hash"])
    _unguard(store)
    store.db.execute("DELETE FROM audit_events WHERE seq>20")
    assert log.verify().ok  # The documented limit of checkpoints alone.
    assert not log.matches_anchor(head["seq"], head["hash"])
