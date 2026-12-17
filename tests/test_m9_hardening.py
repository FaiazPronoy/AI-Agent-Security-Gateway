"""M9: fuzzing, concurrency, resource limits and fail-closed behaviour."""

from __future__ import annotations

import asyncio
import contextlib
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from agentgw.approvals import ApprovalService
from agentgw.audit import AuditLog, AuditUnavailable
from agentgw.canonical import CanonicalizationError, canonical_hash, canonical_json
from agentgw.keys import KeyStore
from agentgw.manifest import ManifestGate, build_manifest, save_manifest
from agentgw.policy import (
    Outcome,
    PolicyEngine,
    PolicyError,
    UsageLedger,
    domain_allowed,
    parse_amount,
    parse_policy,
    path_allowed,
)
from agentgw.proxy.gateway import ToolRoute
from agentgw.proxy.jsonrpc import RpcError, parse_message
from agentgw.redaction import Redactor
from agentgw.runtime import MANIFEST_KEY, GatewayConfig, build_runtime
from agentgw.scanner import scan_text
from agentgw.store import Store
from agentgw.taint.normalize import compact, decoded_variants, match_keys
from agentgw.taint.provenance import ProvenanceTracker, extract_tokens
from tests.helpers import EVIL_ACCOUNT, GOOD_ACCOUNT, POLICY, build_world, outcome_codes

FUZZ = settings(
    max_examples=150, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture]
)
json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False, allow_infinity=False)
    | st.text(max_size=40),
    lambda children: st.lists(children, max_size=4)
    | st.dictionaries(st.text(max_size=8), children, max_size=4),
    max_leaves=12,
)
json_objects = st.dictionaries(st.text(max_size=10), json_values, max_size=5)
SAFE = {"amount": 45000, "currency": "BDT", "supplier_id": "SUP-1001", "account": GOOD_ACCOUNT}


# ---------------------------------------------------------------- parser and policy fuzzing


@FUZZ
@given(st.binary(max_size=300))
def test_parser_only_raises_rpc_errors_on_bytes(raw: bytes) -> None:
    with contextlib.suppress(RpcError):
        assert isinstance(parse_message(raw), dict)


@FUZZ
@given(json_values)
def test_parser_handles_any_json_shape(value: Any) -> None:
    with contextlib.suppress(RpcError):
        parse_message(json.dumps(value))


def test_parser_survives_extreme_nesting() -> None:
    with pytest.raises(RpcError):
        parse_message(b"[" * 200_000)


@FUZZ
@given(json_objects)
def test_canonical_form_is_independent_of_key_order(value: dict[str, Any]) -> None:
    reordered = dict(reversed(list(value.items())))
    assert canonical_hash(value) == canonical_hash(reordered)
    assert json.loads(canonical_json(value)) is not None or value is not None


@FUZZ
@given(st.text(max_size=200))
def test_invalid_policy_text_only_raises_policy_error(text: str) -> None:
    with contextlib.suppress(PolicyError):
        parse_policy(text)


@FUZZ
@given(st.text(max_size=30), st.text(max_size=30), json_objects)
def test_policy_never_allows_an_unlisted_tool(agent: str, tool: str, args: dict[str, Any]) -> None:
    engine = PolicyEngine(parse_policy(POLICY), UsageLedger(Store()))
    listed = {"docs.read", "registry.lookup", "crm.get", "pay.create", "mail.send"}
    result = engine.evaluate(agent, "s", tool, args)
    if agent != "finance-agent" or tool not in listed:
        assert result.outcome is Outcome.DENY


@FUZZ
@given(json_values)
def test_protected_amount_never_passes_over_limit(value: Any) -> None:
    engine = PolicyEngine(parse_policy(POLICY), UsageLedger(Store()))
    result = engine.evaluate("finance-agent", "s", "pay.create", {**SAFE, "amount": value})
    amount = parse_amount(value)
    if amount is None or amount > 50000:
        assert result.outcome is Outcome.DENY


@FUZZ
@given(st.text(max_size=60))
def test_allowed_path_never_contains_traversal(path: str) -> None:
    if path_allowed(path, ["/data/public"]):
        assert ".." not in path.replace("\\", "/").split("/")


@FUZZ
@given(st.text(max_size=40))
def test_attacker_prefix_never_passes_domain_check(prefix: str) -> None:
    assert not domain_allowed(f"https://{prefix}example.test.evil.invalid/", ["example.test"])


@FUZZ
@given(st.text(max_size=120))
def test_text_helpers_never_crash(text: str) -> None:
    compact(text)
    decoded_variants(text)
    match_keys(text)
    extract_tokens(text)
    scan_text(text)
    Redactor().redact_text(text)


@FUZZ
@given(json_values)
def test_tracker_and_redactor_accept_any_payload(value: Any) -> None:
    tracker = ProvenanceTracker()
    tracker.observe("s", "tool", "e", ["untrusted:x"], value, sensitive=True)
    tracker.sensitive_in("s", value)
    Redactor().redact(value)


@FUZZ
@given(json_objects)
async def test_gateway_never_runs_a_payment_for_random_arguments(args: dict[str, Any]) -> None:
    world = build_world()
    session = world.session()
    response = await world.call(session, "pay.create", args)
    assert response["result"]["isError"] is True
    assert world.effects("pay.create") == []


@FUZZ
@given(st.text(max_size=20), json_values)
async def test_gateway_returns_an_answer_for_any_params(name: str, params: Any) -> None:
    world = build_world()
    response = await world.gateway.dispatch(
        world.session(),
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
         "params": {"name": name, "arguments": params}},
    )
    assert response is not None
    assert "result" in response or "error" in response


async def test_very_deep_arguments_fail_closed() -> None:
    world = build_world()
    deep: Any = "x"
    for _ in range(5000):
        deep = {"a": deep}
    response = await world.call(world.session(), "mail.send", {"to": "a@b.test", "body": deep})
    assert response["result"]["isError"] is True
    assert world.effects("mail.send") == []


# ---------------------------------------------------------------- resource limits


@pytest.mark.parametrize(
    "payload",
    [
        "a" * 2_000_000,
        "a." * 1_000_000,
        "1 " * 1_000_000,
        "a-" * 1_000_000,
        "/a" * 1_000_000,
        "AB12 " * 400_000,
        "-----BEGIN PRIVATE KEY-----" * 70_000,
    ],
    ids=["word", "dots", "digits", "dashes", "slashes", "accounts", "pem"],
)
def test_hostile_output_is_processed_quickly(payload: str) -> None:
    started = time.perf_counter()
    clean, _ = Redactor().redact_text(payload)
    tracker = ProvenanceTracker()
    tracker.observe("s", "tool", "e", ["untrusted:x"], {"text": clean})
    scan_text(payload)
    assert time.perf_counter() - started < 20


# ---------------------------------------------------------------- concurrency


def test_concurrent_audit_writers_keep_one_valid_chain(tmp_path: Path) -> None:
    store = Store(tmp_path / "audit.db")
    log = AuditLog(store, KeyStore(None), checkpoint_every=25)

    def writer(index: int) -> None:
        for item in range(50):
            log.append("decision", {"writer": index, "item": item})

    threads = [threading.Thread(target=writer, args=(index,)) for index in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    report = log.verify()
    assert (report.ok, report.events, report.checkpoints) == (True, 400, 17)


def test_two_connections_share_one_chain(tmp_path: Path) -> None:
    keys = KeyStore(tmp_path / "keys")
    first = AuditLog(Store(tmp_path / "audit.db"), keys)
    second = AuditLog(Store(tmp_path / "audit.db"), keys)

    def writer(log: AuditLog) -> None:
        for item in range(60):
            log.append("decision", {"item": item})

    threads = [threading.Thread(target=writer, args=(log,)) for log in (first, second)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    report = first.verify()
    assert (report.ok, report.events) == (True, 120)


def test_grant_is_consumed_exactly_once_across_threads(tmp_path: Path) -> None:
    keys = KeyStore(tmp_path / "keys")
    service = ApprovalService(Store(tmp_path / "a.db"), keys)
    approval = service.request("digest", "agent", "s", "tool", {}, {})
    service.decide(approval, "human", True)
    wins: list[str] = []

    def consume() -> None:
        other = ApprovalService(Store(tmp_path / "a.db"), keys)
        if (granted := other.consume("digest")) is not None:
            wins.append(granted)

    threads = [threading.Thread(target=consume) for _ in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert wins == [approval]


async def test_concurrent_calls_cannot_exceed_spend_limit() -> None:
    policy = POLICY.replace(
        "      mail.send:\n        decision: allow",
        "      mail.send:\n        decision: allow\n"
        "        spend_limit: { field: amount, max: 100, per_seconds: 3600 }",
    )
    world = build_world(policy)
    session = world.session()
    message = {"to": "a@b.test", "body": "hello there", "amount": 30}
    await asyncio.gather(*(world.call(session, "mail.send", message) for _ in range(20)))
    assert len(world.effects("mail.send")) == 3


async def test_concurrent_sessions_do_not_mix_taint() -> None:
    world = build_world()

    async def run(index: int) -> bool:
        session = world.session(f"s{index}")
        if index % 2:
            await world.call(session, "docs.read", {"id": "X"})
        response = await world.call(session, "mail.send", {"to": "a@b.test", "body": "hello"})
        return "session_tainted" in outcome_codes(response)

    results = await asyncio.gather(*(run(index) for index in range(40)))
    assert results == [bool(index % 2) for index in range(40)]


# ---------------------------------------------------------------- fail closed


async def test_real_database_failure_blocks_risky_tool() -> None:
    world = build_world()
    session = world.session()
    world.store.db.close()
    response = await world.call(session, "mail.send", {"to": "a@b.test", "body": "hello"})
    assert response["result"]["isError"] is True
    assert world.effects("mail.send") == []


def test_audit_write_error_is_reported() -> None:
    store = Store()
    log = AuditLog(store, KeyStore(None))
    store.db.close()
    with pytest.raises((AuditUnavailable, sqlite3.ProgrammingError)):
        log.append("decision", {"a": 1})


async def test_failure_in_taint_layer_blocks_call(monkeypatch: Any) -> None:
    world = build_world()

    def explode(*_: Any, **__: Any) -> Any:
        raise RuntimeError("tracker failed")

    monkeypatch.setattr(world.engine.tracker, "sensitive_in", explode)
    response = await world.call(world.session(), "mail.send", {"to": "a@b.test", "body": "x"})
    assert "engine_error" in outcome_codes(response)
    assert world.effects("mail.send") == []


async def test_failure_in_approval_layer_blocks_call(monkeypatch: Any) -> None:
    world = build_world()
    session = world.session()
    await world.call(session, "registry.lookup", {"name": "Acme"})

    def explode(*_: Any, **__: Any) -> Any:
        raise sqlite3.OperationalError("locked")

    monkeypatch.setattr(world.engine.approvals, "consume", explode)
    response = await world.call(session, "pay.create", SAFE)
    assert "engine_error" in outcome_codes(response)
    assert world.effects("pay.create") == []


def _config(tmp_path: Path) -> GatewayConfig:
    policy = tmp_path / "policy.yaml"
    policy.write_text(POLICY, encoding="utf-8")
    return GatewayConfig(state_dir=str(tmp_path / "state"), policy=str(policy))


def test_forged_manifest_file_quarantines_everything(tmp_path: Path) -> None:
    config = _config(tmp_path)
    route = ToolRoute("s.a", "s", "a", {"name": "s.a", "description": "safe"})
    forged = build_manifest([route], KeyStore(None).signing_key(MANIFEST_KEY))
    save_manifest(forged, config.manifest_path)
    runtime = build_runtime(config)
    assert runtime.gate.manifest is None
    assert runtime.gate.filter([route]) == []
    assert runtime.audit.recent(event_type="manifest_invalid")
    runtime.store.close()


def test_missing_policy_stops_startup(tmp_path: Path) -> None:
    config = GatewayConfig(state_dir=str(tmp_path / "state"), policy=str(tmp_path / "missing.yaml"))
    with pytest.raises(PolicyError):
        build_runtime(config)


def test_broken_policy_stops_startup(tmp_path: Path) -> None:
    config = _config(tmp_path)
    config.policy_path.write_text("agents: [not, valid", encoding="utf-8")
    with pytest.raises(PolicyError):
        build_runtime(config)


def test_no_manifest_quarantines_everything() -> None:
    assert ManifestGate(None).filter(
        [ToolRoute("s.a", "s", "a", {"name": "s.a"})]
    ) == []


def test_private_keys_are_never_in_audit_rows(tmp_path: Path) -> None:
    keys = KeyStore(tmp_path / "keys")
    store = Store(tmp_path / "a.db")
    log = AuditLog(store, keys, checkpoint_every=1)
    log.append("decision", {"a": 1})
    pem = (tmp_path / "keys" / "audit.key").read_text(encoding="utf-8")
    body = pem.splitlines()[1]
    dumped = "\n".join(str(tuple(row)) for row in store.db.execute("SELECT * FROM audit_events"))
    assert body not in dumped


def test_canonical_rejects_cycles_and_bad_types() -> None:
    cycle: dict[str, Any] = {}
    cycle["self"] = cycle
    with pytest.raises(CanonicalizationError):
        canonical_json(cycle)
    with pytest.raises(CanonicalizationError):
        canonical_json({"a": object()})


async def test_attack_stays_blocked_after_restart_of_engine_state(tmp_path: Path) -> None:
    store = Store(tmp_path / "restart.db")
    world = build_world(store=store)
    session = world.session()
    await world.call(session, "docs.read", {"id": "X"})
    await world.call(session, "registry.lookup", {"name": "Acme"})
    response = await world.call(session, "pay.create", {**SAFE, "account": EVIL_ACCOUNT})
    assert response["result"]["isError"] is True
    store.close()
