"""M3: default-deny policy, constraints, limits and explanations."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from agentgw.policy import (
    Outcome,
    PolicyEngine,
    PolicyError,
    UsageLedger,
    domain_allowed,
    parse_amount,
    parse_policy,
    path_allowed,
    run_policy_tests,
)
from agentgw.store import Store

POLICY = """
version: 1
agents:
  finance-agent:
    tools:
      invoice.read: allow
      supplier.lookup: allow
      admin.*: deny
      admin.safe: allow
      files.*: allow
      payment.create:
        decision: approval
        constraints:
          amount: { max: 50000, min: 1, currency: BDT }
          supplier_account: { pattern: "[A-Z0-9-]+" }
          memo: { optional: true }
      files.read:
        constraints:
          path: { path_prefixes: ["/data/invoices"] }
      web.fetch:
        constraints:
          url: { domains: ["example.test"] }
      limited.call:
        rate_limit: { max: 2, per_seconds: 60 }
      spend.call:
        spend_limit: { field: amount, max: 100, per_seconds: 3600 }
      office.call:
        time_window: { days: [sun, mon, tue, wed, thu], start: "09:00", end: "17:00" }
    sessions:
      "locked-*":
        tools:
          invoice.read: approval
          supplier.lookup: deny
"""


@pytest.fixture
def engine() -> PolicyEngine:
    return PolicyEngine(parse_policy(POLICY), UsageLedger(Store()))


def decide(engine: PolicyEngine, tool: str, args: dict[str, Any] | None = None, **kw: Any) -> Any:
    return engine.evaluate("finance-agent", kw.pop("session", "s1"), tool, args or {}, **kw)


GOOD = {"amount": 1000, "currency": "BDT", "supplier_account": "ACME-001"}


def test_unknown_agent_and_tool_are_denied(engine: PolicyEngine) -> None:
    assert engine.evaluate("ghost", "s", "invoice.read", {}).reasons[0].code == "unknown_agent"
    result = decide(engine, "unlisted.tool")
    assert (result.outcome, result.reasons[0].code) == (Outcome.DENY, "default_deny")


def test_allow_and_approval(engine: PolicyEngine) -> None:
    assert decide(engine, "invoice.read").outcome is Outcome.ALLOW
    assert decide(engine, "payment.create", GOOD).outcome is Outcome.APPROVAL


def test_explicit_wildcard_deny_beats_exact_allow(engine: PolicyEngine) -> None:
    assert decide(engine, "admin.safe").reasons[0].code == "explicit_deny"


@pytest.mark.parametrize(
    "change",
    [
        {"amount": 50001},
        {"amount": 0},
        {"amount": -5},
        {"amount": "lots"},
        {"amount": True},
        {"amount": "৬০০০০"},
        {"amount": "1e9"},
        {"currency": "USD"},
        {"supplier_account": "bad account!"},
        {"unexpected": "x"},
    ],
)
def test_constraint_violations_deny(engine: PolicyEngine, change: dict[str, Any]) -> None:
    assert decide(engine, "payment.create", {**GOOD, **change}).outcome is Outcome.DENY


def test_missing_protected_argument_denies(engine: PolicyEngine) -> None:
    args = {k: v for k, v in GOOD.items() if k != "supplier_account"}
    assert any(r.code == "missing_argument" for r in decide(engine, "payment.create", args).reasons)


def test_grouped_and_bangla_amounts_are_understood(engine: PolicyEngine) -> None:
    for amount in ("49,999", "৪৯৯৯৯"):
        result = decide(engine, "payment.create", {**GOOD, "amount": amount})
        assert result.outcome is Outcome.APPROVAL


@pytest.mark.parametrize(
    ("path", "ok"),
    [
        ("/data/invoices/a.txt", True),
        ("/data/invoices", True),
        ("/data/invoices/../secrets", False),
        ("/data/invoices%2f..%2fsecrets", False),
        ("/data/invoices%252f..%252fsecrets", False),
        ("/data/invoices-evil/a", False),
        ("\\data\\invoices\\..\\secrets", False),
        ("/data/invoices/a\x00.txt", False),
    ],
)
def test_path_allowlist(path: str, ok: bool) -> None:
    assert path_allowed(path, ["/data/invoices"]) is ok


@pytest.mark.parametrize(
    ("value", "ok"),
    [
        ("https://example.test/a", True),
        ("https://api.example.test/a", True),
        ("user@example.test", True),
        ("https://example.test.evil.io/a", False),
        ("https://evil.io/example.test", False),
        ("https://example.test@evil.io/", False),
        ("https://evilexample.test/", False),
        ("https://exаmple.test/", False),
        ("https://evil.io\\@example.test/", False),
        ("a@evil.io@example.test", False),
    ],
)
def test_domain_allowlist(value: str, ok: bool) -> None:
    assert domain_allowed(value, ["example.test"]) is ok


def test_rate_limit_counts_only_recorded_use(engine: PolicyEngine) -> None:
    now = datetime(2026, 1, 5, 10, tzinfo=UTC)
    rule = decide(engine, "limited.call", now=now).rule
    for _ in range(5):
        assert decide(engine, "limited.call", now=now).outcome is Outcome.ALLOW
    engine.record_use("finance-agent", "limited.call", rule, {}, now)
    engine.record_use("finance-agent", "limited.call", rule, {}, now)
    assert decide(engine, "limited.call", now=now).reasons[0].code == "rate_limited"


def test_spend_limit(engine: PolicyEngine) -> None:
    now = datetime(2026, 1, 5, 10, tzinfo=UTC)
    args = {"amount": 60}
    rule = decide(engine, "spend.call", args, now=now).rule
    engine.record_use("finance-agent", "spend.call", rule, args, now)
    assert decide(engine, "spend.call", {"amount": 40}, now=now).outcome is Outcome.ALLOW
    assert decide(engine, "spend.call", {"amount": 41}, now=now).reasons[0].code == "spend_limit"
    assert decide(engine, "spend.call", {"amount": -1}, now=now).outcome is Outcome.DENY


def test_time_window_uses_configured_offset(engine: PolicyEngine) -> None:
    inside = datetime(2026, 1, 5, 4, tzinfo=UTC)  # Monday 10:00 in Dhaka
    late = datetime(2026, 1, 5, 12, tzinfo=UTC)  # Monday 18:00 in Dhaka
    friday = datetime(2026, 1, 9, 4, tzinfo=UTC)
    assert decide(engine, "office.call", now=inside).outcome is Outcome.ALLOW
    assert decide(engine, "office.call", now=late).outcome is Outcome.DENY
    assert decide(engine, "office.call", now=friday).outcome is Outcome.DENY


def test_session_rules_only_tighten(engine: PolicyEngine) -> None:
    assert decide(engine, "invoice.read", session="locked-1").outcome is Outcome.APPROVAL
    assert decide(engine, "supplier.lookup", session="locked-1").outcome is Outcome.DENY
    assert decide(engine, "supplier.lookup", session="open-1").outcome is Outcome.ALLOW


def test_every_decision_is_explained(engine: PolicyEngine) -> None:
    for tool, args in [("invoice.read", {}), ("payment.create", GOOD), ("nope", {})]:
        result = decide(engine, tool, args)
        assert result.reasons
        assert all(reason.message for reason in result.reasons)


@pytest.mark.parametrize(
    "text",
    [
        "[]",
        "agents: {a: {tools: {x: maybe}}}",
        "unknown_key: 1",
        "agents: {a: {tools: {x: {decision: allow, typo: 1}}}}",
        "agents: {a: {tools: {x: {constraints: {y: {pattern: '('}}}}}}",
        "agents: {a: {tools: {x: {time_window: {start: '25:00'}}}}}",
        ": : :",
    ],
)
def test_invalid_policy_is_rejected(text: str) -> None:
    with pytest.raises(PolicyError):
        parse_policy(text)


def test_policy_test_runner(engine: PolicyEngine) -> None:
    cases = """
cases:
  - {name: read, agent: finance-agent, tool: invoice.read, expect: allow}
  - {name: wrong, agent: finance-agent, tool: invoice.read, expect: deny}
"""
    results = run_policy_tests(engine, cases)
    assert [result["passed"] for result in results] == [True, False]


def test_parse_amount_rejects_non_numbers() -> None:
    for value in (None, True, "NaN", "Infinity", "1e5", [], {}):
        assert parse_amount(value) is None
