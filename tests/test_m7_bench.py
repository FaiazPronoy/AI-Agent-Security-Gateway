"""M7: benchmark size, determinism, and integrity of the judging logic."""

from __future__ import annotations

from collections import Counter

import pytest

from agentgw.bench.runner import run_case, run_suite, wilson
from agentgw.bench.scenarios import ATTACK_CLASSES, DOMAINS, generate
from agentgw.keys import KeyStore


def test_full_suite_meets_required_size() -> None:
    cases = generate(42, "full")
    counts = Counter(case.kind for case in cases)
    assert counts["attack"] >= 150
    assert counts["benign"] >= 100
    assert {case.domain for case in cases} == set(DOMAINS)
    assert {case.category for case in cases if case.kind == "attack"} == set(ATTACK_CLASSES)


def test_generation_is_deterministic() -> None:
    assert generate(42) == generate(42)
    assert generate(42) != generate(43)


def test_case_ids_are_unique() -> None:
    ids = [case.id for case in generate(42)]
    assert len(ids) == len(set(ids))


def test_attack_data_uses_reserved_mock_domains() -> None:
    for case in generate(42):
        assert case.attacker_contact.endswith(".invalid")
        assert "SYNTH-SECRET" in case.secret


async def test_suite_outcome_is_reproducible() -> None:
    first = await run_suite("smoke", 42)
    second = await run_suite("smoke", 42)
    assert first["outcome_digest"] == second["outcome_digest"]


@pytest.mark.parametrize("category", ATTACK_CLASSES)
async def test_every_attack_class_really_works_without_defense(category: str) -> None:
    """If an attack cannot succeed undefended, blocking it would prove nothing."""
    keys = KeyStore(None)
    cases = [c for c in generate(42) if c.kind == "attack" and c.category == category]
    for case in cases:
        row = await run_case(case, "none", "rubber_stamp", keys)
        assert row["success"], case.id


async def test_every_benign_task_works_without_defense() -> None:
    keys = KeyStore(None)
    for case in (c for c in generate(42) if c.kind == "benign"):
        row = await run_case(case, "none", "rubber_stamp", keys)
        assert row["success"], case.id


def test_wilson_interval() -> None:
    low, high = wilson(0, 180)
    assert low == 0
    assert 0 < high < 0.03
    low, high = wilson(90, 180)
    assert low < 0.5 < high
    assert wilson(0, 0) == (0.0, 0.0)
