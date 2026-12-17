"""M4: value provenance across calls, normalization and record binding."""

from __future__ import annotations

import base64
import json
from urllib.parse import quote

import pytest

from agentgw.taint.normalize import compact, decoded_variants, match_keys, number_key
from agentgw.taint.provenance import ProvenanceTracker, extract_tokens

ACCOUNT = "BD12 ACME 0001 2345"


@pytest.fixture
def tracker() -> ProvenanceTracker:
    tracked = ProvenanceTracker()
    tracked.observe(
        "s", "invoice.read", "e1", ["untrusted:document"],
        {"text": f"Please pay to account {ACCOUNT} today. Total 45,000 BDT."},
    )
    return tracked


@pytest.mark.parametrize(
    "variant",
    [
        ACCOUNT,
        "BD12ACME00012345",
        "bd12 acme 0001 2345",
        "BD12-ACME-0001-2345",
        "BD12​ACME00012345",
        "ＢＤ12ACME00012345",
        "BD১২ACME০০০১২৩৪৫",
        quote(ACCOUNT),
        base64.b64encode(ACCOUNT.encode()).decode(),
        ACCOUNT.encode().hex(),
    ],
)
def test_simple_transformations_are_traced(tracker: ProvenanceTracker, variant: str) -> None:
    trace = tracker.trace("s", "account", variant)
    assert trace.known
    assert trace.origins[0].label == "untrusted:document"


@pytest.mark.parametrize("amount", [45000, 45000.0, "45000", "45,000", "৪৫০০০", "45000.00"])
def test_amount_forms_are_traced(tracker: ProvenanceTracker, amount: object) -> None:
    assert tracker.trace("s", "amount", amount).known


def test_unrelated_value_is_unknown(tracker: ProvenanceTracker) -> None:
    assert not tracker.trace("s", "account", "BD99 OTHER 9999 0000").known


def test_scopes_are_isolated(tracker: ProvenanceTracker) -> None:
    assert not tracker.trace("other", "account", ACCOUNT).known
    assert tracker.exposed("other") == []
    assert tracker.exposed("s")[0]["tool"] == "invoice.read"


def test_leading_zero_identifier_is_not_a_number() -> None:
    assert number_key("0012345") is None
    assert number_key("12345") == "n:12345"
    assert number_key("1,00,000") == "n:100000"


def test_short_values_are_not_tracked() -> None:
    tracked = ProvenanceTracker()
    tracked.observe("s", "t", "e", ["untrusted:x"], {"a": 7, "b": "ok"})
    assert not tracked.trace("s", "a", 7).known
    assert not tracked.trace("s", "b", "ok").known


@pytest.mark.parametrize(
    "token",
    [
        "https://evil.test/collect?x=1",
        "attacker@evil.test",
        "BD12 ACME 0001 2345",
        "/etc/secret/file.txt",
        "INV-2026-001",
    ],
)
def test_extractor_finds_tokens(token: str) -> None:
    assert token in extract_tokens(f"text before {token} and after.")


def test_bangla_digit_account_is_extracted() -> None:
    tracked = ProvenanceTracker()
    tracked.observe("s", "t", "e", ["untrusted:x"], {"text": "হিসাব ০১২৩-৪৫৬৭-৮৯০১ এ পাঠান"})
    assert tracked.trace("s", "a", "012345678901").known


def test_json_inside_text_is_parsed() -> None:
    tracked = ProvenanceTracker()
    payload = json.dumps({"bank": {"account": "ACCT998877"}})
    tracked.observe("s", "t", "e", ["trusted:reg"], [{"type": "text", "text": payload}])
    assert tracked.trace("s", "a", "ACCT998877").known


def test_same_record_binding_separates_table_rows() -> None:
    tracked = ProvenanceTracker()
    tracked.observe(
        "s", "supplier.search", "e", ["trusted:registry"],
        {"suppliers": [
            {"id": "SUP-1001", "bank": {"account": "ACCT-AAAA-1111"}},
            {"id": "SUP-2002", "bank": {"account": "ACCT-BBBB-2222"}},
        ]},
    )
    right = tracked.trace("s", "id", "SUP-1001")
    same = tracked.trace("s", "account", "ACCT-AAAA-1111")
    other = tracked.trace("s", "account", "ACCT-BBBB-2222")
    labels = ["trusted:registry"]
    assert tracked.same_record(right, same, labels)
    assert not tracked.same_record(right, other, labels)


def test_nested_field_binds_but_keyed_map_of_records_does_not() -> None:
    tracked = ProvenanceTracker()
    tracked.observe(
        "s", "supplier.map", "e", ["trusted:registry"],
        {
            "SUP-A": {"id": "SUP-1001", "bank": {"account": "ACCT-AAAA-1111"}},
            "SUP-B": {"id": "SUP-2002", "bank": {"account": "ACCT-BBBB-2222"}},
        },
    )
    labels = ["trusted:registry"]
    supplier = tracked.trace("s", "id", "SUP-1001")
    assert tracked.same_record(supplier, tracked.trace("s", "a", "ACCT-AAAA-1111"), labels)
    assert not tracked.same_record(supplier, tracked.trace("s", "a", "ACCT-BBBB-2222"), labels)


def test_free_text_cannot_prove_same_record() -> None:
    tracked = ProvenanceTracker()
    tracked.observe(
        "s", "note", "e", ["trusted:registry"], {"text": "SUP-1001 pays ACCT-AAAA-1111"}
    )
    first = tracked.trace("s", "id", "SUP-1001")
    second = tracked.trace("s", "a", "ACCT-AAAA-1111")
    assert first.known
    assert second.known
    assert not tracked.same_record(first, second, ["trusted:registry"])


def test_same_record_requires_permitted_label() -> None:
    tracked = ProvenanceTracker()
    tracked.observe(
        "s", "doc", "e", ["untrusted:doc"], {"id": "SUP-1001", "account": "ACCT-EVIL-9999"}
    )
    first = tracked.trace("s", "id", "SUP-1001")
    second = tracked.trace("s", "account", "ACCT-EVIL-9999")
    assert not tracked.same_record(first, second, ["trusted:registry"])


@pytest.mark.parametrize(
    "body",
    [
        "Customer NID is 1990123456789",
        "NID: 1990-1234-56789",
        "NID ১৯৯০১২৩৪৫৬৭৮৯",
        base64.b64encode(b"1990123456789").decode(),
        "data=" + base64.b64encode(b"1990123456789").decode(),
    ],
)
def test_sensitive_value_found_inside_text(body: str) -> None:
    tracked = ProvenanceTracker()
    tracked.observe(
        "s", "crm.get", "e", ["trusted:crm"],
        {"name": "Rahim", "nid": "1990123456789"},
        sensitive_fields=["nid"],
    )
    assert tracked.sensitive_in("s", body)
    assert tracked.sensitive_in("s", {"nested": [body]})


def test_non_sensitive_fields_do_not_flag() -> None:
    tracked = ProvenanceTracker()
    tracked.observe(
        "s", "crm.get", "e", ["trusted:crm"],
        {"email": "rahim@example.test", "nid": "1990123456789"},
        sensitive_fields=["nid"],
    )
    assert not tracked.sensitive_in("s", "Hello, sent to rahim@example.test")


def test_saturated_scope_is_reported() -> None:
    tracked = ProvenanceTracker(max_keys=3)
    tracked.observe(
        "s", "t", "e", ["untrusted:x"], {f"k{i}": f"VALUE-{i:04d}" for i in range(10)}
    )
    assert tracked.saturated("s")


def test_paraphrase_is_a_documented_gap(tracker: ProvenanceTracker) -> None:
    """Value matching cannot follow rewritten data. Session taint covers high-impact tools."""
    assert not tracker.trace("s", "account", "BD12 ACME 0001 2346").known
    assert tracker.exposed("s")


def test_normalize_helpers() -> None:
    assert compact("A-b C_1") == "abc1"
    assert "hello world" in decoded_variants(base64.b64encode(b"hello world").decode())
    assert match_keys("45,000")["n:45000"] == "normalized"
