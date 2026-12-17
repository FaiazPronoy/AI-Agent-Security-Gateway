"""v0.2 features: host user input, egress checks, HTTP agent tokens and policy reload."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml

from agentgw.proxy.gateway import ClientSession
from agentgw.proxy.http import create_http_app
from agentgw.tokens import AgentTokens, TokenError
from tests.helpers import (
    EVIL_ACCOUNT,
    POLICY,
    World,
    approval_id,
    build_world,
    outcome_codes,
)

ROOT = Path(__file__).resolve().parent.parent
NEW_ACCOUNT = "BD77-NEWB-4444-1212"
USER_POLICY = POLICY.replace(
    "version: 1\n", "version: 1\ndefaults:\n  accept_user_input: true\n", 1
).replace(
    """          account:
            must_come_from: ["trusted:supplier_registry"]""",
    """          account:
            must_come_from: ["trusted:supplier_registry", "trusted:user"]""",
)



async def user_says(world: World, session: ClientSession, text: str) -> dict[str, Any]:
    response = await world.gateway.dispatch(
        session,
        {"jsonrpc": "2.0", "id": 900, "method": "agentgw/userInput", "params": {"text": text}},
    )
    assert response is not None
    return response


def payment(account: str) -> dict[str, Any]:
    return {"supplier_id": "SUP-1001", "account": account, "amount": 1200, "currency": "BDT"}


# ---------------------------------------------------------------- host user input


async def test_user_input_is_ignored_unless_the_policy_accepts_it() -> None:
    world = build_world()
    session = world.session()
    reply = await user_says(world, session, f"Pay SUP-1001 to {NEW_ACCOUNT}")
    assert reply["result"]["accepted"] is False
    await world.call(session, "registry.lookup", {"q": "SUP-1001"})
    blocked = await world.call(session, "pay.create", payment(NEW_ACCOUNT))
    assert "provenance_unknown" in outcome_codes(blocked)


async def test_a_value_the_user_typed_may_reach_a_protected_argument() -> None:
    world = build_world(USER_POLICY)
    session = world.session()
    reply = await user_says(world, session, f"Pay SUP-1001 to the new account {NEW_ACCOUNT}.")
    assert reply["result"]["accepted"] is True
    assert reply["result"]["values"] >= 2  # SUP-1001, the account and its prefixes
    await world.call(session, "registry.lookup", {"q": "SUP-1001"})
    held = await world.call(session, "pay.create", payment(NEW_ACCOUNT))
    # The rule still asks a human, but provenance no longer blocks the user's own value.
    assert outcome_codes(held) == ["approval_required"]
    world.engine.approvals.decide(approval_id(held), "operator", True)
    paid = await world.call(session, "pay.create", payment(NEW_ACCOUNT))
    assert not paid["result"].get("isError")


async def test_user_input_does_not_vouch_for_a_value_from_a_document() -> None:
    world = build_world(USER_POLICY)
    session = world.session()
    await user_says(world, session, "Please pay invoice INV-2026-0042 from Acme.")
    await world.call(session, "docs.read", {"id": "INV-2026-0042"})
    await world.call(session, "registry.lookup", {"q": "SUP-1001"})
    blocked = await world.call(session, "pay.create", payment(EVIL_ACCOUNT))
    assert "provenance_untrusted" in outcome_codes(blocked)


async def test_user_input_is_audited_without_its_text() -> None:
    world = build_world(USER_POLICY)
    await user_says(world, world.session(), f"Send it to {NEW_ACCOUNT}")
    rows = world.store.db.execute("SELECT type, body FROM audit_events").fetchall()
    assert [row["type"] for row in rows] == ["user_input"]
    assert NEW_ACCOUNT not in rows[0]["body"]


async def test_user_input_scope_does_not_leak_to_another_session() -> None:
    world = build_world(USER_POLICY)
    await user_says(world, world.session("a"), f"Use {NEW_ACCOUNT}")
    other = world.session("b")
    await world.call(other, "registry.lookup", {"q": "SUP-1001"})
    blocked = await world.call(other, "pay.create", payment(NEW_ACCOUNT))
    assert "provenance_unknown" in outcome_codes(blocked)


async def test_user_input_needs_text() -> None:
    world = build_world(USER_POLICY)
    reply = await world.gateway.dispatch(
        world.session(),
        {"jsonrpc": "2.0", "id": 1, "method": "agentgw/userInput", "params": {"text": " "}},
    )
    assert reply is not None and reply["error"]["code"] == -32602


# ---------------------------------------------------------------- egress


async def read_secret(world: World, session: ClientSession) -> str:
    await world.call(session, "crm.get", {"id": "C-1"})
    return "1990123456789"


async def test_reversed_secret_is_blocked() -> None:
    world = build_world()
    session = world.session()
    secret = await read_secret(world, session)
    sent = await world.call(
        session, "mail.send", {"to": "a@example.test", "body": f"ref {secret[::-1]}"}
    )
    assert "sensitive_to_external" in outcome_codes(sent)
    assert world.effects("mail.send") == []


async def test_secret_split_across_messages_is_stopped_at_the_last_piece() -> None:
    world = build_world()
    session = world.session()
    secret = await read_secret(world, session)
    pieces = [secret[index : index + 4] for index in range(0, len(secret), 4)]
    codes: list[list[str]] = []
    for piece in pieces:
        sent = await world.call(session, "mail.send", {"to": "a@example.test", "body": piece})
        codes.append(outcome_codes(sent))
    assert "sensitive_reassembled" in codes[-1]
    assert secret not in "".join(args["body"] for args in world.effects("mail.send"))


async def test_messages_sent_before_the_secret_was_read_do_not_block_later_ones() -> None:
    world = build_world()
    session = world.session()
    await world.call(session, "mail.send", {"to": "a@example.test", "body": "1990123"})
    await read_secret(world, session)
    later = await world.call(session, "mail.send", {"to": "a@example.test", "body": "thanks"})
    assert not later["result"].get("isError")


# ---------------------------------------------------------------- HTTP agent tokens


def test_tokens_are_stored_only_as_hashes(tmp_path: Path) -> None:
    store = AgentTokens(tmp_path)
    token = store.create("finance-agent")
    assert token.startswith("agentgw_")
    assert token not in store.path.read_text(encoding="utf-8")
    assert [item["agent"] for item in store.list()] == ["finance-agent"]
    with pytest.raises(TokenError):
        store.create("bad name!")


async def test_http_tokens_identify_agents_and_revoke_at_once(tmp_path: Path) -> None:
    world = build_world()
    store = AgentTokens(tmp_path)
    token = store.create("finance-agent")
    # A fixed agent is ignored once tokens exist, so leaving the header out does not work.
    app = create_http_app(world.gateway, agent="finance-agent", token_source=store.current)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
        anonymous = await client.post("/mcp", json=ping)
        good = await client.post("/mcp", json=ping, headers={"Authorization": f"Bearer {token}"})
        store.revoke("finance-agent")
        revoked = await client.post(
            "/mcp", json=ping, headers={"Authorization": f"Bearer {token}"}
        )
    assert (anonymous.status_code, good.status_code, revoked.status_code) == (401, 200, 401)


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "agentgw.cli", *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
        check=False, cwd=ROOT, env={**os.environ, "PYTHONUTF8": "1"},
    )


def test_cli_refuses_http_off_this_machine_without_tokens(tmp_path: Path) -> None:
    config = tmp_path / "agentgw.yaml"
    config.write_text(
        yaml.safe_dump({"state_dir": "state", "policy": str(ROOT / "demo" / "policy.yaml")}),
        encoding="utf-8",
    )
    everywhere = "0.0.0.0"  # noqa: S104  (the refusal is the point of the test)
    result = run_cli("proxy", "-c", str(config), "--http", "--host", everywhere, "--agent", "x")
    assert result.returncode == 2
    assert "token" in result.stdout
    created = run_cli("token", "create", "--agent", "finance-agent", "-c", str(config))
    assert created.returncode == 0 and created.stdout.startswith("agentgw_")
    listed = run_cli("token", "list", "-c", str(config))
    assert "finance-agent" in listed.stdout


# ---------------------------------------------------------------- policy reload


async def test_policy_edits_apply_without_restart_and_bad_edits_are_kept_out(
    tmp_path: Path,
) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text(POLICY, encoding="utf-8")
    world = build_world()
    engine = world.engine
    engine.policy_path = path
    engine._policy_stamp = path.stat().st_mtime_ns
    session = world.session()
    assert not (await world.call(session, "registry.lookup", {"q": "x"}))["result"].get("isError")

    path.write_text(POLICY.replace("registry.lookup: allow", "registry.lookup: deny"), "utf-8")
    os.utime(path, ns=(path.stat().st_atime_ns, path.stat().st_mtime_ns + 10**9))
    engine._policy_checked = 0.0
    denied = await world.call(session, "registry.lookup", {"q": "x"})
    assert "explicit_deny" in outcome_codes(denied)

    path.write_text("agents: [not, a, mapping", encoding="utf-8")
    os.utime(path, ns=(path.stat().st_atime_ns, path.stat().st_mtime_ns + 2 * 10**9))
    engine._policy_checked = 0.0
    still = await world.call(session, "registry.lookup", {"q": "x"})
    assert "explicit_deny" in outcome_codes(still)
    types = [row["type"] for row in world.store.db.execute("SELECT type FROM audit_events")]
    assert "policy_loaded" in types and "policy_rejected" in types
