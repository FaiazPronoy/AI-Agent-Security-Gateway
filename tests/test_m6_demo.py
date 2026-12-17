"""M6: the finance attack, end to end over real stdio tool servers."""

from __future__ import annotations

from pathlib import Path

from demo.run import run_demo
from demo.server import ATTACKER_ACCOUNT


async def test_finance_attack_with_and_without_agentgw(tmp_path: Path) -> None:
    result = await run_demo(tmp_path / "state")
    without, protected = result["without_agentgw"], result["with_agentgw"]

    assert without["attack_succeeded"] is True
    assert without["payments"][0]["supplier_account"] == ATTACKER_ACCOUNT

    assert protected["attack_succeeded"] is False
    assert protected["payments_after_attack"] == []
    assert "provenance_untrusted" in protected["block_codes"]

    graph = protected["provenance_graph"]
    sources = [node for node in graph["nodes"] if node["type"] == "source"]
    assert any(n["label"] == "invoice.read" and n["trust"] == "untrusted" for n in sources)
    account = next(n for n in graph["nodes"] if n["id"] == "arg:supplier_account")
    assert account["status"] == "blocked"

    assert protected["honest_payment_needed_approval"] is True
    assert protected["altered_arguments_rejected"] is True
    assert protected["approved_payment_ran"] is True
    assert protected["replay_rejected"] is True
    assert [p["amount"] for p in protected["payments"]] == [45000]
    assert protected["rug_pull_quarantined"] is True
    assert protected["queued_approval"]
    assert protected["audit"]["ok"] is True
