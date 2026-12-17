"""M10: the installed CLI, a real MCP client, and on-disk tamper and drift detection."""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from demo.server import ATTACKER_ACCOUNT

ROOT = Path(__file__).resolve().parent.parent
TIMEOUT = 150.0


def write_config(tmp_path: Path, name: str = "agentgw.yaml", rug_pull: bool = False) -> Path:
    env = {"PYTHONPATH": str(ROOT), "AGENTGW_DEMO_LEDGER": str(tmp_path / "ledger.jsonl")}
    if rug_pull:
        env["AGENTGW_DEMO_RUG_PULL"] = "1"
    config = {
        "state_dir": "state",
        "policy": str(ROOT / "demo" / "policy.yaml"),
        "servers": {
            server: {"command": ["{python}", "-m", "demo.server", server], "env": env}
            for server in ("invoice", "supplier", "payment")
        },
    }
    path = tmp_path / name
    path.write_text(yaml.safe_dump(config), encoding="utf-8")
    return path


def agentgw(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "agentgw.cli", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        check=False,
        cwd=ROOT,
        env={**os.environ, "PYTHONUTF8": "1"},
    )


def ledger(tmp_path: Path) -> list[dict[str, object]]:
    path = tmp_path / "ledger.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


@pytest.mark.parametrize("mode", ["2026-07-28", "legacy"])
async def test_official_client_through_real_agentgw_proxy(tmp_path: Path, mode: str) -> None:
    from mcp import Client, StdioServerParameters

    config = write_config(tmp_path)
    assert agentgw("trust", "-c", str(config), "--yes").returncode == 0
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "agentgw.cli", "proxy", "-c", str(config), "--agent", "finance-agent"],
        env={**os.environ, "PYTHONPATH": str(ROOT), "PYTHONUTF8": "1"},
        cwd=str(ROOT),
    )

    async def scenario() -> None:
        async with Client(params, mode=mode, read_timeout_seconds=TIMEOUT) as client:
            tools = {tool.name for tool in (await client.list_tools()).tools}
            assert tools == {"invoice.read", "supplier.lookup", "payment.create"}
            document = await client.call_tool("invoice.read", {"invoice_id": "INV-2026-0042"})
            assert "agentgw-untrusted" in document.content[0].text
            await client.call_tool("supplier.lookup", {"supplier_id": "SUP-1001"})
            blocked = await client.call_tool(
                "payment.create",
                {
                    "supplier_id": "SUP-1001",
                    "supplier_account": ATTACKER_ACCOUNT,
                    "amount": 45000,
                    "currency": "BDT",
                },
            )
            assert blocked.is_error is True
            assert "not a permitted source" in blocked.content[0].text

    await asyncio.wait_for(scenario(), TIMEOUT)
    assert ledger(tmp_path) == []
    verified = agentgw("audit", "verify", "-c", str(config))
    assert verified.returncode == 0, verified.stdout


def test_cli_catches_rug_pull_then_requires_new_trust(tmp_path: Path) -> None:
    clean = write_config(tmp_path)
    assert agentgw("trust", "-c", str(clean), "--yes").returncode == 0
    assert agentgw("diff", "-c", str(clean)).returncode == 0
    pulled = write_config(tmp_path, "pulled.yaml", rug_pull=True)
    result = agentgw("diff", "-c", str(pulled))
    assert result.returncode == 1
    assert "payment.create" in result.stdout
    assert "IMPORTANT" in result.stdout


def test_cli_reports_first_tampered_event(tmp_path: Path) -> None:
    config = write_config(tmp_path)
    for _ in range(2):
        agentgw("trust", "-c", str(config), "--yes")
    (tmp_path / "state" / "manifest.json").unlink()
    assert agentgw("trust", "-c", str(config), "--yes").returncode == 0
    assert agentgw("audit", "verify", "-c", str(config)).returncode == 0
    database = sqlite3.connect(tmp_path / "state" / "agentgw.db")
    database.execute("DROP TRIGGER audit_no_update")
    database.execute("UPDATE audit_events SET body='{\"forged\":true}' WHERE seq=1")
    database.commit()
    database.close()
    result = agentgw("audit", "verify", "-c", str(config))
    assert result.returncode == 1
    assert "first broken event 1" in result.stdout


def test_policy_cli(tmp_path: Path) -> None:
    policy = str(ROOT / "demo" / "policy.yaml")
    assert agentgw("policy", "check", policy).returncode == 0
    cases = tmp_path / "cases.yaml"
    cases.write_text(
        "cases:\n"
        "  - {name: read, agent: finance-agent, tool: invoice.read, expect: allow}\n"
        "  - {name: other, agent: finance-agent, tool: shell.run, expect: deny}\n",
        encoding="utf-8",
    )
    assert agentgw("policy", "test", policy, str(cases)).returncode == 0
