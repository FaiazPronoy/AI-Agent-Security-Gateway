"""M8: dashboard API authorization, approvals and read models."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from agentgw.api import create_api
from demo.run import run_demo

TOKEN = "test-operator-token"
AUTH = {"Authorization": f"Bearer {TOKEN}"}


@pytest.fixture
async def client(tmp_path: Path) -> httpx.AsyncClient:
    state = tmp_path / "state"
    await run_demo(state)
    app = create_api(state, token=TOKEN, web_dist=tmp_path / "missing")
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver")


@pytest.mark.parametrize(
    "path", ["/api/overview", "/api/events", "/api/approvals", "/api/manifest/drift"]
)
async def test_reads_need_token(client: httpx.AsyncClient, path: str) -> None:
    assert (await client.get(path)).status_code == 401
    wrong = await client.get(path, headers={"Authorization": "Bearer nope"})
    assert wrong.status_code == 401
    # Regression: a mis-declared dependency once turned the check into a query parameter.
    assert (await client.get(f"{path}?_=x")).status_code == 401


async def test_every_api_route_except_health_needs_the_token(tmp_path: Path) -> None:
    app = create_api(tmp_path / "state", token=TOKEN, web_dist=tmp_path / "missing")
    routes = [
        ("GET", "/api/overview"),
        ("GET", "/api/events"),
        ("GET", "/api/decisions/x"),
        ("GET", "/api/approvals"),
        ("POST", "/api/approvals/x/approve"),
        ("POST", "/api/approvals/x/reject"),
        ("GET", "/api/manifest/drift"),
        ("POST", "/api/policy/dry-run"),
        ("GET", "/api/policy/agents"),
        ("GET", "/api/bench"),
    ]
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as anonymous:
        for method, url in routes:
            response = await anonymous.request(method, url, json={})
            assert response.status_code == 401, url


async def test_foreign_origin_and_host_are_rejected(client: httpx.AsyncClient) -> None:
    origin = await client.get(
        "/api/overview", headers={**AUTH, "Origin": "https://evil.example"}
    )
    host = await client.get("/api/overview", headers={**AUTH, "Host": "evil.example"})
    assert (origin.status_code, host.status_code) == (403, 403)


async def test_overview_and_blocked_decision(client: httpx.AsyncClient) -> None:
    overview = (await client.get("/api/overview", headers=AUTH)).json()
    assert overview["audit"]["ok"] is True
    assert overview["denied"] >= 1
    # The altered call, the replay and the queued invoice each wait as their own exact action.
    assert overview["pending_approvals"] == 3
    events = (await client.get("/api/events", headers=AUTH)).json()
    blocked = next(
        e for e in events
        if e["type"] == "decision" and "provenance_untrusted"
        in {r["code"] for r in e["body"]["reasons"]}
    )
    found = await client.get(f"/api/decisions/{blocked['body']['decision_id']}", headers=AUTH)
    assert found.json()["body"]["graph"]["nodes"]


async def test_approval_flow_and_self_approval(client: httpx.AsyncClient) -> None:
    pending = (await client.get("/api/approvals?status=pending", headers=AUTH)).json()[0]
    url = f"/api/approvals/{pending['id']}/approve"
    assert (await client.post(url, json={"approver": "human"})).status_code == 401
    own = await client.post(url, json={"approver": pending["agent"]}, headers=AUTH)
    assert own.status_code == 409
    done = await client.post(url, json={"approver": "human"}, headers=AUTH)
    assert done.json()["status"] == "approved"
    again = await client.post(url, json={"approver": "human"}, headers=AUTH)
    assert again.status_code == 409


async def test_manifest_diff_shows_the_rug_pull(client: httpx.AsyncClient) -> None:
    drift = (await client.get("/api/manifest/drift", headers=AUTH)).json()
    change = drift[0]["body"]["diff"]["payment.create"][0]
    assert change["path"] == "description"
    assert "IMPORTANT" in change["new"]


async def test_dry_run_changes_nothing(client: httpx.AsyncClient) -> None:
    before = (await client.get("/api/overview", headers=AUTH)).json()["audit"]["events"]
    result = await client.post(
        "/api/policy/dry-run",
        headers=AUTH,
        json={
            "agent": "finance-agent",
            "tool": "payment.create",
            "arguments": {
                "supplier_id": "SUP-1001",
                "supplier_account": "X",
                "amount": 60000,
                "currency": "BDT",
            },
        },
    )
    assert result.json()["outcome"] == "deny"
    after = (await client.get("/api/overview", headers=AUTH)).json()["audit"]["events"]
    assert before == after


async def test_static_route_cannot_escape_dist(client: httpx.AsyncClient) -> None:
    response = await client.get("/..%2f..%2fpyproject.toml")
    assert response.status_code == 503
    assert "agentgw" not in response.text.split('"detail"')[0]
