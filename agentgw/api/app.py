"""Dashboard API. It binds to loopback, and every state change needs the operator token."""

from __future__ import annotations

import hmac
import json
import secrets
import time
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field

from agentgw.approvals import ApprovalError, ApprovalService
from agentgw.audit import AuditLog
from agentgw.keys import KeyStore, create_secret_file
from agentgw.policy import PolicyEngine, PolicyError, UsageLedger, load_policy
from agentgw.store import Store

ROOT = Path(__file__).resolve().parent.parent.parent
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "testserver"}
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    ),
}


class DecideBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approver: str = Field(min_length=1, max_length=80)


class DryRunBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent: str = Field(min_length=1, max_length=120)
    tool: str = Field(min_length=1, max_length=200)
    arguments: dict[str, Any] = Field(default_factory=dict)


def load_or_create_token(state: Path) -> str:
    path = state / "keys" / "operator.token"
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    token = secrets.token_urlsafe(32)
    create_secret_file(path, token.encode("utf-8"))
    return token


def create_api(
    state: Path,
    *,
    policy_path: Path | None = None,
    bench_path: Path | None = None,
    web_dist: Path | None = None,
    token: str | None = None,
) -> FastAPI:
    state.mkdir(parents=True, exist_ok=True)
    operator_token = token or load_or_create_token(state)
    store = Store(state / "agentgw.db")
    keys = KeyStore(state / "keys")
    audit = AuditLog(store, keys, checkpoint_every=None)
    approvals = ApprovalService(store, keys)
    verified: dict[str, Any] = {"at": 0.0, "head": -1, "report": None}

    def audit_report() -> dict[str, Any]:
        # Walking the whole chain on every poll would grow with the log. The result is reused
        # for a few seconds, and recomputed at once when a new event arrives.
        with store.lock:
            row = store.db.execute("SELECT COALESCE(MAX(seq), 0) AS head FROM audit_events")
            head = int(row.fetchone()["head"])
        now = time.monotonic()
        if verified["report"] is None or head != verified["head"] or now - verified["at"] > 5:
            verified.update(at=now, head=head, report=audit.verify().to_dict())
        report: dict[str, Any] = verified["report"]
        return report
    policy_file = policy_path or state / "policy.yaml"
    bench_file = bench_path or ROOT / "evidence" / "bench" / "full-seed42.json"
    dist = web_dist or ROOT / "web" / "dist"
    app = FastAPI(title="AgentGW dashboard API", docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def guard(request: Request, call_next: Any) -> Response:
        host = urlsplit(f"//{request.headers.get('host', '')}").hostname
        if host not in LOCAL_HOSTS:
            return JSONResponse({"detail": "host not allowed"}, status_code=403)
        origin = request.headers.get("origin")
        if origin is not None and urlsplit(origin).hostname not in LOCAL_HOSTS:
            return JSONResponse({"detail": "origin not allowed"}, status_code=403)
        response: Response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers[name] = value
        return response

    def require_operator(authorization: Annotated[str | None, Header()] = None) -> None:
        supplied = (authorization or "").removeprefix("Bearer ").strip()
        if not supplied or not hmac.compare_digest(supplied, operator_token):
            raise HTTPException(status_code=401, detail="operator token required")

    secured = APIRouter(dependencies=[Depends(require_operator)])

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @secured.get("/api/overview")
    def overview() -> dict[str, Any]:
        with store.lock:
            rows = store.db.execute(
                "SELECT json_extract(body, '$.effective') AS outcome, COUNT(*) AS n "
                "FROM audit_events WHERE type='decision' GROUP BY outcome"
            ).fetchall()
        counts = {str(row["outcome"]): int(row["n"]) for row in rows}
        return {
            "decisions": sum(counts.values()),
            "allowed": counts.get("allow", 0),
            "approval": counts.get("approval", 0),
            "denied": counts.get("deny", 0),
            "pending_approvals": len(approvals.list("pending")),
            "audit": audit_report(),
        }

    @secured.get("/api/events")
    def events(
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
        after: Annotated[int, Query(ge=0)] = 0,
    ) -> list[dict[str, Any]]:
        return audit.recent(limit=limit, after=after)

    @secured.get("/api/decisions/{decision_id}")
    def decision(decision_id: str) -> dict[str, Any]:
        found = audit.find_decision(decision_id)
        if found is None:
            raise HTTPException(status_code=404, detail="decision not found")
        return found

    @secured.get("/api/approvals")
    def list_approvals(
        status: Annotated[str | None, Query(max_length=20)] = None
    ) -> list[dict[str, Any]]:
        return approvals.list(status)

    def decide(approval_id: str, body: DecideBody, approve: bool) -> dict[str, Any]:
        try:
            result = approvals.decide(approval_id, body.approver, approve)
        except ApprovalError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        audit.append(
            "approval_decision",
            {
                "approval_id": approval_id,
                "status": result["status"],
                "approver": result["approver"],
                "tool": result["tool"],
                "action_hash": result["action_hash"],
            },
        )
        return result

    @secured.post("/api/approvals/{approval_id}/approve")
    def approve(approval_id: str, body: DecideBody) -> dict[str, Any]:
        return decide(approval_id, body, True)

    @secured.post("/api/approvals/{approval_id}/reject")
    def reject(approval_id: str, body: DecideBody) -> dict[str, Any]:
        return decide(approval_id, body, False)

    @secured.get("/api/manifest/drift")
    def drift() -> list[dict[str, Any]]:
        return audit.recent(limit=20, event_type="manifest_drift")

    @secured.post("/api/policy/dry-run")
    def dry_run(body: DryRunBody) -> dict[str, Any]:
        try:
            # A private in-memory ledger: a dry run can never consume a real limit.
            engine = PolicyEngine(load_policy(policy_file), UsageLedger(Store()))
        except PolicyError as exc:
            raise HTTPException(status_code=503, detail="policy unavailable") from exc
        result = engine.evaluate(body.agent, "dry-run", body.tool, body.arguments)
        return {
            "outcome": result.outcome.label,
            "reasons": [reason.to_dict() for reason in result.reasons],
            "impact": result.tool_class.impact,
            "sink": result.tool_class.sink,
            "note": "Static policy only. Live provenance depends on the session.",
        }

    @secured.get("/api/policy/agents")
    def policy_agents() -> dict[str, list[str]]:
        try:
            policy = load_policy(policy_file)
        except PolicyError as exc:
            raise HTTPException(status_code=503, detail="policy unavailable") from exc
        return {name: sorted(agent.tools) for name, agent in policy.agents.items()}

    @secured.get("/api/bench")
    def bench() -> dict[str, Any]:
        if not bench_file.exists():
            raise HTTPException(status_code=404, detail="no benchmark results yet")
        data = json.loads(bench_file.read_text(encoding="utf-8"))
        data.pop("rows", None)
        result: dict[str, Any] = data
        return result

    app.include_router(secured)

    @app.get("/{path:path}", include_in_schema=False)
    def web(path: str) -> Response:
        if path.startswith("api/"):
            raise HTTPException(status_code=404)
        base = dist.resolve()
        candidate = (base / path).resolve()
        if path and candidate.is_file() and candidate.is_relative_to(base):
            return FileResponse(candidate)
        index = base / "index.html"
        if index.exists():
            return FileResponse(index, headers={"Cache-Control": "no-store"})
        return JSONResponse({"detail": "dashboard is not built"}, status_code=503)

    return app
