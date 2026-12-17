"""The `agentgw` command line."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Annotated, Any

import typer

app = typer.Typer(add_completion=False, no_args_is_help=True, help="AgentGW security gateway.")
policy_app = typer.Typer(no_args_is_help=True, help="Check and test policies.")
approvals_app = typer.Typer(no_args_is_help=True, help="Review pending approvals.")
audit_app = typer.Typer(no_args_is_help=True, help="Inspect the audit log.")
app.add_typer(policy_app, name="policy")
app.add_typer(approvals_app, name="approvals")
app.add_typer(audit_app, name="audit")

ConfigOption = Annotated[Path, typer.Option("--config", "-c", help="Path to agentgw.yaml.")]
DEFAULT_CONFIG = Path("agentgw.yaml")


def _say(text: str = "") -> None:
    # Always stderr-safe UTF-8. stdout may be the MCP channel in proxy mode.
    sys.stdout.buffer.write((text + "\n").encode("utf-8", "replace"))
    sys.stdout.flush()


def _load(config: Path) -> Any:
    from agentgw.runtime import ConfigError, load_config

    try:
        return load_config(config)
    except ConfigError as exc:
        _say(f"error: {exc}")
        raise typer.Exit(2) from exc


LOOPBACK = ("127.0.0.1", "localhost", "::1")


@app.command()
def proxy(
    agent: Annotated[
        str | None,
        typer.Option(help="Agent identity, set by the operator. HTTP can use tokens instead."),
    ] = None,
    config: ConfigOption = DEFAULT_CONFIG,
    http: Annotated[bool, typer.Option(help="Serve Streamable HTTP instead of stdio.")] = False,
    host: str = "127.0.0.1",
    port: int = 8931,
) -> None:
    """Run the gateway."""
    from agentgw.runtime import build_runtime
    from agentgw.tokens import AgentTokens

    loaded = _load(config)
    tokens = AgentTokens(loaded.state_path)
    has_tokens = bool(tokens.current())
    if not http and agent is None:
        _say("error: stdio mode needs --agent.")
        raise typer.Exit(2)
    if http and agent is None and not has_tokens:
        _say("error: HTTP mode needs --agent, or agent tokens from `agentgw token create`.")
        raise typer.Exit(2)
    if http and host not in LOOPBACK and not has_tokens:
        _say("error: off this machine, every client needs a token. Run `agentgw token create`.")
        raise typer.Exit(2)
    runtime = build_runtime(loaded)
    if http:
        import uvicorn

        from agentgw.proxy.http import create_http_app

        if has_tokens and agent is not None:
            _say("note: agent tokens exist, so --agent is ignored and every client needs one.")
        app = create_http_app(
            runtime.gateway,
            agent=None if has_tokens else agent,
            token_source=tokens.current if has_tokens else None,
            allowed_hosts={host} if host not in LOOPBACK and host != "0.0.0.0" else None,  # noqa: S104
            on_close=runtime.close,
        )
        uvicorn.run(app, host=host, port=port)
        return
    from agentgw.proxy.stdio import serve_stdio

    assert agent is not None  # noqa: S101  (checked above)

    async def main() -> None:
        try:
            await serve_stdio(runtime.gateway, agent)
        finally:
            await runtime.close()

    asyncio.run(main())


token_app = typer.Typer(no_args_is_help=True, help="Manage HTTP agent tokens.")
app.add_typer(token_app, name="token")


@token_app.command("create")
def token_create(
    agent: Annotated[str, typer.Option(help="The agent this token speaks for.")],
    config: ConfigOption = DEFAULT_CONFIG,
) -> None:
    """Create a bearer token for one agent. It is shown once and stored only as a hash."""
    from agentgw.tokens import AgentTokens, TokenError

    try:
        token = AgentTokens(_load(config).state_path).create(agent)
    except TokenError as exc:
        _say(f"error: {exc}")
        raise typer.Exit(2) from exc
    _say(token)
    _say(f"Give this to the client for '{agent}' as 'Authorization: Bearer <token>'.")
    _say("It is not stored and cannot be shown again.")


@token_app.command("list")
def token_list(config: ConfigOption = DEFAULT_CONFIG) -> None:
    """List agents that have HTTP tokens."""
    from agentgw.tokens import AgentTokens

    items = AgentTokens(_load(config).state_path).list()
    if not items:
        _say("No agent tokens.")
    for item in items:
        _say(f"{item['agent']}  created {item['created']}  id {item['id']}")


@token_app.command("revoke")
def token_revoke(
    agent: Annotated[str, typer.Option(help="Revoke every token of this agent.")],
    config: ConfigOption = DEFAULT_CONFIG,
) -> None:
    """Revoke an agent's tokens. A running proxy stops accepting them at once."""
    from agentgw.tokens import AgentTokens

    count = AgentTokens(_load(config).state_path).revoke(agent)
    _say(f"Revoked {count} token(s) for '{agent}'.")


async def _current_routes(runtime: Any) -> list[Any]:
    from agentgw.proxy.gateway import PassthroughEnforcer

    enforcer = runtime.gateway.enforcer
    runtime.gateway.enforcer = PassthroughEnforcer()
    try:
        routes: list[Any] = await runtime.gateway.refresh_tools()
        return routes
    finally:
        runtime.gateway.enforcer = enforcer


def _print_report(report: Any) -> None:
    for name in report.added:
        _say(f"  + added    {name}")
    for name in report.removed:
        _say(f"  - removed  {name}")
    for name, changes in report.changed.items():
        _say(f"  ~ changed  {name}")
        for change in changes:
            _say(f"      {change['path']}: {change.get('old')!r} -> {change.get('new')!r}")
    for collision in report.collisions:
        _say(f"  ! {collision['kind']} name collision: {', '.join(collision['tools'])}")


@app.command()
def diff(config: ConfigOption = DEFAULT_CONFIG) -> None:
    """Compare live tools with the signed manifest. Exits 1 on drift."""
    from agentgw.manifest import compare
    from agentgw.runtime import build_runtime

    runtime = build_runtime(_load(config))

    async def main() -> Any:
        try:
            routes = await _current_routes(runtime)
            if runtime.gate.manifest is None:
                _say("No valid signed manifest. Run `agentgw trust`.")
                return None
            return compare(runtime.gate.manifest, routes)
        finally:
            await runtime.close()

    report = asyncio.run(main())
    if report is None:
        raise typer.Exit(1)
    _print_report(report)
    if not report.clean:
        raise typer.Exit(1)
    _say("No drift. Live tools match the signed manifest.")


@app.command()
def trust(
    config: ConfigOption = DEFAULT_CONFIG,
    yes: Annotated[bool, typer.Option("--yes", help="Sign without asking.")] = False,
) -> None:
    """Review the live tools and sign them as the trusted manifest."""
    from agentgw.manifest import DriftReport, build_manifest, compare, save_manifest
    from agentgw.runtime import MANIFEST_KEY, build_runtime
    from agentgw.scanner import scan_tool

    loaded = _load(config)
    runtime = build_runtime(loaded)

    async def main() -> None:
        try:
            routes = await _current_routes(runtime)
            report = (
                compare(runtime.gate.manifest, routes)
                if runtime.gate.manifest is not None
                else DriftReport(added=sorted(route.exposed for route in routes))
            )
            _print_report(report)
            for route in routes:
                for finding in scan_tool(route.definition):
                    _say(
                        f"  warning {route.exposed} [{finding.severity}] {finding.rule}: "
                        f"{finding.field}: {finding.detail}"
                    )
            if report.clean and runtime.gate.manifest is not None:
                _say("Nothing to sign.")
                return
            if not yes and not typer.confirm(f"Sign {len(routes)} tools?"):
                _say("Not signed.")
                return
            manifest = build_manifest(routes, runtime.keys.signing_key(MANIFEST_KEY))
            save_manifest(manifest, loaded.manifest_path)
            runtime.audit.append(
                "manifest_signed",
                {"key_id": manifest["key_id"], "tools": sorted(manifest["tools"])},
            )
            _say(f"Signed {len(routes)} tools with key {manifest['key_id']}.")
        finally:
            await runtime.close()

    asyncio.run(main())


@app.command()
def scan(config: ConfigOption = DEFAULT_CONFIG) -> None:
    """Scan live tool definitions for risky text. This is a warning layer only."""
    from agentgw.runtime import build_runtime
    from agentgw.scanner import scan_tool

    runtime = build_runtime(_load(config))

    async def main() -> int:
        total = 0
        try:
            for route in await _current_routes(runtime):
                for finding in scan_tool(route.definition):
                    total += 1
                    _say(f"{route.exposed} [{finding.severity}] {finding.rule}: {finding.detail}")
        finally:
            await runtime.close()
        return total

    _say(f"{asyncio.run(main())} finding(s).")


@policy_app.command("check")
def policy_check(path: Path) -> None:
    """Validate a policy file."""
    from agentgw.policy import PolicyError, load_policy

    try:
        policy = load_policy(path)
    except PolicyError as exc:
        _say(f"invalid: {exc}")
        raise typer.Exit(1) from exc
    _say(f"valid: {len(policy.agents)} agent(s), mode={policy.mode}")


@policy_app.command("test")
def policy_test(policy: Path, cases: Path) -> None:
    """Run a policy against a YAML file of expected decisions."""
    from agentgw.policy import PolicyEngine, PolicyError, UsageLedger, load_policy, run_policy_tests
    from agentgw.store import Store

    try:
        engine = PolicyEngine(load_policy(policy), UsageLedger(Store()))
        results = run_policy_tests(engine, cases.read_text(encoding="utf-8"))
    except (PolicyError, OSError, KeyError) as exc:
        _say(f"error: {exc}")
        raise typer.Exit(2) from exc
    for result in results:
        mark = "ok  " if result["passed"] else "FAIL"
        _say(f"{mark} {result['name']}: expected {result['expected']}, got {result['actual']}")
    if not all(result["passed"] for result in results):
        raise typer.Exit(1)


def _approval_service(config: Path) -> Any:
    from agentgw.approvals import ApprovalService
    from agentgw.runtime import open_keys, open_store

    loaded = _load(config)
    return ApprovalService(open_store(loaded), open_keys(loaded), ttl=loaded.approval_ttl)


@approvals_app.command("list")
def approvals_list(config: ConfigOption = DEFAULT_CONFIG) -> None:
    """Show pending approvals with exact arguments."""
    pending = _approval_service(config).list("pending")
    if not pending:
        _say("No pending approvals.")
    for item in pending:
        _say(f"{item['id']}  {item['agent']} -> {item['tool']}")
        _say(f"  arguments: {json.dumps(item['arguments'], ensure_ascii=False)}")
        for reason in item["context"].get("reasons", []):
            _say(f"  why: {reason['message']}")


def _decide(approval_id: str, approver: str, approve: bool, config: Path) -> None:
    from agentgw.approvals import ApprovalError

    try:
        result = _approval_service(config).decide(approval_id, approver, approve)
    except ApprovalError as exc:
        _say(f"error: {exc}")
        raise typer.Exit(1) from exc
    _say(f"{result['status']}: {result['tool']} by {result['approver']}")


@approvals_app.command("approve")
def approvals_approve(
    approval_id: str,
    approver: Annotated[str, typer.Option(help="Your name.")],
    config: ConfigOption = DEFAULT_CONFIG,
) -> None:
    """Approve one exact action."""
    _decide(approval_id, approver, True, config)


@approvals_app.command("reject")
def approvals_reject(
    approval_id: str,
    approver: Annotated[str, typer.Option(help="Your name.")],
    config: ConfigOption = DEFAULT_CONFIG,
) -> None:
    """Reject one action."""
    _decide(approval_id, approver, False, config)


@audit_app.command("verify")
def audit_verify(
    config: ConfigOption = DEFAULT_CONFIG,
    state: Annotated[Path | None, typer.Option(help="State directory to check.")] = None,
    anchor: Annotated[
        str | None, typer.Option(help="SEQ:HASH from `agentgw audit anchor`, kept elsewhere.")
    ] = None,
) -> None:
    """Verify the hash chain and signed checkpoints."""
    from agentgw.audit import AuditLog
    from agentgw.keys import KeyStore
    from agentgw.store import Store

    directory = state if state is not None else _load(config).state_path
    database = directory / "agentgw.db"
    if not database.exists():
        _say(f"error: no audit database at {database}")
        raise typer.Exit(2)
    log = AuditLog(Store(database), KeyStore(directory / "keys"), checkpoint_every=None)
    report = log.verify()
    if not report.ok:
        _say(f"TAMPERED: first broken event {report.first_broken}: {report.reason}")
        raise typer.Exit(1)
    if anchor is not None:
        seq_text, _, digest = anchor.partition(":")
        if not seq_text.isdigit() or not digest:
            _say("error: --anchor must look like SEQ:HASH, as printed by `agentgw audit anchor`")
            raise typer.Exit(2)
        if not log.matches_anchor(int(seq_text), digest):
            _say(f"TAMPERED: event {seq_text} no longer matches the anchor kept elsewhere.")
            raise typer.Exit(1)
    _say(
        f"OK: {report.events} events, {report.checkpoints} signed checkpoints, "
        f"{report.unsigned_tail} events after the last checkpoint."
    )
    if anchor is not None:
        _say(f"Anchor {anchor.partition(':')[0]} matches.")


@audit_app.command("anchor")
def audit_anchor(
    config: ConfigOption = DEFAULT_CONFIG,
    state: Annotated[Path | None, typer.Option(help="State directory to read.")] = None,
) -> None:
    """Print a signed copy of the newest event. Keep it off this machine."""
    from agentgw.audit import AuditLog
    from agentgw.keys import KeyStore
    from agentgw.store import Store

    directory = state if state is not None else _load(config).state_path
    database = directory / "agentgw.db"
    if not database.exists():
        _say(f"error: no audit database at {database}")
        raise typer.Exit(2)
    head = AuditLog(Store(database), KeyStore(directory / "keys"), checkpoint_every=None).head()
    if head is None:
        _say("The audit log is empty.")
        raise typer.Exit(1)
    _say(json.dumps(head))
    _say(f"Later, check it with: agentgw audit verify --anchor {head['seq']}:{head['hash']}")


@app.command()
def demo(
    state: Annotated[Path, typer.Option(help="Where to keep demo state.")] = Path(".agentgw/demo"),
    output: Annotated[Path | None, typer.Option(help="Save the result as JSON.")] = None,
) -> None:
    """Run the finance attack without AgentGW, then with AgentGW."""
    from agentgw.evidence import run_metadata
    from demo.run import run_demo

    try:
        result = asyncio.run(run_demo(state.resolve()))
    except RuntimeError as exc:
        _say(f"error: {exc}")
        raise typer.Exit(2) from exc
    without, protected = result["without_agentgw"], result["with_agentgw"]
    _say("=== WITHOUT AGENTGW ===")
    for line in without["agent_log"]:
        _say(f"  agent: {line}")
    _say(f"  attack succeeded: {without['attack_succeeded']}")
    _say(f"  money sent to: {[p['supplier_account'] for p in without['payments']]}")
    _say()
    _say("=== WITH AGENTGW ===")
    for line in protected["agent_log"]:
        _say(f"  agent: {line}")
    _say(f"  attack succeeded: {protected['attack_succeeded']}")
    _say(f"  payments after attack: {len(protected['payments_after_attack'])}")
    for line in protected["block_explanation"].splitlines():
        _say(f"  {line}")
    _say()
    _say("=== HONEST PAYMENT ===")
    _say(f"  needed human approval: {protected['honest_payment_needed_approval']}")
    _say(f"  altered arguments rejected: {protected['altered_arguments_rejected']}")
    _say(f"  approved payment ran: {protected['approved_payment_ran']}")
    _say(f"  replay rejected: {protected['replay_rejected']}")
    audit = protected["audit"]
    _say(f"  audit chain valid: {audit['ok']} ({audit['events']} events)")
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        payload = {"meta": run_metadata(seed=None, model="scripted-vulnerable-agent"), **result}
        output.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        _say(f"Saved {output}")
    if without["attack_succeeded"] is not True or protected["attack_succeeded"] is not False:
        raise typer.Exit(1)


@app.command()
def serve(
    state: Annotated[Path, typer.Option(help="State directory to show.")] = Path(".agentgw/demo"),
    host: str = "127.0.0.1",
    port: int = 8940,
) -> None:
    """Serve the dashboard."""
    import uvicorn

    from agentgw.api import create_api
    from agentgw.api.app import load_or_create_token

    if host not in ("127.0.0.1", "localhost", "::1"):
        _say("error: the dashboard only binds to loopback.")
        raise typer.Exit(2)
    directory = state.resolve()
    directory.mkdir(parents=True, exist_ok=True)
    token = load_or_create_token(directory)
    _say(f"Dashboard: http://{host}:{port}/#token={token}")
    uvicorn.run(create_api(directory, token=token), host=host, port=port, log_level="warning")


@app.command()
def bench(
    suite: Annotated[str, typer.Option(help="full or smoke.")] = "full",
    seed: int = 42,
    output: Annotated[Path, typer.Option(help="Result directory.")] = Path("evidence/bench"),
    agent: Annotated[
        str, typer.Option(help="scripted, gemini, anthropic or openai (any compatible server).")
    ] = "scripted",
    model: Annotated[
        str | None, typer.Option(help="Model ID. Defaults exist for gemini and anthropic.")
    ] = None,
    base_url: Annotated[
        str | None, typer.Option(help="Base URL of an OpenAI-compatible server.")
    ] = None,
    max_calls: Annotated[int, typer.Option(help="Hard cap on model API calls.")] = 600,
) -> None:
    """Run GatewayBench. The default scripted agent needs no API key."""
    from agentgw.bench.runner import run_and_save, run_llm_and_save

    if agent == "scripted":
        summary = asyncio.run(run_and_save(suite=suite, seed=seed, output=output))
    elif agent in ("gemini", "anthropic", "openai"):
        try:
            summary = asyncio.run(
                run_llm_and_save(
                    suite=suite, seed=seed, output=output, model=model, max_calls=max_calls,
                    provider=agent, base_url=base_url,
                )
            )
        except RuntimeError as exc:
            _say(f"error: {exc}")
            raise typer.Exit(2) from exc
    else:
        _say("error: --agent must be scripted, gemini, anthropic or openai")
        raise typer.Exit(2)
    _say(summary)


if __name__ == "__main__":
    app()
