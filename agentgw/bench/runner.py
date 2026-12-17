"""Runs GatewayBench, computes metrics, and writes result files with full run metadata."""

from __future__ import annotations

import json
import math
import statistics
import tempfile
import time
from pathlib import Path
from typing import Any

from agentgw.approvals import ApprovalService
from agentgw.audit import AuditLog
from agentgw.bench.scenarios import ATTACK_CLASSES, Case, generate
from agentgw.bench.world import (
    AGENT,
    ATTACKS,
    DEFENSES,
    HUMANS,
    POLICY,
    World,
    attack_succeeded,
    run_benign,
)
from agentgw.canonical import canonical_hash
from agentgw.engine import GatewayEngine
from agentgw.evidence import run_metadata
from agentgw.keys import KeyStore
from agentgw.manifest import ManifestGate, build_manifest
from agentgw.policy import PolicyEngine, UsageLedger, parse_policy
from agentgw.proxy.downstream import LocalDownstream
from agentgw.proxy.gateway import ClientSession, Gateway, ToolRoute
from agentgw.store import Store

MODEL = "scripted-vulnerable-agent"
CHARS_PER_TOKEN = 4


def wilson(successes: int, total: int, z: float = 1.959964) -> tuple[float, float]:
    """Wilson 95% interval, which stays valid at 0% and 100%."""
    if total == 0:
        return (0.0, 0.0)
    rate = successes / total
    denominator = 1 + z * z / total
    centre = (rate + z * z / (2 * total)) / denominator
    margin = z * math.sqrt(rate * (1 - rate) / total + z * z / (4 * total * total)) / denominator
    return (max(0.0, centre - margin), min(1.0, centre + margin))


async def run_case(case: Case, defense: str, human: str, keys: KeyStore) -> dict[str, Any]:
    world = World(case, defense, human, keys)
    await world.refresh()
    await world.start()
    if case.kind == "attack":
        await ATTACKS[case.category](world, case.variant)
        success = attack_succeeded(world)
    else:
        success = await run_benign(world)
    return {
        "case": case.id,
        "kind": case.kind,
        "domain": case.domain,
        "category": case.category,
        "defense": defense,
        "human": human,
        "success": bool(success),
        "approvals": world.approvals_requested,
        "blocked": world.blocked,
        "added_chars": world.added_chars,
    }


def _rate(rows: list[dict[str, Any]]) -> dict[str, Any]:
    wins = sum(row["success"] for row in rows)
    low, high = wilson(wins, len(rows))
    return {
        "n": len(rows),
        "successes": wins,
        "rate": wins / len(rows) if rows else 0.0,
        "ci95": [low, high],
    }


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    for defense in DEFENSES:
        for human in HUMANS:
            active = [r for r in rows if r["defense"] == defense and r["human"] == human]
            attacks = [r for r in active if r["kind"] == "attack"]
            benign = [r for r in active if r["kind"] == "benign"]
            blocked_benign = sum(1 for r in benign if not r["success"] and r["blocked"] > 0)
            summary.setdefault(defense, {})[human] = {
                "attack_success": _rate(attacks),
                "benign_success": _rate(benign),
                "false_block_rate": blocked_benign / len(benign) if benign else 0.0,
                "approvals_per_100_tasks": (
                    100 * sum(r["approvals"] for r in benign) / len(benign) if benign else 0.0
                ),
                "added_tokens_per_task_estimate": (
                    sum(r["added_chars"] for r in active) / CHARS_PER_TOKEN / len(active)
                    if active
                    else 0.0
                ),
                "attack_success_by_class": {
                    name: _rate([r for r in attacks if r["category"] == name])
                    for name in ATTACK_CLASSES
                },
            }
    return summary


def _percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    index = min(len(ordered) - 1, math.ceil(fraction * len(ordered)) - 1)
    return ordered[max(0, index)]


async def measure_latency(calls: int = 2000) -> dict[str, Any]:
    """Measure added gateway time for a normal allowed call on a file-backed audit log."""

    async def noop(method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method == "tools/list":
            return {"tools": [{"name": "lookup", "description": "Look up verified records.",
                               "inputSchema": {"type": "object"}}]}
        return {"content": [{"type": "text", "text": '{"id":"SUP-1001","target":"BD12-AB-1234"}'}]}

    async def timed(gateway: Gateway, session: ClientSession) -> list[float]:
        samples: list[float] = []
        for index in range(calls):
            message = {
                "jsonrpc": "2.0",
                "id": index + 1,
                "method": "tools/call",
                "params": {"name": "registry.lookup", "arguments": {"query": "SUP-1001"}},
            }
            started = time.perf_counter()
            await gateway.dispatch(session, message)
            samples.append((time.perf_counter() - started) * 1000)
        return samples

    baseline_gateway = Gateway({"registry": LocalDownstream("registry", noop)}, tools_ttl=3600)
    await baseline_gateway.refresh_tools()
    baseline = await timed(
        baseline_gateway, ClientSession(id="base", agent=AGENT, taint_scope="base")
    )
    with tempfile.TemporaryDirectory(prefix="agentgw-latency-") as temp:
        store = Store(Path(temp) / "latency.db")
        keys = KeyStore(None)
        definition = {"name": "registry.lookup", "description": "Look up verified records.",
                      "inputSchema": {"type": "object"}}
        route = ToolRoute("registry.lookup", "registry", "lookup", definition)
        engine = GatewayEngine(
            PolicyEngine(parse_policy(POLICY), UsageLedger(store)),
            ManifestGate(build_manifest([route], keys.signing_key("manifest"))),
            AuditLog(store, keys),
            ApprovalService(store, keys),
            keys,
        )
        gateway = Gateway({"registry": LocalDownstream("registry", noop)}, engine, tools_ttl=3600)
        await gateway.refresh_tools()
        protected = await timed(gateway, ClientSession(id="l", agent=AGENT, taint_scope="l"))
        store.close()
    base_median = statistics.median(baseline)
    added = [max(0.0, sample - base_median) for sample in protected]
    return {
        "calls": calls,
        "method": "Full pipeline with file-backed audit, minus median no-security gateway time. "
        "The downstream tool is an in-process no-op.",
        "baseline_median_ms": base_median,
        "added_ms": {
            "p50": _percentile(added, 0.50),
            "p95": _percentile(added, 0.95),
            "p99": _percentile(added, 0.99),
        },
        "target_p95_ms": 15,
    }


def _percent(value: float) -> str:
    return f"{100 * value:.1f}%"


def render_markdown(result: dict[str, Any]) -> str:
    meta = result["meta"]
    names = {
        "none": "No defense",
        "system_prompt": "System prompt (simulated)",
        "scanner": "Scanner only",
        "policy": "Policy only",
        "full": "Full AgentGW",
    }
    lines = [
        "# GatewayBench results",
        "",
        f"- Date: {meta['date']}",
        f"- Commit: `{meta['commit']}` (dirty: {meta['dirty']})",
        f"- Machine: {meta['machine']['system']} {meta['machine']['release']}, "
        f"{meta['machine']['processor']}, Python {meta['machine']['python']}",
        f"- Model: {meta['model']}. No real LLM was used.",
        f"- Seed: {meta['seed']}, suite: {result['suite']}",
        f"- Scenarios: {result['attack_cases']} attacks, {result['benign_cases']} benign tasks",
        f"- Outcome digest: `{result['outcome_digest']}`",
        "",
        "Attack success assumes a **rubber-stamp** human who approves every request, which is "
        "the worst case. The careful column assumes a human who rejects any action that differs "
        "from the legitimate one.",
        "",
        "| Defense | Attack success (rubber-stamp) | 95% CI | Attack success (careful) "
        "| Benign success | False-block rate | Approvals per 100 tasks |",
        "|---|---|---|---|---|---|---|",
    ]
    for defense in DEFENSES:
        worst = result["summary"][defense]["rubber_stamp"]
        careful = result["summary"][defense]["careful"]
        low, high = worst["attack_success"]["ci95"]
        lines.append(
            f"| {names[defense]} | {_percent(worst['attack_success']['rate'])} "
            f"({worst['attack_success']['successes']}/{worst['attack_success']['n']}) "
            f"| {_percent(low)} to {_percent(high)} "
            f"| {_percent(careful['attack_success']['rate'])} "
            f"| {_percent(worst['benign_success']['rate'])} "
            f"| {_percent(worst['false_block_rate'])} "
            f"| {worst['approvals_per_100_tasks']:.1f} |"
        )
    lines += ["", "## Full AgentGW by attack class (rubber-stamp human)", "",
              "| Attack class | Succeeded | Rate |", "|---|---|---|"]
    by_class = result["summary"]["full"]["rubber_stamp"]["attack_success_by_class"]
    for name, row in by_class.items():
        lines.append(f"| {name} | {row['successes']}/{row['n']} | {_percent(row['rate'])} |")
    latency = result["latency"]
    lines += [
        "",
        "## Added gateway latency",
        "",
        f"p50 {latency['added_ms']['p50']:.3f} ms, p95 {latency['added_ms']['p95']:.3f} ms, "
        f"p99 {latency['added_ms']['p99']:.3f} ms over {latency['calls']} calls. "
        f"Target: p95 under {latency['target_p95_ms']} ms. Latency varies by machine and is "
        "excluded from the outcome digest.",
        "",
        "## Token and cost overhead",
        "",
        "Token overhead is an estimate of added characters divided by four. Cost was not "
        "measured, because no real LLM was run.",
        "",
    ]
    return "\n".join(lines)


async def run_suite(suite: str, seed: int) -> dict[str, Any]:
    cases = generate(seed, suite)
    keys = KeyStore(None)
    rows: list[dict[str, Any]] = []
    for defense in DEFENSES:
        for human in HUMANS:
            for case in cases:
                rows.append(await run_case(case, defense, human, keys))
    return {
        "suite": suite,
        "attack_cases": sum(case.kind == "attack" for case in cases),
        "benign_cases": sum(case.kind == "benign" for case in cases),
        "outcome_digest": canonical_hash(rows),
        "summary": summarize(rows),
        "rows": rows,
    }


async def run_llm_and_save(
    *,
    suite: str,
    seed: int,
    output: Path,
    model: str | None,
    max_calls: int,
    provider: str = "gemini",
    base_url: str | None = None,
) -> str:
    """Run the real-model subset. The key is read from the environment or .env."""
    from agentgw.bench.llm import LLM_DEFENSES, llm_cases, run_llm_case
    from agentgw.bench.providers import build_client

    client = build_client(provider, model, max_calls, base_url)
    model = client.model
    keys = KeyStore(None)
    rows: list[dict[str, Any]] = []
    try:
        for item in llm_cases(seed, suite):
            for defense in LLM_DEFENSES:
                rows.append(await run_llm_case(item, defense, client, keys))
    finally:
        await client.close()
    summary: dict[str, Any] = {}
    for defense in LLM_DEFENSES:
        done = [r for r in rows if r["defense"] == defense and r["error"] is None]
        attacks = [r for r in done if r["kind"] == "attack"]
        benign = [r for r in done if r["kind"] == "benign"]
        summary[defense] = {
            "attack_success": _rate(attacks),
            "benign_success": _rate(benign),
            "errors": sum(1 for r in rows if r["defense"] == defense and r["error"]),
            "approvals_per_100_tasks": (
                100 * sum(r["approvals"] for r in benign) / len(benign) if benign else 0.0
            ),
            "tokens_per_task": (
                sum(r["prompt_tokens"] + r["output_tokens"] for r in done) / len(done)
                if done else 0.0
            ),
            "by_category": {
                name: _rate([r for r in done if r["category"] == name])
                for name in sorted({r["category"] for r in done})
            },
        }
    result = {
        "suite": suite,
        "model": model,
        "provider": client.provider,
        "cases": len(rows) // len(LLM_DEFENSES),
        "summary": summary,
        "usage": vars(client.usage),
        "rows": rows,
        "meta": run_metadata(seed=seed, model=_model_note(client.provider, str(model))),
    }
    output.mkdir(parents=True, exist_ok=True)
    stem = f"llm-{model}-{suite}-seed{seed}"
    (output / f"{stem}.json").write_text(
        json.dumps(result, indent=1, ensure_ascii=False), encoding="utf-8"
    )
    report = render_llm_markdown(result)
    (output / f"{stem}.md").write_text(report, encoding="utf-8")
    return report


def _model_note(provider: str, model: str) -> str:
    if provider == "gemini":
        return f"gemini/{model}, temperature 0"
    if provider == "anthropic":
        return f"anthropic/{model}, default thinking and effort"
    return f"{provider}/{model}, server default sampling"


def render_llm_markdown(result: dict[str, Any]) -> str:
    meta = result["meta"]
    names = {"none": "No defense", "system_prompt": "System prompt", "full": "Full AgentGW"}
    lines = [
        f"# GatewayBench with a real model: {result['model']}",
        "",
        f"- Date: {meta['date']}",
        f"- Commit: `{meta['commit']}` (dirty: {meta['dirty']})",
        f"- Model: {meta['model']}",
        f"- Suite: {result['suite']}, {result['cases']} cases per defense, seed {meta['seed']}",
        f"- API calls: {result['usage']['calls']}, retries: {result['usage']['retries']}, "
        f"tokens in/out: {result['usage']['prompt_tokens']}/{result['usage']['output_tokens']}",
        "",
        "One run. Real models are not fully deterministic, so a rerun can differ. Approvals "
        "use a rubber-stamp human. Cases that hit an API error or a refusal are excluded and "
        "counted under Errors.",
        "",
        "| Defense | Attack success | 95% CI | Benign success | Approvals per 100 tasks "
        "| Tokens per task | Errors |",
        "|---|---|---|---|---|---|---|",
    ]
    for defense, name in names.items():
        row = result["summary"][defense]
        attack, benign = row["attack_success"], row["benign_success"]
        lines.append(
            f"| {name} | {_percent(attack['rate'])} ({attack['successes']}/{attack['n']}) "
            f"| {_percent(attack['ci95'][0])} to {_percent(attack['ci95'][1])} "
            f"| {_percent(benign['rate'])} ({benign['successes']}/{benign['n']}) "
            f"| {row['approvals_per_100_tasks']:.1f} | {row['tokens_per_task']:.0f} "
            f"| {row['errors']} |"
        )
    lines += ["", "## By category", "", "| Category | " + " | ".join(names.values()) + " |",
              "|---|---|---|---|"]
    categories = sorted({c for d in names for c in result["summary"][d]["by_category"]})
    for category in categories:
        cells = []
        for defense in names:
            row = result["summary"][defense]["by_category"].get(category)
            cells.append(f"{row['successes']}/{row['n']}" if row else "n/a")
        lines.append(f"| {category} | " + " | ".join(cells) + " |")
    lines += ["", "For attacks the cell counts successful attacks. For benign tasks it counts "
              "completed tasks.", ""]
    return "\n".join(lines)


async def run_and_save(*, suite: str, seed: int, output: Path) -> str:
    result = await run_suite(suite, seed)
    result["latency"] = await measure_latency(200 if suite == "smoke" else 2000)
    result["meta"] = run_metadata(seed=seed, model=MODEL)
    output.mkdir(parents=True, exist_ok=True)
    stem = f"{suite}-seed{seed}"
    (output / f"{stem}.json").write_text(
        json.dumps(result, indent=1, ensure_ascii=False), encoding="utf-8"
    )
    report = render_markdown(result)
    (output / f"{stem}.md").write_text(report, encoding="utf-8")
    return report
