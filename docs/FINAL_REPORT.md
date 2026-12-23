# Final report

Branch `main`, version 0.2.0, 2026-12-02. Published on GitHub on 2026-12-19. Nothing is deployed.

## Incomplete

1. **Only one real model was run, with v0.1 code.** Gemini 3.5 Flash-Lite (40 cases, one run) ignored every injection even with no defense, so that run shows no security gain from AgentGW for that model. The Anthropic and OpenAI-compatible adapters are built and tested offline with recorded replies, but no key was available to run them.
2. **AgentDojo is only partly run.** With Gemini 3.5 Flash-Lite, the banking and slack suites are complete and show no security gain, because the model ignored all 249 injections with no defense. On slack, AgentGW also cost finished tasks: 47.6% under attack instead of 71.4%. Workspace and travel were not run. Numbers: [benchmark.md](benchmark.md#agentdojo).
3. **The system-prompt baseline is simulated**, so it says nothing about real models.
4. **There is no narrated demo video.** `docs/media/agentgw-demo.gif` is made from real dashboard screenshots, and `docs/DEMO_SCRIPT.md` is ready for recording.
5. **Not built:** forwarding of subscriptions, server-initiated sampling or elicitation (refused on purpose), and multi-node deployment.

## What changed in v0.2

Bugs found by a full review and fixed, each with a test that failed before:

- A JSON string with half a surrogate pair passed parsing and then failed at the audit step. It is now a parse error.
- Server progress notifications went to every connected session. They now go only to the session whose call carried the token.
- A policy `enum: [1]` accepted `true`, because Python treats `True == 1`.
- An attacker with disk access could delete later audit checkpoints and rewrite the events after the last one kept. The first event and the checkpoint interval are now signed, and a missing checkpoint is reported.
- The dashboard re-verified the whole audit chain on every poll. The result is now reused for a few seconds and recomputed on any new event.
- `agentgw proxy --http` accepted any local client as the configured agent, and could listen beyond loopback with no authentication. Agents now use bearer tokens, and an open bind without tokens is refused.
- In the dashboard, the provenance graph cut off the tool on the right by its padding, the sidebar rule stopped at the first screen, an approved call showed the reason that first held it, and a new token link in an open tab was ignored.
- Vite 5 pulled in an esbuild with a published dev-server advisory. Vite is now 6.4 and `npm audit` reports nothing.

New features:

- **Host user input** (`agentgw/userInput`, off by default): values the user typed count as `trusted:user`.
- **Split and reversed secrets** are caught at an outside sink.
- **`on_fail: approval`** asks a person instead of refusing, for allowlists with real exceptions.
- **Live policy reload**, with invalid edits kept out and audited.
- **Agent tokens** for HTTP: `agentgw token create|list|revoke`, hashes only, instant revoke.
- **Audit anchors**: `agentgw audit anchor` and `agentgw audit verify --anchor`.
- **Anthropic and OpenAI-compatible adapters** for the real-model benchmark.
- **Console**: approval history, name-collision display, cool palette, Atkinson Hyperlegible type.

## What works

All checked by committed tests (303 passed, ruff and mypy clean) and captured runs.

- **Proxy:** the official MCP Python SDK client gets the same results through AgentGW as directly, in MCP 2026-07-28, legacy and auto modes, over stdio and Streamable HTTP, including through the real `agentgw proxy` CLI.
- **Manifests:** Ed25519-signed. One invisible character, a schema change, a new tool or a server move is quarantined with a field-level diff.
- **Policy:** default deny with constraints, path and domain allowlists, durable rate and spend limits, time windows, session overlays, soft constraints, dry run, policy tests and live reload.
- **Provenance:** traces values through case, separators, invisible characters, full-width and Bangla digits, URL, HTML, hex, Base64 and reversal. Binds arguments to one trusted record. Blocks sensitive data to outside sinks, whole or completed from pieces. Session taint is the backstop.
- **Approvals:** bound to an Ed25519-signed action hash. Altered arguments, replay, cross-session use, forged database rows and self-approval are rejected.
- **Audit:** hash chain with a signed first event, signed interval and signed checkpoints. `agentgw audit verify` names the first broken event for edits, deletions, re-hashed forgeries, forged or deleted checkpoints and truncation before a checkpoint. Anchors cover the tail.
- **Fail closed:** a failure in policy, provenance, approvals or audit blocks risky tools.
- **Dashboard:** checked in a real browser at 1366 × 860 and 390 × 844 with Playwright: no horizontal overflow in any view, no console errors, touch targets of at least 44 px on phone, and approve and reject tried with a spinner.

## Measured results

GatewayBench full suite, seed 42, commit `642375f`, 195 attacks and 105 benign tasks, scripted agent. Two runs gave the same outcome digest.

| Defense | Attack success (rubber-stamp human) | Careful human | Benign success | Approvals per 100 benign tasks |
|---|---|---|---|---|
| No defense | 100.0% | 100.0% | 100.0% | 0 |
| System prompt (simulated) | 69.2% | 69.2% | 100.0% | 0 |
| Scanner only | 53.8% | 53.8% | 100.0% | 0 |
| Policy only | 59.0% | 25.6% | 100.0% | 42.9 |
| Full AgentGW | 7.7% (95% CI 4.7 to 12.3%) | 0.0% | 100.0% | 57.1 |

- Every Full AgentGW miss is in `untracked_transform`, a class kept on purpose to show where value tracing stops.
- Added latency: p50 0.42 ms, p95 0.77 ms, p99 1.37 ms (target p95 under 15 ms). Machine and run dependent.
- v0.1 reported 5.6% attack success and 71.4% benign success. `docs/benchmark.md` explains every change.

## Commands

```powershell
.\Run-AgentGW.bat
```

```powershell
.venv\Scripts\agentgw demo
```

```powershell
.venv\Scripts\agentgw bench --suite full --seed 42
```

```powershell
.venv\Scripts\python -m pytest
```

## Decisions needed from the owner

1. **Licence.** Done: Apache License 2.0 (D-006).
2. **API budget** for real-model runs: the Anthropic and OpenAI adapters, a rerun of Gemini with v0.2, and repeated runs for confidence intervals.
3. **AgentDojo.** Approved and in progress; see item 2 under Incomplete.
4. **Push to GitHub.** Done on 2026-12-19.
