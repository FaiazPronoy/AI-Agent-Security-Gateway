# Final report

Branch `build/v1`, 2026-11-24. Nothing was pushed, deployed or published, and the repository has no remote.

## Incomplete

1. **No real LLM was evaluated, and the provider adapter for Gemini, Anthropic and OpenAI-compatible APIs is not built.** Every benchmark number comes from a deterministic scripted agent. No API key was configured, and the owner chose to skip this.
2. **AgentDojo was not run.** It is MIT-licensed, but its download was not approved, and a useful run needs a real LLM.
3. **The system-prompt baseline is simulated**, so it says nothing about real models.
4. **There is no narrated demo video.** ffmpeg was not approved. `docs/media/dhal-demo.gif` is made from real dashboard screenshots, and `docs/DEMO_SCRIPT.md` is ready for recording.
5. **User-typed values have no host integration.** The library supports declaring them, but no client passes them in, which causes one of the two benign false-block classes.
6. **Not built in v1:** subscriptions forwarding, server-initiated sampling or elicitation (refused on purpose), and multi-node deployment.

## What works

All checked by committed tests (265 passed) and captured runs.

- **Proxy:** the official MCP Python SDK client (2.3.0) gets the same results through Dhal as directly, in MCP 2026-07-28, legacy and auto modes. It also works through the real `dhal proxy` CLI with full enforcement. Concurrency, cancellation, timeouts, 5 MB outputs, server crashes and Streamable HTTP are tested.
- **Manifests:** Ed25519-signed. One invisible character, a schema change, a new tool or a server move is quarantined with a field-level diff. `dhal diff` caught a live rug pull. Lookalike names across servers are flagged.
- **Policy:** default deny with constraints, path and domain allowlists, durable rate and spend limits, time windows, session overlays, dry run and policy tests. Fuzzing found no case where an unlisted tool or an over-limit amount was allowed.
- **Provenance:** traces values through case, separators, invisible characters, full-width and Bangla digits, URL, hex and Base64. Binds arguments to one trusted record. Blocks sensitive data to external sinks. Uses session taint as the backstop.
- **Approvals:** bound to an Ed25519-signed action hash. Altered arguments, replay, cross-session use, forged database rows and self-approval are all rejected. 25 concurrent replays ran once.
- **Audit:** hash chain and signed checkpoints. `dhal audit verify` names the first broken event for edits, deletions, re-hashed forgeries, forged checkpoints and truncation before a checkpoint.
- **Fail closed:** a failure in policy, provenance, approvals or audit blocks risky tools. A missing or broken policy stops startup.
- **Dashboard:** events, decision detail with provenance graph, approval queue, manifest diff, policy dry run and benchmark, with loading, empty and error states. Checked in a real browser at 1366 × 860 and 390 × 844: no horizontal overflow in 12 views, no console errors, and touch targets of at least 44 px on phone.

## Measured results

DhalBench full suite, seed 42, commit `43bd3ee`. 180 attacks, 105 benign tasks, scripted agent. Two runs gave the same outcome digest.

| Defense | Attack success (rubber-stamp human) | Careful human | Benign success |
|---|---|---|---|
| No defense | 100.0% | 100.0% | 100.0% |
| System prompt (simulated) | 75.0% | 75.0% | 100.0% |
| Scanner only | 58.3% | 58.3% | 100.0% |
| Policy only | 47.2% | 19.4% | 85.7% |
| Full Dhal | 5.6% (95% CI 3.0 to 9.9%) | 0.0% | 71.4% |

- Full Dhal needs 28.6 approvals per 100 benign tasks, and blocks 28.6% of benign tasks.
- Added latency: p50 1.77 ms, p95 2.62 ms, p99 3.71 ms (target p95 under 15 ms).
- Full Dhal's remaining attack successes are reversed and split secrets approved by a rubber-stamp human.

## Real bugs found by the tests

1. An email allowlist bypass: `a@evil.io@example.test` passed.
2. Record binding accepted another supplier's real account from the same registry response.
3. The dashboard token check was mis-declared, so `?_=x` bypassed it on every API route. A regression test now covers every route.
4. A benchmark attack was accidentally weak. Fixing it doubled Full Dhal's attack success, and the higher number is published.

## Commands

```powershell
cd "D:\Course Content\Projects\Portfolio\Dhal"
```

```powershell
.\Run-Dhal.bat
```

```powershell
.venv\Scripts\dhal demo
```

```powershell
.venv\Scripts\dhal bench --suite full --seed 42
```

```powershell
.venv\Scripts\python -m pytest
```

## Decisions needed from the owner

1. **Licence.** None is chosen, so no reuse rights are granted.
2. **API key** for one real-LLM run, kept in a local `.env`, with a spending cap.
3. **Approval to download AgentDojo** for an external benchmark.
4. **Whether to push** `build/v1` to GitHub, and whether to publish.
5. **Optional:** approval for ffmpeg, to record the narrated demo video.
