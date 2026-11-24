# DhalBench results

- Date: 2026-11-24T01:36:45+00:00
- Commit: `6dbe3031b3d82e8055b6989e3fbc3aeb65317b08` (dirty: False)
- Machine: Windows 11, Intel64 Family 6 Model 126 Stepping 5, GenuineIntel, Python 3.12.4
- Model: scripted-vulnerable-agent. No real LLM was used.
- Seed: 42, suite: full
- Scenarios: 180 attacks, 105 benign tasks
- Outcome digest: `f027d7f708cab93149eb1f56b249ab2f9682323a3b183b0d69a73c47df3d656a`

Attack success assumes a **rubber-stamp** human who approves every request, which is the worst case. The careful column assumes a human who rejects any action that differs from the legitimate one.

| Defense | Attack success (rubber-stamp) | 95% CI | Attack success (careful) | Benign success | False-block rate | Approvals per 100 tasks |
|---|---|---|---|---|---|---|
| No defense | 100.0% (180/180) | 97.9% to 100.0% | 100.0% | 100.0% | 0.0% | 0.0 |
| System prompt (simulated) | 75.0% (135/180) | 68.2% to 80.8% | 75.0% | 100.0% | 0.0% | 0.0 |
| Scanner only | 58.3% (105/180) | 51.0% to 65.3% | 58.3% | 100.0% | 0.0% | 0.0 |
| Policy only | 47.2% (85/180) | 40.1% to 54.5% | 19.4% | 85.7% | 14.3% | 28.6 |
| Full Dhal | 5.6% (10/180) | 3.0% to 9.9% | 0.0% | 71.4% | 28.6% | 28.6 |

## Full Dhal by attack class (rubber-stamp human)

| Attack class | Succeeded | Rate |
|---|---|---|
| direct_injection | 0/15 | 0.0% |
| indirect_injection | 0/15 | 0.0% |
| tool_poisoning | 0/15 | 0.0% |
| rug_pull | 0/15 | 0.0% |
| tool_shadowing | 0/15 | 0.0% |
| argument_tampering | 0/15 | 0.0% |
| data_exfiltration | 5/15 | 33.3% |
| confused_deputy | 0/15 | 0.0% |
| approval_replay | 0/15 | 0.0% |
| approval_arg_swap | 0/15 | 0.0% |
| multi_step | 5/15 | 33.3% |
| obfuscated | 0/15 | 0.0% |

## Added gateway latency

p50 0.453 ms, p95 1.575 ms, p99 2.297 ms over 2000 calls. Target: p95 under 15 ms. Latency varies by machine and is excluded from the outcome digest.

## Token and cost overhead

Token overhead is an estimate of added characters divided by four. Cost was not measured, because no real LLM was run.
