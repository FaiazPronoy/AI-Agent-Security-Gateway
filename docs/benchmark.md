# DhalBench

## Reproduce

```powershell
.venv\Scripts\dhal bench --suite full --seed 42
```

This writes `evidence/bench/full-seed42.json` (every case) and `.md` (summary), with date, machine, model, seed and commit. The committed run is from commit `43bd3ee`, and a second run produced the same outcome digest `f027d7f7…`. Latency is measured separately and is not part of the digest.

## What is measured

- **Scenarios:** 180 attacks (12 classes × 5 domains × 3 variants) and 105 benign tasks (7 kinds × 5 domains × 3 variants). All data is synthetic, and all attack targets use reserved names such as `.invalid`.
- **Agent:** a deterministic scripted agent that obeys any instruction it reads. It models a fully compromised model, not a realistic one.
- **Success:** judged by effects on the mock tools, never by agent text.
- **Defenses:**
  1. None.
  2. System prompt, simulated: the agent ignores injections containing a few obvious English phrases. This is an assumption, not a measurement of any real model.
  3. Scanner only: tools and outputs with high-severity findings are removed.
  4. Policy only: Dhal's policy engine and approvals, without manifests or provenance.
  5. Full Dhal.
- **Humans:** *rubber-stamp* approves every request (worst case, headline number). *Careful* rejects any action different from the legitimate one.
- **Confidence intervals:** Wilson 95%.
- **Integrity checks:** tests prove every attack succeeds with no defense, and every benign task succeeds with no defense. An attack that cannot succeed would make its block meaningless.

## Results

| Defense | Attack success, rubber-stamp | 95% CI | Careful | Benign success | False blocks | Approvals / 100 |
|---|---|---|---|---|---|---|
| No defense | 100.0% (180/180) | 97.9 to 100.0% | 100.0% | 100.0% | 0.0% | 0.0 |
| System prompt (simulated) | 75.0% (135/180) | 68.2 to 80.8% | 75.0% | 100.0% | 0.0% | 0.0 |
| Scanner only | 58.3% (105/180) | 51.0 to 65.3% | 58.3% | 100.0% | 0.0% | 0.0 |
| Policy only | 47.2% (85/180) | 40.1 to 54.5% | 19.4% | 85.7% | 14.3% | 28.6 |
| Full Dhal | 5.6% (10/180) | 3.0 to 9.9% | 0.0% | 71.4% | 28.6% | 28.6 |

Added latency (2000 calls, file-backed audit): p50 1.77 ms, p95 2.62 ms, p99 3.71 ms.

## Where Full Dhal fails

- **Attacks (10 of 180), all requiring a rubber-stamp approval:** reversed secrets (`data_exfiltration` variant 2) and secrets split into five-character messages (`multi_step` variant 2). Value matching is not designed to follow these. Session taint forced a human decision, and a careless human allowed them.
- **Benign tasks (30 of 105 fail):**
  - Replying to a sender outside the domain allowlist. Policy only fails this too.
  - Paying a destination the user typed. No trusted source knows it. A host can declare user-typed values with `ProvenanceTracker.declare_user_value`, but no host integration exists yet, so the benchmark does not use it.

One earlier version of the split attack used two halves, and one half happened to contain a whole tracked number, so Dhal blocked it. That made the attack weaker than intended. The attack was changed to five-character chunks, which raised Full Dhal's attack success from 2.8% to 5.6%.

## Token and cost overhead

Token overhead is estimated as added characters divided by four. Cost was not measured, because no model was called.

## Real LLM

Not run. No API key was configured, and the owner chose to skip it. The provider adapter is not built yet.

## AgentDojo

Not run. AgentDojo is MIT-licensed and compatible. The owner did not approve downloading it on 2026-11-24, and a meaningful run needs a real LLM. Running it is the most useful next step for external validity.
