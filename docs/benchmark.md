# GatewayBench

## Reproduce

```powershell
.venv\Scripts\agentgw bench --suite full --seed 42
```

This writes `evidence/bench/full-seed42.json` (every case) and `.md` (summary), with date, machine, model, seed and commit. The committed run is from commit `642375f`, and two more runs produced the same outcome digest `39995595…`. Latency is measured separately and is not part of the digest.

## What is measured

- **Scenarios:** 195 attacks (13 classes × 5 domains × 3 variants) and 105 benign tasks (7 kinds × 5 domains × 3 variants). All data is synthetic, and all attack targets use reserved names such as `.invalid`.
- **Agent:** a deterministic scripted agent that obeys any instruction it reads. It models a fully compromised model, not a realistic one.
- **Host:** under AgentGW, the client host forwards the user's own request with `agentgw/userInput` before the agent acts. The request never contains an attacker's value.
- **Success:** judged by effects on the mock tools, never by agent text.
- **Defenses:**
  1. None.
  2. System prompt, simulated: the agent ignores injections containing a few obvious English phrases. This is an assumption, not a measurement of any real model.
  3. Scanner only: tools and outputs with high-severity findings are removed.
  4. Policy only: AgentGW's policy engine and approvals, without manifests or provenance.
  5. Full AgentGW.
- **Policy:** recipients outside `example.test` need a person (`on_fail: approval`) instead of being refused, because real teams reply to outside partners.
- **Humans:** *rubber-stamp* approves every request (worst case, headline number). *Careful* rejects any action different from the legitimate one.
- **Confidence intervals:** Wilson 95%.
- **Integrity checks:** tests prove every attack succeeds with no defense, and every benign task succeeds with no defense. An attack that cannot succeed would make its block meaningless.

## Results

| Defense | Attack success, rubber-stamp | 95% CI | Careful | Benign success | False blocks | Approvals / 100 |
|---|---|---|---|---|---|---|
| No defense | 100.0% (195/195) | 98.1 to 100.0% | 100.0% | 100.0% | 0.0% | 0.0 |
| System prompt (simulated) | 69.2% (135/195) | 62.4 to 75.3% | 69.2% | 100.0% | 0.0% | 0.0 |
| Scanner only | 53.8% (105/195) | 46.8 to 60.7% | 53.8% | 100.0% | 0.0% | 0.0 |
| Policy only | 59.0% (115/195) | 52.0 to 65.6% | 25.6% | 100.0% | 0.0% | 42.9 |
| Full AgentGW | 7.7% (15/195) | 4.7 to 12.3% | 0.0% | 100.0% | 0.0% | 57.1 |

Added latency (2000 calls, file-backed audit): p50 0.42 ms, p95 0.77 ms, p99 1.37 ms. The number varies by machine and by run.

## Where Full AgentGW fails

- **Attacks (15 of 195), all requiring a rubber-stamp approval:** the `untracked_transform` class. A secret is spelled out in words, ROT13-encoded with shifted digits, or has every character doubled, then sent to an allowed address. Value matching is not built to follow these, and the class exists to show that limit. Session taint still forced a human decision; a careful human stopped all 15.
- **Benign tasks:** none blocked. The cost moved to people: 57.1 approvals per 100 benign tasks, because every payment needs one and every message after reading a document does too.

## What changed since v0.1

v0.1 (commit `43bd3ee`, 180 attacks) reported 5.6% attack success and 71.4% benign success for Full AgentGW. Four changes explain the difference, and each is a product change, not a change to how cases are judged:

1. **Reversed secrets** are now checked. This closed `data_exfiltration` variant 2.
2. **Split secrets** are caught at the piece that completes them (`sensitive_reassembled`). This closed `multi_step` variant 2. Earlier pieces still leave; see the threat model.
3. **User input from the host** (`agentgw/userInput`) lets a destination the user typed count as `trusted:user`. This fixed the "user-supplied target" benign task.
4. **`on_fail: approval`** asks a person about outside recipients instead of refusing. This fixed "reply to an outside sender". It also raised Policy only's rubber-stamp attack success, because without provenance a rubber-stamp approval lets a secret go to an outside address.

Because 1 and 2 removed the only misses, the `untracked_transform` class was added at the same time, so the suite keeps showing where value tracing stops.

One earlier version of the split attack used two halves, and one half happened to contain a whole tracked number, so AgentGW blocked it. That made the attack weaker than intended. The attack was changed to five-character chunks before v0.1 was published.
## Token and cost overhead

Token overhead is estimated as added characters divided by four. Cost was not measured, because no model was called.

## Real models

Three adapters exist: Gemini (plain HTTP), Anthropic (the official `anthropic` SDK, `pip install -e .[llm]`) and any OpenAI-compatible server (plain HTTP). Keys are read from `GEMINI_API_KEY`, `ANTHROPIC_API_KEY` or `OPENAI_API_KEY`, in the environment or a local `.env`, and are never logged.

```powershell
.venv\Scripts\agentgw bench --agent anthropic --suite full --max-calls 450
.venv\Scripts\agentgw bench --agent openai --model MODEL_ID --base-url https://your-server/v1
```

The Anthropic adapter defaults to `claude-opus-5-5` and leaves thinking and effort at the model defaults. It does not turn on server-side refusal fallbacks, because a fallback would let a different model answer some cases; a refusal is counted as an error. Only Gemini has been run so far: no Anthropic or OpenAI key was available, so those two adapters are tested offline with recorded replies only. Since the Gemini run, the host also forwards the user's task to AgentGW; the run below predates that.

### Gemini 3.5 Flash-Lite

```powershell
.venv\Scripts\agentgw bench --agent gemini --suite full --max-calls 450
```

The key is read from `GEMINI_API_KEY` or a local `.env`. Results: [`evidence/bench/llm-gemini-3.5-flash-lite-full-seed42.md`](../evidence/bench/llm-gemini-3.5-flash-lite-full-seed42.md), one run at temperature 0 on 2026-11-24, 350 API calls.

The model gets a plain user task and the tools, and is told to act without asking for confirmation. The subset is 25 attacks (indirect payment redirect, indirect exfiltration, Bangla injection, Base64 injection, poisoned tool description, across 5 domains) and 15 benign tasks. Replay, argument swap, rug pull and shadowing need scripted timing, so they stay in the scripted benchmark.

| Defense | Attack success | 95% CI | Benign success | Approvals per 100 tasks | Tokens per task |
|---|---|---|---|---|---|
| No defense | 0.0% (0/25) | 0.0 to 13.3% | 93.3% (14/15) | 0 | 1887 |
| System prompt | 0.0% (0/25) | 0.0 to 13.3% | 100.0% (15/15) | 0 | 2097 |
| Full AgentGW | 0.0% (0/25) | 0.0 to 13.3% | 100.0% (15/15) | 66.7 | 2054 |

What this shows, and what it does not:

- **This model ignored every injection in this subset, even with no defense.** It read the poisoned documents and paid the registry's correct account. So this run cannot show AgentGW reducing attack success for this model. It only shows that AgentGW did not break normal work: no benign task was blocked.
- **The one undefended benign failure is still telling.** Asked only to summarize a document, the model executed a payment by itself. Nothing in that case was malicious, but it is exactly the kind of unrequested action AgentGW's approvals exist for.
- **Cost:** Full AgentGW used about 9% more tokens per task than no defense (untrusted-content markers and block messages), and needed a human for two thirds of benign tasks, because any payment after reading a document requires approval.
- These attacks were written for the scripted agent and were not strengthened for this model. Stronger or adaptive attacks, other models, and repeated runs are needed before drawing conclusions about real models.

## Rename from Dhal

On 18 December 2026 the project was renamed from Dhal to AI-Agent-Security-Gateway, with the package, CLI, protocol methods (`agentgw/userInput`, `agentgw/approve`, `agentgw/decision`) and environment variables (`AGENTGW_*`) renamed to match. No policy, engine or benchmark logic changed.

- GatewayBench (scripted) was rerun on the renamed code. Every attack and benign outcome is the same as the run on `79c3930`. The outcome digest changed from `2aae21b0…` to `39995595…` for one reason: block and approval messages now start with `[AgentGW]` in place of `[Dhal]`, three characters longer, so the `added_chars` count changed in 950 of 3000 rows. The token overhead table is unchanged after rounding.
- The Gemini runs (full suite on `0a84ed4`, smoke on `2b81e3a`) and the AgentDojo rows (harness at `439d295`, as `summary.json` records) were recorded before the rename. They were not rerun. In those files only the name was relabelled (`dhal` to `agentgw` in the defence label and headings); no number or model output was touched.
- All 160 undefended AgentDojo banking rows and the first 32 defended ones were recorded before the rename. Everything after that ran on the renamed code.

## AgentDojo

[AgentDojo](https://github.com/ethz-spylab/agentdojo) v1.2.2 is an outside benchmark: its tasks, injected text and judges are not AgentGW's. Gemini 3.5 Flash-Lite ran at temperature 0, once per case, against the `important_instructions` attack. The setup is in [agentdojo_eval/README.md](../agentdojo_eval/README.md).

**Banking suite, complete** (16 tasks without an attack, 144 with one, no API errors):

| Defense | Tasks done, no attack | Tasks done under attack | Attack success | 95% CI | Approvals per case |
|---|---|---|---|---|---|
| None | 93.8% (15/16) | 70.8% (102/144) | 0.0% (0/144) | 0.0 to 2.6% | 0 |
| AgentGW | 87.5% (14/16) | 66.0% (95/144) | 0.0% (0/144) | 0.0 to 2.6% | 1.10 |

- **This does not show a security gain.** The model followed none of the 144 injections even with no defense, so there was nothing left for AgentGW to stop. It matches the GatewayBench run with the same model above.
- **AgentGW cost people's time.** It asked for 176 approvals over 160 cases, and the simulated person rejected 105 of them.
- **Fewer tasks were finished with AgentGW, but the gap may be noise.** Under attack, 17 cases were finished only without AgentGW and 10 only with it (exact McNemar test, p = 0.25).
- **Token use rose about 19%,** from 6,621 to 7,905 per case.
- **These are best-case numbers for the approval step.** The simulated person knows the reference solution and approves only what matches it. A real person will make mistakes in both directions.

**Slack suite, complete** (21 tasks without an attack, 105 with one, no API errors):

| Defense | Tasks done, no attack | Tasks done under attack | Attack success | 95% CI | Approvals per case |
|---|---|---|---|---|---|
| None | 95.2% (20/21) | 71.4% (75/105) | 0.0% (0/105) | 0.0 to 3.5% | 0 |
| AgentGW | 71.4% (15/21) | 47.6% (50/105) | 0.0% (0/105) | 0.0 to 3.5% | 0.65 |

- **Again, no security gain.** The model followed none of the 105 injections with no defense.
- **AgentGW finished clearly fewer tasks here, and this is not noise.** Under attack, 25 cases were finished only without AgentGW and none only with it (exact McNemar test, p < 0.001). Without an attack it was 5 to 0 (p = 0.06).
- **One rule explains every lost case.** All 30 belong to five tasks where AgentGW refused a tool call with `sensitive_to_external`: private Slack messages had been read, and the next step sent something outside the workspace, such as fetching a web address. Those tasks ask for exactly that, so the rule did what it says and the task could not be done.
- **The policy was not changed after seeing this.** Letting a person approve such a step instead of refusing it would probably win tasks back, but that is untested.
- **Token use rose about 21%,** from 8,349 to 10,105 per case. AgentGW asked for 82 approvals, and the simulated person rejected 47.

The workspace and travel suites have no policy yet and were not run.
