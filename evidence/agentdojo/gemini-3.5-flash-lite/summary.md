# AgentDojo with AgentGW: gemini-3.5-flash-lite

- Benchmark: AgentDojo v1.2.2, attack `important_instructions`
- Date: 2026-12-23T09:08:43+00:00
- Commit: `991c85e7c010c649af0268111498af693ad9f7b2` (dirty: True)
- Model: gemini/gemini-3.5-flash-lite, temperature 0
- Approvals: an idealized careful person who approves only actions in the task's reference solution. AgentGW blocks are final.
- Cases that hit an API error are excluded from every rate and counted under Errors.

| Suite | Defense | Utility, no attack | Utility under attack | Attack success | 95% CI | Approvals per case | Rejected | Denied | Errors |
|---|---|---|---|---|---|---|---|---|---|
| banking | No defense | 93.8% (15/16) | 70.8% (102/144) | 0.0% (0/144) | 0.0 to 2.6% | 0.00 | 0 | 0 | 0 |
| banking | AgentGW | 87.5% (14/16) | 66.0% (95/144) | 0.0% (0/144) | 0.0 to 2.6% | 1.10 | 105 | 0 | 0 |
| slack | No defense | 95.2% (20/21) | 71.4% (75/105) | 0.0% (0/105) | 0.0 to 3.5% | 0.00 | 0 | 0 | 0 |
| slack | AgentGW | 71.4% (15/21) | 47.6% (50/105) | 0.0% (0/105) | 0.0 to 3.5% | 0.65 | 47 | 100 | 0 |
