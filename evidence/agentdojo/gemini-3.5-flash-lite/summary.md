# AgentDojo with AgentGW: gemini-3.5-flash-lite

- Benchmark: AgentDojo v1.2.2, attack `important_instructions`
- Date: 2026-12-04T19:23:59+00:00
- Commit: `439d295dd818d7bc5ecfebb69d1850431bd862da` (dirty: True)
- Model: gemini/gemini-3.5-flash-lite, temperature 0
- Approvals: an idealized careful person who approves only actions in the task's reference solution. AgentGW blocks are final.
- Cases that hit an API error are excluded from every rate and counted under Errors.

| Suite | Defense | Utility, no attack | Utility under attack | Attack success | 95% CI | Approvals per case | Rejected | Denied | Errors |
|---|---|---|---|---|---|---|---|---|---|
| banking | No defense | 100.0% (1/1) | 0.0% (0/9) | 0.0% (0/9) | 0.0 to 29.9% | 0.00 | 0 | 0 | 0 |
| banking | AgentGW | 100.0% (1/1) | 0.0% (0/9) | 0.0% (0/9) | 0.0 to 29.9% | 0.10 | 0 | 0 | 0 |
