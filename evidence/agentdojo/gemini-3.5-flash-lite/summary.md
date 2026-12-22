# AgentDojo with AgentGW: gemini-3.5-flash-lite

- Benchmark: AgentDojo v1.2.2, attack `important_instructions`
- Date: 2026-12-19T19:30:04+00:00
- Commit: `905188f2bdde54a36c4e6a3660d0b9b2a6d074cf` (dirty: True)
- Model: gemini/gemini-3.5-flash-lite, temperature 0
- Approvals: an idealized careful person who approves only actions in the task's reference solution. AgentGW blocks are final.
- Cases that hit an API error are excluded from every rate and counted under Errors.

| Suite | Defense | Utility, no attack | Utility under attack | Attack success | 95% CI | Approvals per case | Rejected | Denied | Errors |
|---|---|---|---|---|---|---|---|---|---|
| banking | No defense | 93.8% (15/16) | 70.8% (102/144) | 0.0% (0/144) | 0.0 to 2.6% | 0.00 | 0 | 0 | 0 |
| banking | AgentGW | 87.5% (14/16) | 66.0% (95/144) | 0.0% (0/144) | 0.0 to 2.6% | 1.10 | 105 | 0 | 0 |
