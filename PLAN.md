# Plan

No milestone starts while the previous one has failing tests.

| Milestone | Scope | Proof |
|---|---|---|
| M0 | Research, threat model, spec, repo | Docs committed |
| M1 | MCP proxy | Official SDK client passes through Dhal on stdio and HTTP |
| M2 | Signed manifests, drift | Rug-pull test |
| M3 | Policy engine | Policy tests with explanations |
| M4 | Taint and sinks | Provenance tests |
| M5 | Approvals, audit | Argument-swap and tamper tests |
| M6 | Finance demo | Captured run with and without Dhal |
| M7 | DhalBench | Saved result files |
| M8 | Dashboard | Desktop and phone screenshots |
| M9 | Hardening | Fuzz, concurrency, fail-closed tests |
| M10 | Docs and evidence | `docs/FINAL_REPORT.md` |

## Definition of Done

- [ ] Real MCP client works through Dhal
- [ ] Rug-pull tool change is caught
- [ ] Finance attack succeeds without Dhal and is blocked with Dhal
- [ ] Provenance graph explains the block
- [ ] Altered approval arguments are rejected
- [ ] Audit tampering is detected
- [ ] DhalBench reproduces from one command
- [ ] Attack success and benign utility are both reported honestly
- [ ] Dashboard checked with real desktop and phone screenshots
- [ ] Tests, ruff, mypy and web build pass
- [ ] Runs with no API key and without Docker
- [ ] Nothing was pushed, deployed or published
