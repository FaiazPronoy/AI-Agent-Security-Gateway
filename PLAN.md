# Plan

No milestone started while the previous one had failing tests.

| Milestone | Scope | Status | Proof |
|---|---|---|---|
| M0 | Research, threat model, spec, repo | Done | `docs/research.md`, `docs/threat-model.md`, `SPEC.md` |
| M1 | MCP proxy | Done | `tests/test_m1_proxy.py`, `evidence/m1-sdk-conformance.txt` |
| M2 | Signed manifests, drift | Done | `tests/test_m2_manifest.py` |
| M3 | Policy engine | Done | `tests/test_m3_policy.py` |
| M4 | Taint and sinks | Done | `tests/test_m4_taint.py`, `tests/test_m5_enforcement.py` |
| M5 | Approvals, audit | Done | `tests/test_m5_enforcement.py` |
| M6 | Finance demo | Done | `evidence/demo-run.txt` |
| M7 | GatewayBench | Done, scripted agent only | `evidence/bench/full-seed42.md` |
| M8 | Dashboard | Done | `evidence/screenshots/` |
| M9 | Hardening | Done | `tests/test_m9_hardening.py` |
| M10 | Docs and evidence | Done | `docs/FINAL_REPORT.md` |
| M11 | Review fixes: protocol, policy, audit | Done | `tests/test_m11_review.py` |
| M12 | User input, egress, tokens, reload, adapters | Done | `tests/test_m12_features.py`, `tests/test_providers.py` |

## Definition of Done

- [x] Real MCP client works through AgentGW
- [x] Rug-pull tool change is caught
- [x] Finance attack succeeds without AgentGW and is blocked with AgentGW
- [x] Provenance graph explains the block
- [x] Altered approval arguments are rejected
- [x] Audit tampering is detected
- [x] GatewayBench reproduces from one command
- [x] Attack success and benign utility are both reported honestly
- [x] Dashboard checked with real desktop and phone screenshots
- [x] Tests, ruff, mypy and web build pass
- [x] Runs with no API key and without Docker
- [x] Nothing was pushed, deployed or published

## Not done

- Anthropic and OpenAI-compatible adapters are built and tested offline, but not run against a real model (no key). Gemini was run on a 40-case subset with v0.1 code.
- AgentDojo evaluation (download not approved, and needs a real LLM).
- Demo video with narration. A GIF made from real screenshots is included instead.
