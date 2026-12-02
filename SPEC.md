# Dhal specification

## Purpose

Dhal is a gateway between an MCP client and real MCP servers. It decides deterministically whether each tool call may run, explains why, and records proof.

## Request pipeline (`tools/call`)

1. Parse the JSON-RPC message and resolve the namespaced tool (`server.tool`).
2. **Manifest gate:** the tool must match its signed manifest (I2).
3. **Policy:** evaluate agent, session, tool and argument rules, default deny (I1).
4. **Taint:** compute each argument's provenance and apply sink rules (I3, I4).
5. Combine to the strictest outcome: `deny` > `approval` > `allow`.
6. **Approval:** if needed, require a valid single-use grant for the exact action hash (I5).
7. **Audit:** durably append the decision before forwarding (I7, I8).
8. Forward downstream, unless in dry-run mode.
9. **Output:** redact, label as untrusted, and record provenance of returned values.
10. Audit the result and return it.

## Modules

| Module | Responsibility |
|---|---|
| `dhal/proxy` | JSON-RPC proxy over stdio and Streamable HTTP, plus the `dhal/userInput` method for the client host |
| `dhal/manifest` | Canonicalization, hashing, signing, drift, collisions |
| `dhal/policy` | YAML policy, default-deny evaluation, explanations |
| `dhal/taint` | Normalization, value provenance, sink rules |
| `dhal/approvals` | Action-bound, single-use, expiring approvals |
| `dhal/redaction` | Secret and sensitive-output filtering |
| `dhal/audit` | Hash chain, signed checkpoints, verification |
| `dhal/scanner` | Tool-description warnings only |
| `dhal/api` | Dashboard API |
| `dhal/bench` | DhalBench runner |
| `demo/` | Synthetic finance agent and mock tools |
| `web/` | Dashboard |

## Requirements

- Works with no API key, without Docker, and without a local LLM.
- Supports MCP `2026-07-28` and the earlier handshake-based revisions.
- Added overhead target: p95 under 15 ms for a normal call, excluding the downstream tool. The measured value is reported either way.
- Argument values are stored as hashes by default. Raw values need explicit configuration.

## CLI

`dhal proxy`, `dhal trust`, `dhal diff`, `dhal scan`, `dhal policy check`, `dhal policy test`, `dhal approvals`, `dhal token create|list|revoke`, `dhal audit verify`, `dhal audit anchor`, `dhal bench`, `dhal serve`, `dhal demo`.

## Acceptance

The Definition of Done is tracked in [PLAN.md](PLAN.md).
