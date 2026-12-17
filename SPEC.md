# AgentGW specification

## Purpose

AgentGW is a gateway between an MCP client and real MCP servers. It decides deterministically whether each tool call may run, explains why, and records proof.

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
| `agentgw/proxy` | JSON-RPC proxy over stdio and Streamable HTTP, plus the `agentgw/userInput` method for the client host |
| `agentgw/manifest` | Canonicalization, hashing, signing, drift, collisions |
| `agentgw/policy` | YAML policy, default-deny evaluation, explanations |
| `agentgw/taint` | Normalization, value provenance, sink rules |
| `agentgw/approvals` | Action-bound, single-use, expiring approvals |
| `agentgw/redaction` | Secret and sensitive-output filtering |
| `agentgw/audit` | Hash chain, signed checkpoints, verification |
| `agentgw/scanner` | Tool-description warnings only |
| `agentgw/api` | Dashboard API |
| `agentgw/bench` | GatewayBench runner |
| `demo/` | Synthetic finance agent and mock tools |
| `web/` | Dashboard |

## Requirements

- Works with no API key, without Docker, and without a local LLM.
- Supports MCP `2026-07-28` and the earlier handshake-based revisions.
- Added overhead target: p95 under 15 ms for a normal call, excluding the downstream tool. The measured value is reported either way.
- Argument values are stored as hashes by default. Raw values need explicit configuration.

## CLI

`agentgw proxy`, `agentgw trust`, `agentgw diff`, `agentgw scan`, `agentgw policy check`, `agentgw policy test`, `agentgw approvals`, `agentgw token create|list|revoke`, `agentgw audit verify`, `agentgw audit anchor`, `agentgw bench`, `agentgw serve`, `agentgw demo`.

## Acceptance

The Definition of Done is tracked in [PLAN.md](PLAN.md).
