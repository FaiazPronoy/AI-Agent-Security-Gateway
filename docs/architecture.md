# Architecture

## Components

| Path | Role |
|---|---|
| `agentgw/proxy/jsonrpc.py` | Strict JSON-RPC parsing with size and depth limits |
| `agentgw/proxy/downstream.py` | Connections to real servers over stdio or Streamable HTTP. Negotiates MCP 2026-07-28 or the earlier handshake per server |
| `agentgw/proxy/gateway.py` | Presents one MCP server to the client: namespacing, listing, routing, cancellation, timeouts |
| `agentgw/proxy/stdio.py`, `http.py` | Client-facing transports. HTTP identifies agents by bearer token |
| `agentgw/tokens.py` | Agent tokens for HTTP, stored as SHA-256 hashes and re-read on change, so a revoke is immediate |
| `agentgw/engine.py` | The enforcement pipeline. Implements the gateway's `Enforcer` interface |
| `agentgw/manifest` | Canonical hashing, Ed25519 signing, drift, collisions |
| `agentgw/policy` | YAML policy, constraints, limits, explanations |
| `agentgw/taint` | Normalization and per-session value provenance |
| `agentgw/approvals` | Action-bound signed grants |
| `agentgw/audit` | Hash chain and signed checkpoints |
| `agentgw/redaction` | Secret filtering of tool output |
| `agentgw/scanner` | Warning-only rules for tool descriptions |
| `agentgw/api`, `web/` | Operator API and dashboard |
| `agentgw/bench` | GatewayBench, with Gemini, Anthropic and OpenAI-compatible adapters for real-model runs |
| `demo/` | Mock tool servers and the finance demo |

The security core has no dependency on the transport. The gateway calls the enforcer, and the enforcer never sees JSON-RPC.

## A tool call, step by step

1. The transport parses the message and finds the session.
2. The gateway resolves `server.tool`. Tool lists refresh when older than 5 seconds or after a change notification.
3. `GatewayEngine.before_call`:
   - The policy file is re-read if it changed. An invalid edit keeps the last good policy.
   - A quarantined or unknown tool is denied.
   - The policy engine returns an outcome and reasons.
   - The provenance check traces protected arguments, sensitive data (also reversed, encoded, or completed by earlier messages through the same argument) and session exposure.
   - The strictest outcome wins.
   - An `approval` outcome looks for an unspent signed grant for the exact action hash. If none exists, it creates a pending request.
   - The decision is written to the audit log. If that fails and the tool is risky, the call is denied.
   - Rate and spend usage is recorded, and text allowed out through an external sink is remembered for the split-secret check.
4. The call is forwarded with protocol metadata shaped for that server's MCP generation.
5. `GatewayEngine.after_call` redacts secrets, records the output's values with their labels, marks untrusted text, and audits a keyed fingerprint of the result.

Progress notifications from a server go only to the session whose call carried that progress token. A token already in use by another session is dropped from the forwarded call rather than shared.

## User input from the host

`agentgw/userInput` is a JSON-RPC method that the client host, not the model, sends with the user's own words. When the policy sets `accept_user_input`, the engine audits a keyed fingerprint of the text and records the identifiers, amounts, accounts, addresses and paths in it as `trusted:user` for that session. A protected argument may then come from the user, for example a new destination they typed.

## Audit chain

Each event hashes the previous one. The first event, every multiple of the interval, and the head at shutdown get an Ed25519 checkpoint, and the interval itself is part of the signed payload. `verify` reports the first event that fails: a broken link, an edited event, a missing or forged checkpoint, or truncation before a checkpoint. `agentgw audit anchor` prints a signed copy of the head to keep elsewhere, which closes the gap after the last checkpoint.

## State

One SQLite file holds audit events, checkpoints, approvals and usage counters (WAL mode, D-005, D-009). Keys live in `state/keys` with owner-only file permissions. Provenance is in memory per session scope.

## Session scopes

- **stdio:** one process connection is one scope.
- **HTTP:** one authenticated agent is one scope, because MCP 2026-07-28 has no session ID (D-003).

## Fail-closed points

| Failure | Result |
|---|---|
| No valid signed manifest | Every tool quarantined |
| Policy file missing or invalid | AgentGW does not start |
| Exception in any security layer | Call denied with `engine_error` |
| Audit write fails | Risky tools denied, low-impact tools continue |
| Provenance store full | High-impact tools denied |
| Policy edit invalid | Last good policy stays, `policy_rejected` audited |
| User input cannot be audited | It is not accepted |
| Unpaired surrogate in a message | Parse error before any check |
| Server crash or timeout | JSON-RPC error. The server restarts on the next call |
| Server-initiated sampling, elicitation or roots | Refused (D-010) |

## Performance

Measured added latency for a normal allowed call with a file-backed audit log: p50 0.42 ms, p95 0.77 ms, p99 1.37 ms ([evidence](../evidence/bench/full-seed42.md)). Most of it is the SQLite commit.
