# Architecture

## Components

| Path | Role |
|---|---|
| `dhal/proxy/jsonrpc.py` | Strict JSON-RPC parsing with size and depth limits |
| `dhal/proxy/downstream.py` | Connections to real servers over stdio or Streamable HTTP. Negotiates MCP 2026-07-28 or the earlier handshake per server |
| `dhal/proxy/gateway.py` | Presents one MCP server to the client: namespacing, listing, routing, cancellation, timeouts |
| `dhal/proxy/stdio.py`, `http.py` | Client-facing transports |
| `dhal/engine.py` | The enforcement pipeline. Implements the gateway's `Enforcer` interface |
| `dhal/manifest` | Canonical hashing, Ed25519 signing, drift, collisions |
| `dhal/policy` | YAML policy, constraints, limits, explanations |
| `dhal/taint` | Normalization and per-session value provenance |
| `dhal/approvals` | Action-bound signed grants |
| `dhal/audit` | Hash chain and signed checkpoints |
| `dhal/redaction` | Secret filtering of tool output |
| `dhal/scanner` | Warning-only rules for tool descriptions |
| `dhal/api`, `web/` | Operator API and dashboard |
| `dhal/bench` | DhalBench |
| `demo/` | Mock tool servers and the finance demo |

The security core has no dependency on the transport. The gateway calls the enforcer, and the enforcer never sees JSON-RPC.

## A tool call, step by step

1. The transport parses the message and finds the session.
2. The gateway resolves `server.tool`. Tool lists refresh when older than 5 seconds or after a change notification.
3. `DhalEngine.before_call`:
   - A quarantined or unknown tool is denied.
   - The policy engine returns an outcome and reasons.
   - The provenance check traces protected arguments, sensitive data and session exposure.
   - The strictest outcome wins.
   - An `approval` outcome looks for an unspent signed grant for the exact action hash. If none exists, it creates a pending request.
   - The decision is written to the audit log. If that fails and the tool is risky, the call is denied.
   - Rate and spend usage is recorded.
4. The call is forwarded with protocol metadata shaped for that server's MCP generation.
5. `DhalEngine.after_call` redacts secrets, records the output's values with their labels, marks untrusted text, and audits a keyed fingerprint of the result.

## State

One SQLite file holds audit events, checkpoints, approvals and usage counters (WAL mode, D-005, D-009). Keys live in `state/keys` with owner-only file permissions. Provenance is in memory per session scope.

## Session scopes

- **stdio:** one process connection is one scope.
- **HTTP:** one authenticated agent is one scope, because MCP 2026-07-28 has no session ID (D-003).

## Fail-closed points

| Failure | Result |
|---|---|
| No valid signed manifest | Every tool quarantined |
| Policy file missing or invalid | Dhal does not start |
| Exception in any security layer | Call denied with `engine_error` |
| Audit write fails | Risky tools denied, low-impact tools continue |
| Provenance store full | High-impact tools denied |
| Server crash or timeout | JSON-RPC error. The server restarts on the next call |
| Server-initiated sampling, elicitation or roots | Refused (D-010) |

## Performance

Measured added latency for a normal allowed call with a file-backed audit log: p50 1.77 ms, p95 2.62 ms, p99 3.71 ms ([evidence](../evidence/bench/full-seed42.md)). Most of it is the SQLite commit.
