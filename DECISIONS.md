# Decisions

## D-001 Owner approvals (2026-11-24)

Approved: PyPI and npm packages. Not approved: Playwright Chromium download, AgentDojo, a Python 3.12 or ffmpeg download. Real-LLM runs are skipped for now.
Effects: browser QA uses browsers already installed on this machine. AgentDojo is not evaluated. The demo uses a recording method that does not need ffmpeg. Python 3.12 was already installed.

## D-002 Proxy works at the JSON-RPC layer

The SDK's high-level session API would terminate and re-create the protocol, hiding fields and tying AgentGW to one revision. MCP 2026-07-28 removed the handshake and sessions, so AgentGW must carry both generations. AgentGW forwards JSON-RPC messages, preserves unknown fields, and intercepts only the methods it must enforce. The official SDK is used as the real client and server in conformance tests.

## D-003 Session identity without protocol sessions

MCP 2026-07-28 has no session ID. AgentGW scopes taint to the process connection on stdio. On HTTP, taint is scoped to the authenticated agent, because any per-connection or client-chosen ID would let a client shed taint by reconnecting. The cost is that parallel HTTP conversations of one agent share taint, which can add approvals.

## D-004 Strictest decision wins

Policy, taint and manifest results combine as `deny` > `approval` > `allow`. No layer can relax another.

## D-005 SQLite for audit and approvals

SQLite needs no server and gives durable transactions on this low-memory machine. WAL mode is used for concurrent reads.

## D-006 Licence

Apache License 2.0, chosen on 2026-12-05 after the owner asked for MIT or something stronger. It is as permissive as MIT and adds an explicit patent grant and a patent retaliation clause, which matters for a security tool. Every dependency is under a permissive licence compatible with it (docs/licenses.md).

## D-007 Runtime does not import the MCP SDK

Importing the SDK took 15 to 24 seconds on this machine. The gateway speaks JSON-RPC directly, and the SDK is used as the independent client and server in conformance tests.

## D-008 A trusted match beats an untrusted repeat

Real invoices repeat the correct account, so rejecting any value seen in a document would block normal payments. A protected value passes if a permitted source returned it. `same_record_as` then binds it to the right supplier, and session taint still requires approval.

## D-009 SQLite WAL with synchronous=NORMAL

This survives a process crash without an fsync per event, which keeps call latency low. A power loss can lose the newest events. Signed checkpoints bound what can be silently lost.

## D-010 Server-initiated requests are refused

Sampling, elicitation and roots requests from a downstream server would let a tool drive the model or read client state. AgentGW answers them with method-not-found. Subscriptions are also not forwarded in v1.

## D-011 Audit fingerprints are keyed

Arguments are stored as HMAC-SHA-256 values. A plain hash of a low-entropy value, such as an amount, could be reversed by guessing.

## D-012 User input comes from the host, off by default (2026-12-02)

A value the user typed had no trusted source, so AgentGW blocked it. AgentGW now accepts `agentgw/userInput` from the client host. A model cannot send it, because it can only ask the host for tool calls. It is off by default, because a host that pastes untrusted text into it would turn that text into trusted input.

## D-013 Soft constraints ask a person (2026-12-02)

`on_fail: approval` turns a failed value check into an approval instead of a denial. It is meant for allowlists that have real exceptions, such as replying to an outside partner. It never softens another rule, and provenance rules stay hard.

## D-014 Split secrets are joined per argument (2026-12-02)

Text allowed out through an external sink is kept per argument path, up to 16 KiB each. A piece that completes a sensitive value with earlier text is blocked. Joining across arguments would block normal mail, where a subject and body sit side by side. Earlier pieces have already left, which the threat model states.

## D-015 The audit signs its first event and its interval (2026-12-02)

Without that, someone could delete later checkpoints and rewrite the events after the last one kept. A reader such as the dashboard adopts the interval signed into the newest checkpoint, so it never disagrees with the proxy. Logs from v0.1, which have no signed interval, still verify as before.

## D-016 Benchmark keeps a class AgentGW is known to miss (2026-12-02)

When reversed and split secrets were fixed, Full AgentGW reached 0% attack success on the scripted suite. A perfect score on a suite its author wrote proves little, so `untracked_transform` was added at the same time. It is reported, not hidden.

## D-017 Anthropic adapter uses the official SDK, without refusal fallbacks (2026-12-02)

The Anthropic adapter uses the `anthropic` package (MIT), installed only with the `llm` extra. Server-side refusal fallbacks are not enabled, because a fallback would let another model answer some cases and the result file names one model. A refusal is counted as an error. The OpenAI-compatible adapter uses plain HTTP, so it works with any server that copies that format.

## D-018 Console type and colour (2026-12-02)

IBM Plex and a warm cream page are used by another of the owner's projects and read as generated. The console now uses Atkinson Hyperlegible Next and Mono (OFL), chosen because they keep 0 and O, 1 and l apart, which matters when comparing account numbers. The page is a cool grey; status colours are unchanged.

## D-019 AgentDojo runs beside AgentGW, not inside it (2026-12-05)

The owner approved downloading AgentDojo 0.1.35 (MIT) on 2026-12-05. It lives in its own environment, `.venv-agentdojo`, because it brings about 70 packages, and AgentGW's runtime needs none of them. AgentGW replaces only AgentDojo's tool executor, so AgentDojo's prompts, attack and judges stay as published. AgentDojo has no human, so approvals go to an idealized person who approves only calls in the task's reference solution; this is stated as a best case wherever the numbers appear. Only the banking and slack suites have policies; workspace and travel were not run.
