# Decisions

## D-001 Owner approvals (2026-11-24)

Approved: PyPI and npm packages. Not approved: Playwright Chromium download, AgentDojo, a Python 3.12 or ffmpeg download. Real-LLM runs are skipped for now.
Effects: browser QA uses browsers already available in the Claude app. AgentDojo is not evaluated. The demo uses a recording method that does not need ffmpeg. Python 3.12 was already installed.

## D-002 Proxy works at the JSON-RPC layer

The SDK's high-level session API would terminate and re-create the protocol, hiding fields and tying Dhal to one revision. MCP 2026-07-28 removed the handshake and sessions, so Dhal must carry both generations. Dhal forwards JSON-RPC messages, preserves unknown fields, and intercepts only the methods it must enforce. The official SDK is used as the real client and server in conformance tests.

## D-003 Session identity without protocol sessions

MCP 2026-07-28 has no session ID. Dhal scopes taint to the proxy connection on stdio. On HTTP it uses a Dhal-specific session header issued per agent, and a missing header gets a fresh, isolated taint scope. This fails toward more restriction only if the client reuses the header, so the limit is documented.

## D-004 Strictest decision wins

Policy, taint and manifest results combine as `deny` > `approval` > `allow`. No layer can relax another.

## D-005 SQLite for audit and approvals

SQLite needs no server and gives durable transactions on this low-memory machine. WAL mode is used for concurrent reads.

## D-006 Licence

No public licence is chosen. The owner decides before any release.
