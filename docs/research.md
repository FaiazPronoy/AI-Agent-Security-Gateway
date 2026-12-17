# Research record

Checked on 2026-11-24. Facts below come from the linked page on that date. Where a fact comes from a secondary source, it says so.

## MCP specification

- Current revision: **2026-07-28**. The [versioning page](https://modelcontextprotocol.io/specification/versioning) names it as current. The [release blog](https://blog.modelcontextprotocol.io/tags/release/) announces it.
- Previous revision: [2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25/changelog).
- Changes from the [2026-07-28 changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog) that shape a proxy:
  - The `initialize` handshake is removed. Each request carries its protocol version and client capabilities in `_meta`.
  - Protocol sessions and `Mcp-Session-Id` are removed. List results no longer vary per connection.
  - `server/discover` is new and required for servers.
  - Tool results carry `resultType` (`complete` or `input_required`). Multi-round requests replace server-initiated sampling, elicitation and roots.
  - List and read results must include `ttlMs` and `cacheScope`.
  - Streamable HTTP POST requires `Mcp-Method` and `Mcp-Name` headers. The GET stream and SSE resumability are removed.
  - `subscriptions/listen` replaces the older subscription methods.
  - Error codes changed: unsupported version `-32022`, header mismatch `-32020`, missing client capability `-32021`.
  - `inputSchema` and `outputSchema` may use any JSON Schema 2020-12 keyword.

**Consequence for AgentGW:** the proxy must serve both protocol generations. It works on JSON-RPC messages and must not depend on a handshake having happened. See D-002.

## Official Python SDK

- Package `mcp`, version **2.3.0** on PyPI, installed in this project.
- Its `LATEST_PROTOCOL_VERSION` is `2026-07-28`. Its `DEFAULT_NEGOTIATED_VERSION` is `2025-03-26`.

## OWASP

- [OWASP Top 10 for Agentic Applications for 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/), published 2025-12-09. Names below were extracted from the official PDF:
  ASI01 Agent Goal Hijack, ASI02 Tool Misuse and Exploitation, ASI03 Identity and Privilege Abuse, ASI04 Agentic Supply Chain Vulnerabilities, ASI05 Unexpected Code Execution, ASI06 Memory & Context Poisoning, ASI07 Insecure Inter-Agent Communication, ASI08 Cascading Failures, ASI09 Human-Agent Trust Exploitation, ASI10 Rogue Agents.
- [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/), beta and a living document:
  MCP01 Token Mismanagement & Secret Exposure, MCP02 Privilege Escalation via Scope Creep, MCP03 Tool Poisoning, MCP04 Software Supply Chain Attacks & Dependency Tampering, MCP05 Command Injection & Execution, MCP06 Prompt Injection via Contextual Payloads, MCP07 Insufficient Authentication & Authorization, MCP08 Lack of Audit and Telemetry, MCP09 Shadow MCP Servers, MCP10 Context Injection & Over-Sharing.

## Attack and defense research

- **AgentDojo** ([paper](https://arxiv.org/abs/2406.13352), [code](https://github.com/ethz-spylab/agentdojo), MIT). 97 tasks and 629 security test cases.
- **MCPTox** ([paper](https://arxiv.org/abs/2508.14925), AAAI 2026). 45 live MCP servers, 353 tools, 1312 malicious test cases in 11 risk categories, across 20 agents. Highest reported attack success was 72.8% (o1-mini). It also reports that payloads reused from indirect-injection benchmarks reach almost 0% when placed in tool descriptions, so AgentGW's tool-poisoning scenarios are written for that channel.
- **CaMeL** ([paper](https://arxiv.org/abs/2503.18813), [code](https://github.com/google-research/camel-prompt-injection), Apache-2.0). Extracts control and data flow from the trusted query, then enforces capabilities at tool calls. Reports 77% of AgentDojo tasks solved with provable security, against 84% undefended. Its README calls the code a research artifact.

**How AgentGW relates to CaMeL:** CaMeL rewrites how the agent runs, which gives stronger guarantees. AgentGW sits outside an unmodified agent, so it must infer flows by matching values. That is weaker, and the gap is documented in [threat-model.md](threat-model.md).

## Not done

- AgentDojo was not run. The owner did not approve that download on 2026-11-24, and a meaningful run also needs a real LLM key.
- No real-LLM benchmark has been run. No API key is configured, and the owner chose to skip it for now.
