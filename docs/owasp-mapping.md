# OWASP mapping

Sources and versions: [research.md](research.md). "Partial" means AgentGW reduces the risk only for actions through tools it proxies.

## OWASP Top 10 for Agentic Applications (2026)

| Risk | AgentGW control | Coverage |
|---|---|---|
| ASI01 Agent Goal Hijack | Enforcement outside the model, provenance, session taint, approvals | Partial: a hijacked goal still produces text and low-impact calls |
| ASI02 Tool Misuse and Exploitation | Default-deny policy, argument constraints, limits | Strong for proxied tools |
| ASI03 Identity and Privilege Abuse | Operator-set agent identity, per-agent rules, agent cannot approve | Partial: no delegated identity or OAuth scopes |
| ASI04 Agentic Supply Chain Vulnerabilities | Signed manifests, quarantine, collision detection, scanner | Partial: server code is not verified |
| ASI05 Unexpected Code Execution | Default deny and path allowlists for exec-like tools | Partial: no sandbox |
| ASI06 Memory & Context Poisoning | Untrusted labels and marking on output, resources and prompts | Partial: no memory store integration |
| ASI07 Insecure Inter-Agent Communication | Not addressed | None |
| ASI08 Cascading Failures | Fail closed, timeouts, rate and spend limits | Partial |
| ASI09 Human-Agent Trust Exploitation | Approvals show exact arguments and provenance, bound to a hash | Partial: a tired human can still approve |
| ASI10 Rogue Agents | Audit trail, limits, deny rules | Partial: no behavioural detection |

## OWASP MCP Top 10 (beta)

| Risk | AgentGW control |
|---|---|
| MCP01 Token Mismanagement & Secret Exposure | Output redaction, keyed argument fingerprints, keys never logged |
| MCP02 Privilege Escalation via Scope Creep | Default deny per agent and tool, quarantine of new tools |
| MCP03 Tool Poisoning | Manifest pinning, scanner warnings, sensitive-sink rules |
| MCP04 Software Supply Chain Attacks & Dependency Tampering | Manifest pinning and drift diff |
| MCP05 Command Injection & Execution | Argument patterns and path allowlists. AgentGW does not sandbox |
| MCP06 Prompt Injection via Contextual Payloads | Provenance and session taint |
| MCP07 Insufficient Authentication & Authorization | Bearer tokens on HTTP, Origin and Host checks, operator token for approvals |
| MCP08 Lack of Audit and Telemetry | Hash-chained, signed audit log |
| MCP09 Shadow MCP Servers | Only configured servers are reachable, and new tools are quarantined |
| MCP10 Context Injection & Over-Sharing | Redaction, untrusted marking, sensitive-to-external denial |
