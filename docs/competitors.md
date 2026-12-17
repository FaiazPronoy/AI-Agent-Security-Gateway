# Competitors and prior art

Checked 2026-11-24 by reading each project's public README. "Not documented" means the README does not describe the feature. It does not prove the product lacks it. Commercial products and other open-source gateways were not reviewed, so **this document does not claim any AgentGW feature is unique**.

| Project | Licence | What it does well | Pinning | Signed manifests | Argument policy | Taint | Bound approval | Tamper-evident log | Attack/utility benchmark |
|---|---|---|---|---|---|---|---|---|---|
| [Snyk agent-scan](https://github.com/invariantlabs-ai/mcp-scan) (formerly mcp-scan) | Apache-2.0 | Scans agent components for poisoning and toxic flows | Not documented | No | No | Detects risky flows, no runtime tracking | No | No | No |
| [Lasso MCP Gateway](https://github.com/lasso-security/mcp-gateway) | MIT | Plugin proxy, secret and PII masking, reputation scan | No | No | Natural-language custom policy through a plugin | No | No | Logs only | No |
| [Docker MCP Gateway](https://github.com/docker/mcp-gateway) | MIT | Container isolation, secrets, OAuth, per-tool allowlists | No | No | Tool level only | No | No | Logging and tracing | No |
| [IBM ContextForge](https://github.com/IBM/mcp-context-forge) | Apache-2.0 | Federation, registry, governance, admin UI | Not documented | No | No | Not documented | Not documented | Audit headers | Not documented |
| [Microsoft MCP Gateway](https://github.com/microsoft/mcp-gateway) | MIT | Kubernetes routing, Entra ID access control | Not documented | Not documented | Resource level | Not documented | Not documented | Telemetry | Not documented |

Research systems: [CaMeL](https://arxiv.org/abs/2503.18813) has stronger data-flow guarantees than AgentGW, but it replaces the agent's execution model.

## What AgentGW does differently

AgentGW combines these controls in one local gateway that needs no agent changes:

1. Deterministic enforcement outside the model.
2. Value-level provenance across tool calls, checked at sink arguments.
3. Ed25519-signed tool manifests with quarantine on drift.
4. Approvals bound to a hash of the exact tool and arguments.
5. A hash-chained audit log with signed checkpoints.
6. A reproducible benchmark that reports attack success and benign utility together.

## Where others are stronger

- Docker isolates servers in containers. AgentGW does not sandbox tools.
- ContextForge and Microsoft's gateway target multi-tenant and enterprise deployment. AgentGW is a single-node gateway.
- Lasso and Snyk offer broader content detection. AgentGW's scanner is a small rule-based warning layer.
- CaMeL can give guarantees that value matching cannot.
