# Security

## Scope

AgentGW is a portfolio project, not a supported product. It has not been independently audited. Read [docs/threat-model.md](docs/threat-model.md) for what it does and does not protect against.

## Reporting a problem

Please report vulnerabilities privately to the repository owner, not in a public issue. A contact address will be added before any public release. Include the affected version or commit, steps to reproduce, and the impact you observed.

## Safe defaults

- The dashboard and HTTP proxy bind to loopback and reject foreign `Host` and `Origin` headers.
- Every dashboard API route except `/api/health` needs the operator token.
- The HTTP proxy identifies agents by bearer token, stores only token hashes, and refuses to listen beyond loopback without tokens.
- User input from the host (`agentgw/userInput`) is off unless the policy turns it on.
- Keys and tokens are created with owner-only permissions under the state directory, which is ignored by git.
- Argument values are logged as keyed fingerprints unless `audit.raw_arguments` is turned on.

## Test data

All attacks in this repository run against local mock tools and synthetic data. Attack destinations use reserved names such as `.invalid`. Do not point the benchmark or demo at real services.
