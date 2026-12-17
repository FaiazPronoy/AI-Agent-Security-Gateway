# Threat model

## Core assumption

The model can be fully compromised. Any text it reads may control what it asks for next. AgentGW's guarantees must therefore hold for **any** sequence of tool calls the model emits.

## Assets

- Money and records changed by high-impact tools.
- Sensitive data returned by tools.
- Integrity of tool definitions.
- Approval decisions.
- The audit history.
- AgentGW's signing keys and policy files.

## Trust boundaries

```
Untrusted content -> Tool output -> [AGENTGW] -> Model / agent (untrusted)
Model / agent     -> Tool call   -> [AGENTGW] -> Downstream MCP server (partly trusted)
Human approver    -> Dashboard / CLI -> [AGENTGW]  (trusted, authenticated separately from the agent)
Client host       -> agentgw/userInput  -> [AGENTGW]  (trusted only when the policy says so; the model cannot send it)
Operator          -> Policy, keys, trust decisions (trusted)
```

## Attacker capabilities (in scope)

The attacker can:

- Put instructions in documents, emails, tickets, or any tool output.
- Control the model's tool choice and arguments as a result.
- Change a downstream tool's name, description, schema or annotations after it was trusted.
- Register a server whose tools collide with or shadow another server's tools.
- Replay an old approval, or change arguments after approval.
- Encode values with whitespace, case, separators, Bangla digits, or common encodings.
- Try to move sensitive data through tools that are individually allowed.
- Edit audit log rows on disk, without holding the signing key.

## Out of scope

- Compromise of the host, the AgentGW process, the operator account, or the signing key.
- A malicious downstream server that lies about what it did. AgentGW controls calls, not server internals.
- Sandboxing the side effects of an allowed tool.
- Harmful text answers that involve no tool call.
- A human approver who knowingly approves a harmful action.
- Denial of service against the host.
- Covert channels, such as encoding a secret in the timing or number of calls.

## Security invariants

- **I1 Default deny.** A tool call with no matching allow rule does not run.
- **I2 Pinned tools.** A tool whose canonical hash differs from its signed manifest is not listed or callable until a human re-trusts it.
- **I3 Protected provenance.** A protected argument runs only if its value is traced to a permitted source. Unknown provenance counts as unsafe.
- **I4 Session taint.** After a session reads untrusted content, high-impact tools need approval or are denied, even when no value match exists.
- **I5 Bound approval.** An approval authorizes one execution of one exact tool and argument hash before expiry.
- **I6 Agent is not approver.** The agent's MCP channel exposes no approval operation.
- **I7 Audit before effect.** A risky call is forwarded only after its decision is durably recorded.
- **I8 Fail closed.** If policy or audit is unavailable, risky tools do not run.
- **I9 Tamper evidence.** Any edit, deletion or reorder of audit events is detected, up to the limits below.

## Known limits

- **Paraphrase and derived values.** Value matching cannot follow data the model rewrites, summarizes, translates or computes from. I4 is the backstop for high-impact tools only. A low-impact tool can still receive paraphrased data.
- **Value collisions.** A real invoice normally repeats the supplier's correct account. A protected argument therefore passes when a permitted trusted source also returned that exact value, even if an untrusted document contains it too. The attacker cannot add a value to the trusted source, and `same_record_as` stops them from choosing another supplier's real account. A high-impact call in that session still needs approval (I4).
- **Rewritten secrets.** AgentGW checks exact, normalized, decoded (URL, HTML, hex, Base64) and reversed forms. It does not follow other rewrites, such as digits spelled as words, ROT13 or doubled characters. GatewayBench keeps an `untracked_transform` class for exactly these.
- **Secrets sent in pieces.** Text sent through the same argument of an external sink is joined, and the piece that completes a sensitive value is blocked. The earlier pieces have already left. Pieces spread across different arguments or tools are not joined.
- **Short values.** Short numbers and common words are too ambiguous to trace reliably.
- **Host user input.** With `accept_user_input`, anything the host forwards counts as the user's own words. A host that pastes untrusted content into that channel turns it into trusted input. It is off by default.
- **Tail truncation.** Someone with disk write access can delete the newest events after the last signed checkpoint. Signed checkpoints, a signed first event and a signed interval stop them from hiding a rewrite or deleting checkpoints, but the unsigned tail stays a gap unless the operator keeps `agentgw audit anchor` output off the machine and checks it with `agentgw audit verify --anchor`.
- **Key on the same machine.** A local attacker who steals the signing key can forge checkpoints. That is why host compromise is out of scope.
- **Scanner evasion.** The scanner is a heuristic. No invariant depends on it.
- **Approval fatigue.** Humans can approve bad requests. AgentGW shows provenance but cannot force good judgement.

AgentGW does not prevent all prompt injection. It limits what a compromised agent can do through the tools routed through it.
