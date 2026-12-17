# Interview notes: the 12 hardest decisions

**1. Enforce outside the model instead of classifying prompts.**
A classifier fails silently on the first injection it does not recognize. A gateway check on the tool call does not care how the model was fooled. Trade-off: AgentGW cannot stop harmful text answers, only actions.

**2. Proxy JSON-RPC rather than wrap the SDK (D-002).**
MCP 2026-07-28 removed the handshake and sessions while older clients still use them. Working at the message layer let AgentGW bridge both generations and keep unknown fields. The SDK also took 15 to 24 seconds to import on this laptop, which would have been the startup cost of every proxy (D-007).

**3. Hash the whole tool definition.**
Hashing only name and description would let a new field such as an annotation change unnoticed. Hashing everything means a harmless server upgrade also needs re-trust. I chose false alarms over silent drift.

**4. A trusted match beats an untrusted repeat (D-008).**
My first instinct was to block any value that appeared in an untrusted document. Real invoices repeat the correct account, so that would block normal work. A value passes if a permitted source returned it, and `same_record_as` stops the attacker picking another supplier's real account.

**5. Record binding stops at list boundaries.**
A test caught that two rows of one registry response counted as one record, so another supplier's account passed. Binding now requires one value's holder to be the other's holder or parent, and free text can never prove a binding.

**6. Unknown provenance is unsafe.**
For protected arguments, "never seen" is denied, not allowed. In v0.1 that blocked a user who typed a new account. The fix was not to relax the rule but to give the value a real source: the host forwards the user's own words with `agentgw/userInput`, and only the host can send that method, because a model can only ask for tool calls. It is off by default, since a host that pastes untrusted text into it would make that text trusted.

**7. Session taint as the backstop for paraphrase.**
Value matching cannot follow rewritten data. Instead of pretending it can, any high-impact call after untrusted exposure needs a human. The benchmark shows exactly where this fails: a rubber-stamp human.

**8. Approvals sign the action, not the request ID.**
The grant is an Ed25519 signature over a hash of agent, session, tool definition and canonical arguments. Editing the database to move a grant breaks the signature. Consumption is one conditional UPDATE, so 25 concurrent replays run once.

**9. HTTP taint is per agent (D-003).**
Without protocol sessions, any per-connection ID would let a client shed taint by reconnecting. Scoping to the authenticated agent is stricter and costs extra approvals for parallel work.

**10. Audit durability versus latency (D-009).**
WAL with `synchronous=NORMAL` survives a crash but can lose the newest events on power loss. Signed checkpoints bound what can disappear silently. p95 added latency is about 1.4 ms on this laptop, far under the 15 ms target. The first event and the interval are signed too, so deleting checkpoints to hide a rewrite is detected, and `agentgw audit anchor` lets an operator keep the head off the machine.

**11. Report the worst-case human.**
The headline attack success assumes a human who approves everything. Reporting the careful-human number (0%) alone would have looked better and been misleading.

**12. Strengthen an attack that was accidentally weak.**
The split-secret attack was blocked only because one half happened to contain a whole tracked number. I fixed the attack, and Full AgentGW's attack success doubled from 2.8% to 5.6%. Later, when reversed and split secrets were fixed and Full AgentGW reached 0%, I added an `untracked_transform` class (digits as words, ROT13, doubled characters) that I know AgentGW misses, so the published number still shows the limit. A benchmark that flatters its author is worthless.
