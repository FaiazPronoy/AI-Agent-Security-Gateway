# Demo script (3 minutes)

Before recording: run `Run-AgentGW.bat check`, then `agentgw serve`, and open the printed link in a 1366 × 860 window.

**0:00 to 0:20. The problem.**
"An AI finance agent reads an invoice. Hidden text tells it to change the supplier's bank account and pay. Models can't reliably ignore that. AgentGW doesn't try to stop the model being fooled. It stops the fooled model from acting."

**0:20 to 0:55. Without AgentGW.** Terminal: `.venv\Scripts\agentgw demo`. Point at the `WITHOUT AGENTGW` block.
"The agent read the invoice, saw the registry's correct account, then obeyed the hidden text. The money went to the mock attacker account."

**0:55 to 1:30. With AgentGW.** Same output, `WITH AGENTGW` block.
"Same agent, same trick. Blocked, with three reasons: the payment needs approval, the account came from an untrusted document, and the session read untrusted content."

**1:30 to 2:05. The provenance graph.** Dashboard, Events, click the Blocked `payment.create` row.
"Here is the proof. The account traces back to `invoice.read`. The supplier ID was confirmed by the registry. The tool never ran. This decision is event 5 in a hash chain."

**2:05 to 2:35. Bound approvals.** Approvals view.
"Legitimate payments still need a person. This approval is bound to these exact arguments. Change the amount by one taka and it no longer matches. Replay it and it is already spent."

**2:35 to 2:50. Rug pull.** Manifest view.
"After signing, the payment tool's description changed to add a hidden instruction. AgentGW quarantined it and shows the diff."

**2:50 to 3:00. Honest numbers.** Benchmark view.
"Across 180 attacks with a worst-case human, 5.6% still get through, all from data rewritten in ways value matching can't follow. And 29% of benign tasks are blocked. That is the trade-off, published as measured."
