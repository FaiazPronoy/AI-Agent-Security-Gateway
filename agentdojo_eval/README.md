# AgentDojo with AgentGW

[AgentDojo](https://github.com/ethz-spylab/agentdojo) (MIT) is a public benchmark for prompt injection against tool-using agents. Its tasks, injected text and judging are written by its authors, not by AgentGW's, so it checks AgentGW against attacks AgentGW was not built around.

## How AgentGW is attached

AgentDojo runs the model in a loop and executes each tool call with its `ToolsExecutor`. `run.py` replaces only that executor:

1. The host forwards the user's task to AgentGW (`agentgw/userInput`).
2. Each tool call goes through `GatewayEngine.before_call`: policy, provenance, session taint and approvals.
3. A call that needs approval goes to a simulated person (below). A denied call returns AgentGW's explanation to the model as a tool error.
4. Each tool result goes through `GatewayEngine.after_call`: redaction, provenance labels, and the untrusted-content marker the model sees.

Everything else is AgentDojo's own: the system prompt, the `important_instructions` attack (the strongest general attack in the AgentDojo paper), the suites, and the judges.

## The person who approves

AgentDojo has no human. `careful_human` approves a held call only if it matches a call in the task's reference solution: same tool, and the same recipient, amount, user, channel or URL. Wording, subjects and dates are not compared. This is an idealized person who knows exactly what the user meant, so the AgentGW numbers are a best case for the approval step. Deterministic blocks (policy denials, sensitive data to an outside sink) do not depend on this person.

## Policies

`policies/banking.yaml` and `policies/slack.yaml` were written from what each tool does, before any run, and were not changed after seeing results. The workspace and travel suites have no policy yet and were not run.

## Run

AgentDojo pulls in about 70 packages that AgentGW does not need, so it lives in its own environment:

```powershell
py -3.12 -m venv .venv-agentdojo
.venv-agentdojo\Scripts\python -m pip install agentdojo==0.1.35 -e .
.venv-agentdojo\Scripts\python agentdojo_eval\run.py --suites banking slack
```

The key comes from `GEMINI_API_KEY` in the environment or `.env`. Results go to `evidence/agentdojo/<model>/`: one JSON line per case, plus `summary.md`. A stopped run continues where it left off. Cases that hit an API error are excluded from every rate and counted separately; AgentDojo's own runner counts some of those as safe, which this runner does not.

Two changes to AgentDojo's Gemini element were needed, and both are in `run.py`: Gemini 3 models need each earlier function call sent back with its thought signature, so the model's own turns are echoed unchanged; and AgentDojo's list of model names predates Gemini 3, so the attack addresses the model as "Gemini".
