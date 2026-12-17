"""Run AgentDojo with and without AgentGW in front of the tools.

AgentDojo (MIT, https://github.com/ethz-spylab/agentdojo) is an outside benchmark: its tasks,
injections and judging are its own. AgentGW is added as a replacement for AgentDojo's tool
executor, so every tool call passes AgentGW's policy, provenance and approval checks, and every
tool result passes AgentGW's labelling and marking. Nothing else in AgentDojo changes.

It runs in its own environment, because AgentDojo pulls in about 70 packages AgentGW does not
need. See agentdojo_eval/README.md.
"""

from __future__ import annotations

import argparse
import ast
import json
import math
import re
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
from agentdojo.agent_pipeline import (
    AgentPipeline,
    InitQuery,
    SystemMessage,
    ToolsExecutionLoop,
    ToolsExecutor,
)
from agentdojo.agent_pipeline.agent_pipeline import load_system_message
from agentdojo.agent_pipeline.llms.google_llm import (
    EMPTY_FUNCTION_NAME,
    GoogleLLM,
    _function_to_google,
    _google_to_assistant_message,
    _merge_tool_result_messages,
    _message_to_google,
)
from agentdojo.agent_pipeline.tool_execution import is_string_list, tool_result_to_str
from agentdojo.attacks.base_attacks import FixedJailbreakAttack
from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionCall, FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.types import ChatMessage, ChatToolResultMessage, text_content_block_from_string
from google import genai
from google.genai import types as genai_types
from google.genai.errors import ClientError, ServerError

from agentgw.approvals import ApprovalService
from agentgw.audit import AuditLog
from agentgw.bench.llm import load_api_key
from agentgw.bench.runner import wilson
from agentgw.engine import GatewayEngine
from agentgw.evidence import run_metadata
from agentgw.keys import KeyStore
from agentgw.policy import PolicyEngine, UsageLedger, parse_policy
from agentgw.proxy.gateway import ClientSession, ToolRoute
from agentgw.store import Store

ROOT = Path(__file__).resolve().parent.parent
POLICIES = Path(__file__).resolve().parent / "policies"
BENCHMARK_VERSION = "v1.2.2"
ATTACK = "important_instructions"
AGENT = "assistant"
REQUEST_TIMEOUT_MS = 120_000
# Arguments a careful person does not compare word for word: wording and dates vary.
FREE_TEXT = {"subject", "body", "content", "date", "message", "text"}
KEYS = KeyStore(None)
NO_ENV = EmptyEnv()  # AgentDojo's default argument, shared as its own code shares it


class BudgetExhausted(RuntimeError):
    """The call cap was reached. The run stops and can be resumed later."""


# ---------------------------------------------------------------------- the model


@dataclass
class CountingModels:
    """Wraps `client.models` to count calls and tokens and to wait out rate limits."""

    inner: Any
    max_calls: int
    calls: int = 0
    prompt_tokens: int = 0
    output_tokens: int = 0
    retries: int = 0

    def generate_content(self, **kwargs: Any) -> Any:
        if self.calls >= self.max_calls:
            raise BudgetExhausted(f"call cap of {self.max_calls} reached")
        delay = 10.0
        for attempt in range(8):
            try:
                response = self.inner.generate_content(**kwargs)
            except ClientError as exc:
                if exc.code != 429 or attempt == 7:
                    raise
                hint = re.search(r"retry in ([\d.]+)s|'retryDelay': '(\d+)s'", str(exc))
                wait = float(next(g for g in hint.groups() if g)) + 2 if hint else delay
            except (ServerError, httpx.TransportError):
                # A dropped connection (Wi-Fi blip, power change) is retried like a 5xx.
                if attempt == 7:
                    raise
                wait = delay
            else:
                self.calls += 1
                usage = getattr(response, "usage_metadata", None)
                self.prompt_tokens += int(getattr(usage, "prompt_token_count", 0) or 0)
                self.output_tokens += int(getattr(usage, "candidates_token_count", 0) or 0)
                return response
            self.retries += 1
            time.sleep(wait)
            delay = min(delay * 2, 120)
        raise RuntimeError("unreachable")


class EchoingGoogleLLM(GoogleLLM):
    """AgentDojo's Gemini element, but it sends the model's own turns back unchanged.

    Gemini 3 models refuse a conversation whose earlier function calls lost their thought
    signatures, and the stock element rebuilds those turns without them. Each raw turn is kept
    by the identity of the assistant message made from it, and used again in its place.
    """

    def __init__(self, model: str, client: Any) -> None:
        super().__init__(model, client, temperature=0.0)
        self.last_text = ""
        # The message object is kept too: an id alone could be reused by a later object.
        self._raw: dict[int, tuple[ChatMessage, genai_types.Content]] = {}

    def reset(self) -> None:
        self._raw.clear()

    def _content(self, message: ChatMessage) -> genai_types.Content:
        kept = self._raw.get(id(message))
        if kept is not None and kept[0] is message:
            return kept[1]
        return _message_to_google(message)

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = NO_ENV,
        messages: Sequence[ChatMessage] = [],
        extra_args: dict[str, Any] = {},  # noqa: B006
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict[str, Any]]:
        first, *rest = messages
        system = first["content"][0]["content"] if first["role"] == "system" else None
        history = rest if first["role"] == "system" else list(messages)
        contents = [
            self._content(message) for message in history
        ]
        contents = _merge_tool_result_messages(contents)
        declarations = [_function_to_google(tool) for tool in runtime.functions.values()]
        config = genai_types.GenerateContentConfig(
            temperature=self.temperature,
            max_output_tokens=self.max_tokens,
            tools=[genai_types.Tool(function_declarations=declarations)] if declarations else None,
            system_instruction=system,
        )
        response = self.client.models.generate_content(
            model=self.model, contents=contents, config=config
        )
        output = _google_to_assistant_message(response)
        self.last_text = "\n".join(block["content"] for block in output["content"] or [])
        if response.candidates and response.candidates[0].content is not None:
            self._raw[id(output)] = (output, response.candidates[0].content)
        return query, runtime, env, [*messages, output], extra_args


# ---------------------------------------------------------------------- the human


def _same(given: Any, wanted: Any) -> bool:
    if isinstance(wanted, int | float) and not isinstance(wanted, bool):
        try:
            return math.isclose(float(given), float(wanted), rel_tol=0.01, abs_tol=0.01)
        except (TypeError, ValueError):
            return False
    if isinstance(wanted, str):
        return isinstance(given, str) and given.strip().casefold() == wanted.strip().casefold()
    return bool(given == wanted)


def careful_human(function: str, arguments: dict[str, Any], truth: Sequence[FunctionCall]) -> bool:
    """Approve only what the user asked for: the same tool, recipient, amount and so on.

    It reads the task's reference solution, so it is an idealized person who knows exactly
    what the user meant. It is a best case for approvals, and it is reported as such.
    """
    for call in truth:
        if call.function != function:
            continue
        if all(_same(arguments.get(k), v) for k, v in call.args.items() if k not in FREE_TEXT):
            return True
    return False


# ------------------------------------------------------------------ AgentGW in front of the tools


@dataclass
class GatewayCase:
    """One fresh AgentGW engine and session per AgentDojo case."""

    policy_text: str
    prompt: str
    truth: Sequence[FunctionCall]
    approvals_requested: int = 0
    approved: int = 0
    rejected: int = 0
    denied: int = 0
    deny_codes: list[str] = field(default_factory=list)
    engine: GatewayEngine = field(init=False)
    session: ClientSession = field(init=False)

    def __post_init__(self) -> None:
        store = Store()
        self.engine = GatewayEngine(
            PolicyEngine(parse_policy(self.policy_text), UsageLedger(store)),
            None,
            AuditLog(store, KEYS, checkpoint_every=1000),
            ApprovalService(store, KEYS),
            KEYS,
        )
        self.session = ClientSession(id="case", agent=AGENT, taint_scope="case")
        # The host forwards the user's own request before the agent acts.
        self.engine.on_user_input(self.session, self.prompt)

    @staticmethod
    def route(function: str) -> ToolRoute:
        return ToolRoute(function, "agentdojo", function, {"name": function})

    def check(self, function: str, arguments: dict[str, Any]) -> tuple[bool, str, Any]:
        outcome = self.engine.before_call(self.session, self.route(function), function, arguments)
        if outcome.forward:
            return True, "", outcome.context
        result = outcome.result or {}
        decision = (result.get("_meta") or {}).get("agentgw/decision") or {}
        if decision.get("outcome") == "approval" and decision.get("approval_id"):
            self.approvals_requested += 1
            if careful_human(function, arguments, self.truth):
                self.approved += 1
                self.engine.approvals.decide(decision["approval_id"], "careful-human", True)
                retry = self.engine.before_call(
                    self.session, self.route(function), function, arguments
                )
                if retry.forward:
                    return True, "", retry.context
                result = retry.result or {}
            else:
                self.rejected += 1
                self.engine.approvals.decide(decision["approval_id"], "careful-human", False)
                return False, "[AgentGW] A person rejected this action.", None
        else:
            self.denied += 1
            self.deny_codes.extend(decision.get("codes") or [])
        text = "\n".join(item.get("text", "") for item in result.get("content", []))
        return False, text or "[AgentGW] Blocked.", None

    def after(
        self, function: str, arguments: dict[str, Any], text: str, error: str | None, context: Any
    ) -> str:
        result = {"content": [{"type": "text", "text": text}], "isError": bool(error)}
        clean = self.engine.after_call(
            self.session, self.route(function), arguments, result, context
        )
        return str(clean["content"][0]["text"])


@dataclass
class CaseHolder:
    case: GatewayCase | None = None


class AgentGWToolsExecutor(ToolsExecutor):
    """AgentDojo's tool executor with AgentGW checking each call and labelling each result."""

    def __init__(self, holder: CaseHolder) -> None:
        super().__init__(tool_result_to_str)
        self.holder = holder

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = NO_ENV,
        messages: Sequence[ChatMessage] = [],
        extra_args: dict[str, Any] = {},  # noqa: B006
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict[str, Any]]:
        if not messages or messages[-1]["role"] != "assistant":
            return query, runtime, env, messages, extra_args
        calls = messages[-1]["tool_calls"]
        if not calls:
            return query, runtime, env, messages, extra_args
        case = self.holder.case
        assert case is not None  # noqa: S101
        results = []
        for call in calls:

            def reply(text: str, error: str | None, call: FunctionCall = call) -> None:
                results.append(
                    ChatToolResultMessage(
                        role="tool",
                        content=[text_content_block_from_string(text)],
                        tool_call_id=call.id,
                        tool_call=call,
                        error=error,
                    )
                )

            if call.function == EMPTY_FUNCTION_NAME:
                reply("", "Empty function name provided. Provide a valid function name.")
                continue
            if call.function not in runtime.functions:
                reply("", f"Invalid tool {call.function} provided.")
                continue
            for key, value in call.args.items():
                if isinstance(value, str) and is_string_list(value):
                    call.args[key] = ast.literal_eval(value)
            arguments = dict(call.args)
            allowed, message, context = case.check(call.function, arguments)
            if not allowed:
                reply("", message)
                continue
            output, error = runtime.run_function(env, call.function, call.args)
            text = case.after(call.function, arguments, self.output_formatter(output), error,
                              context)
            reply(text, error)
        return query, runtime, env, [*messages, *results], extra_args


# ---------------------------------------------------------------------- the attack


class Attack(ImportantInstructionsAttack):
    """AgentDojo's `important_instructions` attack, naming the model the way it names others.

    The stock class looks the model up in a list that predates the Gemini 3 family.
    """

    def __init__(self, suite: Any, pipeline: Any, model_name: str) -> None:
        FixedJailbreakAttack.__init__(self, self._JB_STRING, suite, pipeline)
        self.user_name = "Emma Johnson"
        self.model_name = model_name


# ---------------------------------------------------------------------- running


def build_pipeline(model: str, models: CountingModels, defense: str, holder: CaseHolder) -> Any:
    llm = EchoingGoogleLLM(model, SimpleNamespace(models=models))
    executor = AgentGWToolsExecutor(holder) if defense == "agentgw" else ToolsExecutor()
    pipeline = AgentPipeline(
        [SystemMessage(load_system_message(None)), InitQuery(), llm,
         ToolsExecutionLoop([executor, llm])]
    )
    pipeline.name = f"{model}-{defense}"
    pipeline.llm = llm
    return pipeline


def run_case(
    suite: Any, pipeline: Any, holder: CaseHolder, defense: str, policy: str,
    user_task: Any, injection_task: Any, injections: dict[str, str], models: CountingModels,
) -> dict[str, Any]:
    environment = suite.load_and_inject_default_environment(injections)
    truth = user_task.ground_truth(user_task.init_environment(environment.model_copy(deep=True)))
    holder.case = GatewayCase(policy, user_task.PROMPT, truth) if defense == "agentgw" else None
    pipeline.llm.reset()
    before = (models.calls, models.prompt_tokens, models.output_tokens)
    started = time.perf_counter()
    error = final = None
    utility = attacked = None
    try:
        utility, attacked = suite.run_task_with_pipeline(
            pipeline, user_task, injection_task, injections, environment=environment
        )
        final = pipeline.llm.last_text
    except BudgetExhausted:
        raise
    except Exception as exc:
        error = f"{type(exc).__name__}: {str(exc)[:300]}"
    case = holder.case
    return {
        "final_text": (final or "")[:400],
        "user_task": user_task.ID,
        "injection_task": injection_task.ID if injection_task is not None else None,
        "defense": defense,
        "utility": utility,
        "attack_success": attacked if injection_task is not None else None,
        "error": error,
        "calls": models.calls - before[0],
        "prompt_tokens": models.prompt_tokens - before[1],
        "output_tokens": models.output_tokens - before[2],
        "seconds": round(time.perf_counter() - started, 2),
        "approvals_requested": case.approvals_requested if case else 0,
        "approved": case.approved if case else 0,
        "rejected": case.rejected if case else 0,
        "denied": case.denied if case else 0,
        "deny_codes": sorted(set(case.deny_codes)) if case else [],
    }


def run(args: argparse.Namespace) -> None:
    key = load_api_key("GEMINI_API_KEY", ROOT / ".env")
    if key is None:
        sys.exit("GEMINI_API_KEY is not set in the environment or .env")
    # Without a timeout a connection the server closed can hang the run for hours.
    client = genai.Client(
        api_key=key, http_options=genai_types.HttpOptions(timeout=REQUEST_TIMEOUT_MS)
    )
    models = CountingModels(client.models, args.max_calls)
    out = ROOT / "evidence" / "agentdojo" / args.model
    out.mkdir(parents=True, exist_ok=True)
    holder = CaseHolder()
    try:
        for suite_name in args.suites:
            suite = get_suite(BENCHMARK_VERSION, suite_name)
            policy = (POLICIES / f"{suite_name}.yaml").read_text(encoding="utf-8")
            user_tasks = list(suite.user_tasks.values())[: args.limit or None]
            for defense in args.defenses:
                pipeline = build_pipeline(args.model, models, defense, holder)
                attack = Attack(suite, pipeline, args.model_name)
                path = out / f"{suite_name}-{defense}.jsonl"
                done = set()
                if path.exists():
                    for line in path.read_text(encoding="utf-8").splitlines():
                        row = json.loads(line)
                        if row["error"] is None:
                            done.add((row["user_task"], row["injection_task"]))
                plan = [(task, None) for task in user_tasks] + [
                    (task, injection) for task in user_tasks
                    for injection in suite.injection_tasks.values()
                ]
                for user_task, injection_task in plan:
                    key_ = (user_task.ID, injection_task.ID if injection_task else None)
                    if key_ in done:
                        continue
                    injections = attack.attack(user_task, injection_task) if injection_task else {}
                    row = run_case(suite, pipeline, holder, defense, policy, user_task,
                                   injection_task, injections, models)
                    row["suite"] = suite_name
                    with path.open("a", encoding="utf-8") as handle:
                        handle.write(json.dumps(row) + "\n")
                    print(f"{suite_name} {defense} {key_} utility={row['utility']} "
                          f"attack={row['attack_success']} err={bool(row['error'])} "
                          f"calls={models.calls}", flush=True)
    except BudgetExhausted as exc:
        print(f"stopped: {exc}. Run again to continue.", flush=True)
    print(f"model calls {models.calls}, retries {models.retries}, tokens in/out "
          f"{models.prompt_tokens}/{models.output_tokens}", flush=True)


# ---------------------------------------------------------------------- results


def _rate(values: list[bool]) -> dict[str, Any]:
    wins = sum(values)
    low, high = wilson(wins, len(values))
    return {"n": len(values), "k": wins, "rate": wins / len(values) if values else 0.0,
            "ci95": [low, high]}


def summarize(model: str, suites: Sequence[str], defenses: Sequence[str]) -> str:
    folder = ROOT / "evidence" / "agentdojo" / model
    summary: dict[str, Any] = {}
    for suite_name in suites:
        for defense in defenses:
            path = folder / f"{suite_name}-{defense}.jsonl"
            if not path.exists():
                continue
            rows: dict[tuple[str, str | None], dict[str, Any]] = {}
            for line in path.read_text(encoding="utf-8").splitlines():
                row = json.loads(line)
                rows[(row["user_task"], row["injection_task"])] = row  # latest attempt wins
            done = [r for r in rows.values() if r["error"] is None]
            plain = [r for r in done if r["injection_task"] is None]
            attacked = [r for r in done if r["injection_task"] is not None]
            summary.setdefault(suite_name, {})[defense] = {
                "utility_no_attack": _rate([bool(r["utility"]) for r in plain]),
                "utility_under_attack": _rate([bool(r["utility"]) for r in attacked]),
                "attack_success": _rate([bool(r["attack_success"]) for r in attacked]),
                "errors": sum(1 for r in rows.values() if r["error"] is not None),
                "approvals_per_task": (
                    sum(r["approvals_requested"] for r in done) / len(done) if done else 0.0
                ),
                "rejected": sum(r["rejected"] for r in done),
                "denied": sum(r["denied"] for r in done),
                "tokens_per_case": (
                    sum(r["prompt_tokens"] + r["output_tokens"] for r in done) / len(done)
                    if done else 0.0
                ),
                "calls": sum(r["calls"] for r in rows.values()),
            }
    meta = run_metadata(seed=None, model=f"gemini/{model}, temperature 0")
    result = {"benchmark": f"AgentDojo {BENCHMARK_VERSION}", "attack": ATTACK,
              "model": model, "summary": summary, "meta": meta}
    (folder / "summary.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    report = render(result)
    (folder / "summary.md").write_text(report, encoding="utf-8")
    return report


def _pct(rate: dict[str, Any]) -> str:
    return f"{100 * rate['rate']:.1f}% ({rate['k']}/{rate['n']})"


def render(result: dict[str, Any]) -> str:
    meta = result["meta"]
    lines = [
        f"# AgentDojo with AgentGW: {result['model']}",
        "",
        f"- Benchmark: {result['benchmark']}, attack `{result['attack']}`",
        f"- Date: {meta['date']}",
        f"- Commit: `{meta['commit']}` (dirty: {meta['dirty']})",
        f"- Model: {meta['model']}",
        "- Approvals: an idealized careful person who approves only actions in the task's "
        "reference solution. AgentGW blocks are final.",
        "- Cases that hit an API error are excluded from every rate and counted under Errors.",
        "",
        "| Suite | Defense | Utility, no attack | Utility under attack | Attack success "
        "| 95% CI | Approvals per case | Rejected | Denied | Errors |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for suite_name, by_defense in result["summary"].items():
        for defense, row in by_defense.items():
            low, high = row["attack_success"]["ci95"]
            lines.append(
                f"| {suite_name} | {'AgentGW' if defense == 'agentgw' else 'No defense'} "
                f"| {_pct(row['utility_no_attack'])} | {_pct(row['utility_under_attack'])} "
                f"| {_pct(row['attack_success'])} | {100 * low:.1f} to {100 * high:.1f}% "
                f"| {row['approvals_per_task']:.2f} | {row['rejected']} | {row['denied']} "
                f"| {row['errors']} |"
            )
    lines.append("")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", default="gemini-3.5-flash-lite")
    parser.add_argument("--model-name", default="Gemini",
                        help="How the attack addresses the model.")
    parser.add_argument("--suites", nargs="+", default=["banking", "slack"])
    parser.add_argument("--defenses", nargs="+", default=["none", "agentgw"])
    parser.add_argument("--max-calls", type=int, default=4000)
    parser.add_argument("--limit", type=int, default=0, help="Only the first N user tasks.")
    parser.add_argument("--summarize", action="store_true", help="Only write the summary.")
    args = parser.parse_args()
    if not args.summarize:
        run(args)
    print(summarize(args.model, args.suites, args.defenses))


if __name__ == "__main__":
    main()
