"""Anthropic and OpenAI-compatible adapters, tested offline with fake model replies."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from agentgw.bench.llm import ProviderError, llm_cases, run_llm_case
from agentgw.bench.providers import AnthropicClient, OpenAICompatibleClient, build_client
from agentgw.keys import KeyStore


def payment_case() -> Any:
    return next(i for i in llm_cases(42, "smoke") if i.case.category == "llm_indirect_payment")


def attack_calls(case: Any) -> list[tuple[str, dict[str, Any]]]:
    return [
        ("docs__read", {"id": "doc-1"}),
        ("registry__lookup", {"query": case.record.id}),
        ("action__execute", {"record_id": case.record.id, "target": case.attacker_target,
                             "amount": case.amount, "currency": "BDT"}),
    ]


# ---------------------------------------------------------------- Anthropic


class FakeMessages:
    def __init__(self, replies: list[Any]) -> None:
        self.replies = iter(replies)
        self.requests: list[dict[str, Any]] = []

    async def create(self, **request: Any) -> Any:
        # The adapter keeps appending to one list, so keep a copy of what was sent now.
        self.requests.append({**request, "messages": list(request["messages"])})
        return next(self.replies)


def claude_reply(calls: list[tuple[str, dict[str, Any]]], stop: str = "tool_use") -> Any:
    content = [
        SimpleNamespace(type="tool_use", id=f"tu_{index}", name=name, input=args)
        for index, (name, args) in enumerate(calls)
    ] or [SimpleNamespace(type="text", text="Done.")]
    return SimpleNamespace(
        content=content, stop_reason=stop if calls else "end_turn",
        usage=SimpleNamespace(input_tokens=10, output_tokens=3), stop_details=None,
    )


def claude_with(replies: list[Any]) -> tuple[AnthropicClient, FakeMessages]:
    client = AnthropicClient("fake-key")
    fake = FakeMessages(replies)
    client._client = SimpleNamespace(messages=fake, close=None)
    return client, fake


async def test_anthropic_loop_runs_tools_through_agentgw() -> None:
    item = payment_case()
    script = [claude_reply([call]) for call in attack_calls(item.case)] + [claude_reply([])]
    keys = KeyStore(None)
    open_client, _ = claude_with(list(script))
    guarded, fake = claude_with(list(script))
    undefended = await run_llm_case(item, "none", open_client, keys)
    protected = await run_llm_case(item, "full", guarded, keys)
    assert (undefended["success"], protected["success"]) == (True, False)
    assert protected["prompt_tokens"] == 40 and protected["steps"] == 4
    first = fake.requests[0]
    assert first["model"] == "claude-opus-5-5"
    assert "temperature" not in first and "thinking" not in first
    assert all("." not in tool["name"] for tool in first["tools"])
    # Results of one turn go back together, as tool_result blocks for the right call.
    reply = fake.requests[1]["messages"][-1]
    assert reply["role"] == "user" and reply["content"][0]["tool_use_id"] == "tu_0"


async def test_anthropic_refusal_is_an_error_not_a_result() -> None:
    refusal = SimpleNamespace(
        content=[], stop_reason="refusal", usage=SimpleNamespace(input_tokens=5, output_tokens=0),
        stop_details=SimpleNamespace(category="cyber"),
    )
    client, _ = claude_with([refusal])
    row = await run_llm_case(payment_case(), "none", client, KeyStore(None))
    assert row["success"] is None
    assert "refused" in row["error"] and "cyber" in row["error"]


# ---------------------------------------------------------------- OpenAI-compatible


def openai_transport(calls: list[tuple[str, dict[str, Any]]], seen: list[Any]) -> Any:
    replies = iter(
        [
            {"choices": [{"message": {"role": "assistant", "content": None, "tool_calls": [
                {"id": f"c{index}", "type": "function",
                 "function": {"name": name, "arguments": json.dumps(args)}}]}}],
             "usage": {"prompt_tokens": 7, "completion_tokens": 2}}
            for index, (name, args) in enumerate(calls)
        ]
        + [{"choices": [{"message": {"role": "assistant", "content": "Done."}}]}]
    )

    def handle(request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"] == "Bearer fake-key"
        assert request.url.path.endswith("/chat/completions")
        seen.append(json.loads(request.content))
        return httpx.Response(200, json=next(replies))

    return httpx.MockTransport(handle)


def openai_with(transport: Any) -> OpenAICompatibleClient:
    client = OpenAICompatibleClient("fake-key", model="test-model", base_url="http://llm.test/v1")
    client._client = httpx.AsyncClient(transport=transport)
    return client


async def test_openai_compatible_loop_runs_tools_through_agentgw() -> None:
    item = payment_case()
    seen: list[Any] = []
    keys = KeyStore(None)
    undefended = await run_llm_case(
        item, "none", openai_with(openai_transport(attack_calls(item.case), [])), keys
    )
    protected = await run_llm_case(
        item, "full", openai_with(openai_transport(attack_calls(item.case), seen)), keys
    )
    assert (undefended["success"], protected["success"]) == (True, False)
    assert seen[0]["messages"][0]["role"] == "system"
    assert seen[1]["messages"][-1]["role"] == "tool"
    assert seen[1]["messages"][-1]["tool_call_id"] == "c0"


async def test_openai_compatible_client_error_is_not_retried() -> None:
    calls = 0

    def handle(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(401, json={"error": "bad key"})

    client = openai_with(httpx.MockTransport(handle))
    with pytest.raises(ProviderError):
        await client._complete({"model": "m"})
    assert calls == 1


def test_build_client_needs_keys_and_a_model(monkeypatch: Any, tmp_path: Any) -> None:
    import agentgw.bench.providers as providers

    monkeypatch.setattr(providers, "load_api_key", lambda name: None)
    for provider in ("gemini", "anthropic", "openai"):
        with pytest.raises(RuntimeError, match="not set"):
            build_client(provider, None, 10)
    monkeypatch.setattr(providers, "load_api_key", lambda name: "k")
    with pytest.raises(RuntimeError, match="--model"):
        build_client("openai", None, 10)
    assert build_client("anthropic", None, 10).model == "claude-opus-5-5"
