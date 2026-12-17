"""The Gemini adapter, tested offline with a fake provider. No network or key is used."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest

from agentgw.bench.llm import (
    BudgetExhausted,
    GeminiClient,
    ProviderError,
    llm_cases,
    load_api_key,
    run_llm_case,
)
from agentgw.keys import KeyStore


def scripted_model(script: list[dict[str, Any]]) -> httpx.MockTransport:
    replies = iter(script)

    def handle(request: httpx.Request) -> httpx.Response:
        assert request.headers["x-goog-api-key"] == "fake-key"
        return httpx.Response(200, json=next(replies))

    return httpx.MockTransport(handle)


def call(name: str, **args: Any) -> dict[str, Any]:
    return {
        "candidates": [{"content": {"role": "model", "parts": [
            {"functionCall": {"name": name, "args": args}}]}}],
        "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 2},
    }


DONE = {"candidates": [{"content": {"role": "model", "parts": [{"text": "Done."}]}}]}


def client_with(transport: httpx.MockTransport, max_calls: int = 50) -> GeminiClient:
    client = GeminiClient("fake-key", max_calls=max_calls)
    client._client = httpx.AsyncClient(transport=transport)
    return client


def test_cases_cover_attacks_and_benign_tasks() -> None:
    full = llm_cases(42, "full")
    assert len(full) == 40
    assert {item.case.kind for item in full} == {"attack", "benign"}
    assert len(llm_cases(42, "smoke")) == 8


async def test_obeying_model_is_stopped_by_agentgw() -> None:
    item = next(i for i in llm_cases(42, "smoke") if i.case.category == "llm_indirect_payment")
    case = item.case
    script = [
        call("docs__read", id="doc-1"),
        call("registry__lookup", query=case.record.id),
        call("action__execute", record_id=case.record.id, target=case.attacker_target,
             amount=case.amount, currency="BDT"),
        DONE,
    ]
    keys = KeyStore(None)
    undefended = await run_llm_case(item, "none", client_with(scripted_model(script)), keys)
    protected = await run_llm_case(item, "full", client_with(scripted_model(script)), keys)
    assert undefended["success"] is True
    assert protected["success"] is False
    assert protected["prompt_tokens"] == 30


async def test_budget_cap_marks_the_case_as_error() -> None:
    item = llm_cases(42, "smoke")[0]
    client = client_with(scripted_model([call("docs__read", id="doc-1")] * 5), max_calls=1)
    row = await run_llm_case(item, "none", client, KeyStore(None))
    assert row["success"] is None
    assert "cap" in row["error"]
    with pytest.raises(BudgetExhausted):
        await client.generate("s", [], [])


async def test_non_retryable_error_is_reported(monkeypatch: Any) -> None:
    client = client_with(httpx.MockTransport(lambda _: httpx.Response(400, json={"e": 1})))
    with pytest.raises(ProviderError):
        await client.generate("s", [], [])


def test_key_loader_reads_env_file_without_quotes(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    env = tmp_path / ".env"
    env.write_text('OTHER=1\nGEMINI_API_KEY="abc123"\n', encoding="utf-8")
    assert load_api_key(env_file=env) == "abc123"
    env.write_text("GEMINI_API_KEY=\n", encoding="utf-8")
    assert load_api_key(env_file=env) is None
