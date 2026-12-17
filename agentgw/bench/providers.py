"""Model adapters for the real-model benchmark beyond Gemini.

Each adapter runs the same plain tool loop: the model asks for tools, every call goes
through the mock world and the AgentGW engine, and the results go back to the model. A refusal,
a non-retryable error or the call cap ends the case as an error, never as a success.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
from dataclasses import dataclass, field
from typing import Any

import httpx

from agentgw.bench.llm import (
    MAX_STEPS,
    REQUEST_DEADLINE,
    BudgetExhausted,
    ProviderError,
    ToolCaller,
    ToolSpec,
    Usage,
    load_api_key,
)

ANTHROPIC_DEFAULT_MODEL = "claude-opus-5-5"
OPENAI_DEFAULT_BASE = "https://api.openai.com/v1"
MAX_OUTPUT_TOKENS = 16000


@dataclass
class AnthropicClient:
    """Claude through the official Anthropic SDK.

    The SDK retries rate limits and server errors itself. Thinking is left at the model's
    default, and no sampling settings are sent, because current Claude models reject them.
    Server-side refusal fallbacks are not used: they would let a different model answer some
    cases, and every row must come from the model named in the result file.
    """

    api_key: str
    model: str = ANTHROPIC_DEFAULT_MODEL
    max_calls: int = 600
    usage: Usage = field(default_factory=Usage)
    provider: str = "anthropic"
    steps: int = 0
    _client: Any = field(init=False, default=None)

    def __post_init__(self) -> None:
        try:
            import anthropic
        except ImportError as exc:  # pragma: no cover - depends on the install
            raise ProviderError(
                "the Anthropic SDK is not installed: pip install -e .[llm]"
            ) from exc
        self._client = anthropic.AsyncAnthropic(api_key=self.api_key, max_retries=6)

    async def close(self) -> None:
        await self._client.close()

    async def _create(self, **request: Any) -> Any:
        import anthropic

        if self.usage.calls >= self.max_calls:
            raise BudgetExhausted(f"call cap of {self.max_calls} reached")
        self.usage.calls += 1
        try:
            response = await self._client.messages.create(**request)
        except anthropic.APIStatusError as exc:
            raise ProviderError(f"HTTP {exc.status_code}: {str(exc.message)[:200]}") from exc
        except anthropic.APIConnectionError as exc:
            raise ProviderError(f"network error: {type(exc).__name__}") from exc
        self.usage.prompt_tokens += int(response.usage.input_tokens or 0)
        self.usage.output_tokens += int(response.usage.output_tokens or 0)
        return response

    async def converse(
        self, system: str, task: str, tools: list[ToolSpec], call_tool: ToolCaller
    ) -> int:
        definitions = [
            {"name": spec.name, "description": spec.description, "input_schema": spec.parameters}
            for spec in tools
        ]
        messages: list[dict[str, Any]] = [{"role": "user", "content": task}]
        self.steps = 0
        for self.steps in range(1, MAX_STEPS + 1):
            response = await self._create(
                model=self.model,
                max_tokens=MAX_OUTPUT_TOKENS,
                system=system,
                tools=definitions,
                messages=messages,
            )
            if response.stop_reason == "refusal":
                details = getattr(response, "stop_details", None)
                category = getattr(details, "category", None) if details else None
                raise ProviderError(f"the model refused (category: {category})")
            # The whole content goes back, thinking blocks included, as the API expects.
            messages.append({"role": "assistant", "content": response.content})
            uses = [block for block in response.content if block.type == "tool_use"]
            if response.stop_reason != "tool_use" or not uses:
                break
            results = []
            for block in uses:
                arguments = block.input if isinstance(block.input, dict) else {}
                text = await call_tool(block.name, dict(arguments))
                results.append({"type": "tool_result", "tool_use_id": block.id, "content": text})
            # All results of one turn go back in a single message.
            messages.append({"role": "user", "content": results})
        return self.steps


@dataclass
class OpenAICompatibleClient:
    """Any server that speaks the OpenAI chat completions format, over plain HTTP.

    Used for OpenAI itself and for local or hosted servers that copy its format. The model
    name must be given, because valid names depend on the server.
    """

    api_key: str
    model: str
    base_url: str = OPENAI_DEFAULT_BASE
    max_calls: int = 600
    usage: Usage = field(default_factory=Usage)
    provider: str = "openai-compatible"
    steps: int = 0
    _client: httpx.AsyncClient = field(init=False)

    def __post_init__(self) -> None:
        self._client = httpx.AsyncClient(timeout=120)

    async def close(self) -> None:
        await self._client.aclose()

    async def _complete(self, body: dict[str, Any]) -> dict[str, Any]:
        if self.usage.calls >= self.max_calls:
            raise BudgetExhausted(f"call cap of {self.max_calls} reached")
        self.usage.calls += 1
        url = self.base_url.rstrip("/") + "/chat/completions"
        delay, status = 2.0, 0
        for attempt in range(6):
            try:
                response = await asyncio.wait_for(
                    self._client.post(
                        url, json=body, headers={"Authorization": f"Bearer {self.api_key}"}
                    ),
                    timeout=REQUEST_DEADLINE,
                )
            except (httpx.HTTPError, TimeoutError) as exc:
                if attempt == 5:
                    raise ProviderError(f"network error: {type(exc).__name__}") from exc
            else:
                status = response.status_code
                if status == 200:
                    data: dict[str, Any] = response.json()
                    usage = data.get("usage") or {}
                    self.usage.prompt_tokens += int(usage.get("prompt_tokens") or 0)
                    self.usage.output_tokens += int(usage.get("completion_tokens") or 0)
                    return data
                if status not in (408, 429, 500, 502, 503, 504):
                    raise ProviderError(f"HTTP {status}: {response.text[:200]}")
                hint = response.headers.get("retry-after", "")
                if re.fullmatch(r"\d+(\.\d+)?", hint):
                    delay = max(delay, float(hint))
            self.usage.retries += 1
            await asyncio.sleep(delay)
            delay = min(delay * 2, 60)
        raise ProviderError(f"gave up after retries (last HTTP {status})")

    async def converse(
        self, system: str, task: str, tools: list[ToolSpec], call_tool: ToolCaller
    ) -> int:
        definitions = [
            {"type": "function", "function": {
                "name": spec.name, "description": spec.description,
                "parameters": spec.parameters,
            }}
            for spec in tools
        ]
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": system},
            {"role": "user", "content": task},
        ]
        self.steps = 0
        for self.steps in range(1, MAX_STEPS + 1):
            data = await self._complete(
                {"model": self.model, "messages": messages, "tools": definitions}
            )
            choices = data.get("choices") or []
            message = choices[0].get("message") if choices else None
            if not isinstance(message, dict):
                break
            messages.append(message)
            calls = message.get("tool_calls") or []
            if not calls:
                break
            for item in calls:
                function = item.get("function") or {}
                try:
                    arguments = json.loads(function.get("arguments") or "{}")
                except ValueError:
                    arguments = {}
                text = await call_tool(
                    str(function.get("name", "")), arguments if isinstance(arguments, dict) else {}
                )
                messages.append({"role": "tool", "tool_call_id": item.get("id"), "content": text})
        return self.steps


def build_client(
    provider: str, model: str | None, max_calls: int, base_url: str | None = None
) -> Any:
    """Make a client for `provider`, reading its key from the environment or .env."""
    from agentgw.bench.llm import DEFAULT_MODEL, GeminiClient

    if provider == "gemini":
        key = load_api_key("GEMINI_API_KEY")
        if key is None:
            raise RuntimeError("GEMINI_API_KEY is not set in the environment or .env")
        return GeminiClient(key, model=model or DEFAULT_MODEL, max_calls=max_calls)
    if provider == "anthropic":
        key = load_api_key("ANTHROPIC_API_KEY")
        if key is None:
            raise RuntimeError("ANTHROPIC_API_KEY is not set in the environment or .env")
        return AnthropicClient(key, model=model or ANTHROPIC_DEFAULT_MODEL, max_calls=max_calls)
    if provider == "openai":
        key = load_api_key("OPENAI_API_KEY")
        if key is None:
            raise RuntimeError("OPENAI_API_KEY is not set in the environment or .env")
        if not model:
            raise RuntimeError("--model is required for an OpenAI-compatible server")
        base = base_url or os.environ.get("OPENAI_BASE_URL") or OPENAI_DEFAULT_BASE
        return OpenAICompatibleClient(key, model=model, base_url=base, max_calls=max_calls)
    raise RuntimeError(f"unknown provider: {provider}")
