"""Removes secrets and configured sensitive patterns from tool output."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

MAX_DEPTH = 64

_BUILTIN: tuple[tuple[str, str], ...] = (
    (
        "private_key",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
    ),
    ("aws_access_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("github_token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b"),
    ("api_key", r"\bsk-(?:[a-zA-Z]+-)?[A-Za-z0-9_-]{20,}\b"),
    ("google_api_key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("slack_token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ("bearer_token", r"(?i)(?<=\bbearer )[A-Za-z0-9._~+/-]{16,}=*"),
    (
        "credential_assignment",
        r"(?i)(?<=\b(?:password|passwd|secret|token)=)[^\s&\"']{4,}",
    ),
)
_CARD = re.compile(r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])")


def _luhn(digits: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char)
        if index % 2:
            value = value * 2 - 9 if value > 4 else value * 2
        total += value
    return total % 10 == 0


class Redactor:
    def __init__(self, patterns: Iterable[str] = ()) -> None:
        rules: list[tuple[str, re.Pattern[str]]] = []
        for name, pattern in _BUILTIN:
            if name == "credential_assignment":
                # Python lookbehind must be fixed-width, so each keyword gets its own rule.
                for word in ("password", "passwd", "secret", "token"):
                    rules.append((name, re.compile(rf"(?i)(?<=\b{word}=)[^\s&\"']{{4,}}")))
            else:
                rules.append((name, re.compile(pattern)))
        for index, pattern in enumerate(patterns):
            rules.append((f"custom_{index}", re.compile(pattern)))
        self.rules = rules

    def redact_text(self, text: str) -> tuple[str, dict[str, int]]:
        counts: dict[str, int] = {}
        for name, pattern in self.rules:
            text, found = pattern.subn(f"[REDACTED:{name}]", text)
            if found:
                counts[name] = counts.get(name, 0) + found

        def card(match: re.Match[str]) -> str:
            digits = re.sub(r"\D", "", match.group(0))
            if 13 <= len(digits) <= 19 and _luhn(digits):
                counts["payment_card"] = counts.get("payment_card", 0) + 1
                return "[REDACTED:payment_card]"
            return match.group(0)

        return _CARD.sub(card, text), counts

    def redact(self, value: Any, depth: int = 0) -> tuple[Any, dict[str, int]]:
        """Redact every string in a JSON value. Over-deep values are removed, not passed on."""
        if depth > MAX_DEPTH:
            return "[REDACTED:too_deep]", {"too_deep": 1}
        if isinstance(value, str):
            return self.redact_text(value)
        counts: dict[str, int] = {}

        def merge(found: dict[str, int]) -> None:
            for name, count in found.items():
                counts[name] = counts.get(name, 0) + count

        if isinstance(value, list):
            items = []
            for item in value:
                clean, found = self.redact(item, depth + 1)
                merge(found)
                items.append(clean)
            return items, counts
        if isinstance(value, dict):
            mapped: dict[str, Any] = {}
            for key, item in value.items():
                clean, found = self.redact(item, depth + 1)
                merge(found)
                mapped[key] = clean
            return mapped, counts
        return value, counts
