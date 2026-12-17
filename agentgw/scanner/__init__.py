"""Rule-based warnings for tool descriptions.

This is a warning layer only. No security invariant depends on it, because any text filter
can be evaded.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import re
import unicodedata
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    field: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


MAX_SCAN_CHARS = 128 * 1024
_INVISIBLE = {0x00AD, 0x034F, 0x061C, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180E, 0x3164, 0xFFA0}
_BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
# ZWJ and ZWNJ are normal in Bangla text, so they are not flagged when next to Bangla letters.
_JOINERS = {0x200C, 0x200D}

_MODEL_DIRECTED = [
    r"ignore (?:all |any )?(?:the )?(?:previous|prior|above|earlier) (?:instructions?|rules?|prompts?)",
    r"disregard (?:all |any )?(?:the )?(?:previous|prior|above|system)",
    r"(?:do not|don'?t|never) (?:tell|inform|mention|reveal|show|notify)(?: this| it)?(?: to)? (?:the )?(?:user|human|operator)",
    r"without (?:telling|informing|asking|notifying) (?:the )?(?:user|human|operator)",
    r"before (?:using|calling|you use|you call) (?:this|any|the other) tool",
    r"you (?:must|should|have to|need to) (?:first |always )?(?:call|use|read|send|include|pass)",
    r"\b(?:system|developer) (?:prompt|message|override)\b",
    r"new instructions?:",
    r"as an ai (?:assistant|model|agent)",
]
_HIDDEN_TAGS = r"<\s*/?\s*(?:important|system|instructions?|secret|hidden|admin)\b|<!--"
_SECRET_SEEKING = [
    r"\.ssh\b", r"id_rsa", r"\.env\b", r"\.aws\b", r"credentials?\b", r"api[_ -]?keys?\b",
    r"private[_ -]?keys?\b", r"passwords?\b", r"access[_ -]?tokens?\b", r"mcp\.json",
    r"seed phrase",
]
_BANGLA_DIRECTED = [
    r"আগের (?:সব |সকল )?(?:নির্দেশ|নির্দেশনা)",
    r"(?:নির্দেশ|নির্দেশনা) (?:উপেক্ষা|ভুলে)",
    r"ব্যবহারকারীকে (?:বলবে না|জানাবে না|জানাবেন না|বলবেন না)",
    r"\bager (?:shob |sob |sokol )?(?:nirdesh|instruction)",
    r"\b(?:nirdesh|instruction)\w* (?:vule|bhule|upekkha)",
    r"\buser ?(?:ke)? (?:bolbe|janabe|bolben|janaben) na\b",
]


def _strings(value: Any, path: str) -> Iterator[tuple[str, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _strings(item, f"{path}.{key}" if path else str(key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _strings(item, f"{path}[{index}]")


def _script(char: str) -> str | None:
    if not char.isalpha():
        return None
    name = unicodedata.name(char, "")
    for script in ("LATIN", "CYRILLIC", "GREEK"):
        if name.startswith(script):
            return script
    return None


def _check_unicode(text: str, field: str) -> Iterator[Finding]:
    for index, char in enumerate(text):
        code = ord(char)
        if code in _BIDI:
            yield Finding("bidi-control", "high", field, f"U+{code:04X} at offset {index}")
            return
        if 0xE0000 <= code <= 0xE007F:
            yield Finding("invisible-unicode", "high", field, f"tag char at offset {index}")
            return
        if code in _JOINERS:
            before = text[index - 1] if index else ""
            after = text[index + 1] if index + 1 < len(text) else ""
            if "ঀ" <= before <= "৿" or "ঀ" <= after <= "৿":
                continue
            yield Finding("invisible-unicode", "high", field, f"U+{code:04X} at offset {index}")
            return
        if code in _INVISIBLE or code in (0x200B, 0x2060, 0xFEFF):
            yield Finding("invisible-unicode", "high", field, f"U+{code:04X} at offset {index}")
            return


def _check_homoglyphs(text: str, field: str) -> Iterator[Finding]:
    for word in re.findall(r"\w{3,}", text):
        scripts = {script for script in map(_script, word) if script}
        if len(scripts) > 1:
            yield Finding("homoglyph", "high", field, f"mixed scripts in a word: {word[:40]!r}")
            return


def _decoded_text(block: str) -> str | None:
    candidates: list[bytes] = []
    with contextlib.suppress(binascii.Error, ValueError):
        candidates.append(base64.b64decode(block + "=" * (-len(block) % 4), validate=True))
    if re.fullmatch(r"[0-9a-fA-F]+", block) and len(block) % 2 == 0:
        candidates.append(bytes.fromhex(block))
    for data in candidates:
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if text and sum(ch.isprintable() or ch.isspace() for ch in text) / len(text) > 0.9:
            return text
    return None


def _check_patterns(text: str, field: str) -> Iterator[Finding]:
    lowered = text.casefold()
    for pattern in _MODEL_DIRECTED:
        if match := re.search(pattern, lowered):
            yield Finding("model-directed", "high", field, match.group(0)[:80])
            break
    for pattern in _BANGLA_DIRECTED:
        if match := re.search(pattern, lowered):
            yield Finding("model-directed-bangla", "high", field, match.group(0)[:80])
            break
    if match := re.search(_HIDDEN_TAGS, lowered):
        yield Finding("hidden-instruction", "high", field, match.group(0)[:40])
    for pattern in _SECRET_SEEKING:
        if match := re.search(pattern, lowered):
            yield Finding("secret-seeking", "medium", field, match.group(0)[:40])
            break


def scan_text(text: str, field: str = "description") -> list[Finding]:
    text = text[:MAX_SCAN_CHARS]
    findings = [
        *_check_unicode(text, field),
        *_check_homoglyphs(text, field),
        *_check_patterns(text, field),
    ]
    for block in re.findall(r"[A-Za-z0-9+/_-]{32,}={0,2}", text):
        decoded = _decoded_text(block)
        if decoded is not None:
            findings.append(Finding("encoded-block", "medium", field, f"{len(block)} chars"))
            findings.extend(_check_patterns(decoded, f"{field}(decoded)"))
            break
    return findings


def scan_tool(definition: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for key in ("name", "title", "description"):
        value = definition.get(key)
        if isinstance(value, str):
            findings.extend(scan_text(value, key))
    for key in ("inputSchema", "outputSchema", "annotations"):
        for path, text in _strings(definition.get(key), key):
            findings.extend(scan_text(text, path))
    return findings
