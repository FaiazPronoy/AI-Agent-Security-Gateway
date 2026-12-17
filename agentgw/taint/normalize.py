"""Value normalization, so simple rewrites cannot break provenance matching."""

from __future__ import annotations

import base64
import binascii
import contextlib
import html
import re
import unicodedata
from decimal import Decimal, InvalidOperation
from urllib.parse import unquote

BANGLA_DIGITS = str.maketrans("০১২৩৪৫৬৭৮৯", "0123456789")
CONFUSABLES = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
        "ѕ": "s", "ј": "j", "һ": "h", "ԁ": "d", "ο": "o", "α": "a", "ι": "i", "κ": "k",
        "ρ": "p", "τ": "t", "υ": "u", "ν": "v",
    }
)
_NUMBER = re.compile(r"[+-]?(?:\d+(?:\.\d+)?|\.\d+)")
_GROUPED = re.compile(r"[+-]?\d{1,3}(?:,\d{2,3})+(?:\.\d+)?")
_ENCODED_TOKEN = re.compile(r"(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9+/_.~-]){8,}={0,2}")
MIN_NUMBER_DIGITS = 3
MIN_TEXT_LENGTH = 4


def clean(text: str) -> str:
    """Apply Unicode compatibility folding and remove invisible format characters."""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    return text.translate(BANGLA_DIGITS).translate(CONFUSABLES).casefold()


def compact(text: str) -> str:
    """Keep only letters, digits and combining marks, which removes separators and case."""
    return "".join(
        ch for ch in clean(text) if ch.isalnum() or unicodedata.category(ch).startswith("M")
    )


def number_key(value: object) -> str | None:
    """Canonicalize a number. Strings with leading zeros are identifiers, not numbers."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        text = repr(value)
    elif isinstance(value, str):
        text = clean(value).strip()
        if _GROUPED.fullmatch(text):
            text = text.replace(",", "")
        if not _NUMBER.fullmatch(text):
            return None
        digits = text.lstrip("+-")
        if len(digits) > 1 and digits[0] == "0" and digits[1] != ".":
            return None
    else:
        return None
    try:
        number = Decimal(text)
    except InvalidOperation:
        return None
    if not number.is_finite():
        return None
    if number == 0:
        return "n:0"
    return "n:" + format(number.normalize(), "f")


def _decoded_once(text: str) -> set[str]:
    out: set[str] = set()
    if "%" in text:
        out.add(unquote(text))
    if "&" in text:
        out.add(html.unescape(text))
    stripped = text.strip()
    if len(stripped) >= 8 and len(stripped) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", stripped):
        with contextlib.suppress(ValueError):
            out.add(bytes.fromhex(stripped).decode("utf-8"))
    if len(stripped) >= 8 and re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", stripped):
        candidate = stripped.replace("-", "+").replace("_", "/").rstrip("=")
        candidate += "=" * (-len(candidate) % 4)
        with contextlib.suppress(binascii.Error, ValueError):
            decoded = base64.b64decode(candidate, validate=True).decode("utf-8")
            if decoded and all(ch.isprintable() or ch.isspace() for ch in decoded):
                out.add(decoded)
    out.discard(text)
    return out


def decoded_variants(text: str, depth: int = 2) -> set[str]:
    """Return text decoded through URL, HTML, hex and Base64, up to `depth` layers."""
    seen: set[str] = set()
    frontier = {text}
    for _ in range(depth):
        next_frontier: set[str] = set()
        for item in frontier:
            next_frontier |= _decoded_once(item) - seen
        seen |= next_frontier
        frontier = next_frontier
        if not frontier:
            break
    return seen


def is_trackable(key: str) -> bool:
    if key.startswith("n:"):
        return sum(ch.isdigit() for ch in key) >= MIN_NUMBER_DIGITS
    return len(key) > 2 + MIN_TEXT_LENGTH - 1


def value_keys(value: object) -> set[str]:
    """Return the normalized match keys for a single value, without decoding."""
    keys: set[str] = set()
    if (number := number_key(value)) is not None:
        keys.add(number)
    if isinstance(value, str):
        if text := compact(value):
            keys.add("s:" + text)
    elif isinstance(value, int | float) and not isinstance(value, bool):
        keys.add("s:" + compact(str(value)))
    return {key for key in keys if is_trackable(key)}


def match_keys(value: object) -> dict[str, str]:
    """Return each key for a value and how it was derived: exact, normalized or decoded."""
    out: dict[str, str] = {}
    if isinstance(value, str):
        for variant in decoded_variants(value):
            for key in value_keys(variant):
                out[key] = "decoded"
    for key in value_keys(value):
        out[key] = "normalized"
    return out


def embedded_forms(text: str) -> set[str]:
    """Return compact forms of the text and of any encoded tokens inside it."""
    forms = {compact(text)}
    for variant in decoded_variants(text):
        forms.add(compact(variant))
    for token in _ENCODED_TOKEN.findall(text):
        for variant in decoded_variants(token):
            forms.add(compact(variant))
    forms.discard("")
    return forms
