"""Tracks where each value came from, per session scope."""

from __future__ import annotations

import fnmatch
import itertools
import json
import re
import threading
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from agentgw.taint.normalize import compact, embedded_forms, match_keys, value_keys

MAX_KEYS_PER_SCOPE = 200_000
MAX_WALK_DEPTH = 64
MIN_SENSITIVE_LENGTH = 6
MAX_SCAN_CHARS = 256 * 1024
_RECORD_IDS = itertools.count(1)  # Unique IDs: a collision could falsely bind two records.

_ACCOUNT = re.compile(r"\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{2,5}){2,8}\b", re.IGNORECASE)
_EXTRACTORS = [
    re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE),
    # The lookbehind keeps this linear on a long run of word characters with no "@".
    re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+"),
    re.compile(r"(?<![\w])[\d০-৯](?:[\d০-৯ .,/-]{1,40})[\d০-৯](?![\w])"),
    re.compile(r"(?:[A-Za-z]:)?[\\/][\w.-]+(?:[\\/][\w.-]+)+"),
    re.compile(r"\b[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)+\b"),
    re.compile(r"\b(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{5,}\b"),
]


@dataclass(frozen=True)
class Origin:
    """One place a value was seen."""

    label: str
    tool: str
    event: str
    record: str  # The object that directly holds this value.
    lineage: tuple[str, ...] = ()  # That object and its parents, up to the nearest list.

    @property
    def trusted(self) -> bool:
        return self.label.startswith("trusted:")

    def to_dict(self) -> dict[str, Any]:
        return {"label": self.label, "tool": self.tool, "event": self.event}


@dataclass
class Trace:
    """The provenance of one argument value."""

    argument: str
    origins: list[Origin]
    match: str

    @property
    def known(self) -> bool:
        return bool(self.origins)


MAX_EGRESS_CHARS = 16 * 1024
MAX_EGRESS_PATHS = 32


def _compact_leaf(value: Any) -> str:
    if value is None or isinstance(value, bool) or not isinstance(value, str | int | float):
        return ""
    return compact(str(value))


@dataclass
class ScopeState:
    keys: dict[str, set[Origin]] = field(default_factory=dict)
    sensitive: dict[str, set[Origin]] = field(default_factory=dict)
    exposures: list[dict[str, str]] = field(default_factory=list)
    saturated: bool = False
    # Compact text already sent to external sinks, per argument path, newest last. Lets
    # AgentGW see a secret that is sent in pieces, at the piece that completes it.
    egress: dict[str, str] = field(default_factory=dict)


def label_matches(label: str, patterns: list[str]) -> bool:
    return any(label == pattern or fnmatch.fnmatchcase(label, pattern) for pattern in patterns)


def extract_tokens(text: str) -> set[str]:
    """Find identifiers, amounts, accounts, URLs, emails and paths inside free text.

    Only the first MAX_SCAN_CHARS are read, so a huge output cannot stall the gateway. This
    fails safe: a value missed here has unknown provenance, and protected sinks deny that.
    """
    text = text[:MAX_SCAN_CHARS]
    tokens: set[str] = set()
    for pattern in _EXTRACTORS:
        for match in pattern.finditer(text):
            token = match.group(0).rstrip(".,;:")
            tokens.add(token)
    # A spaced account can run into the following words, so every prefix is kept.
    for match in _ACCOUNT.finditer(text):
        parts = re.split(r"([ -])", match.group(0))
        for end in range(5, len(parts) + 1, 2):
            tokens.add("".join(parts[:end]))
    return tokens


def _walk(
    value: Any, record: str, key: str | None, depth: int = 0
) -> Iterator[tuple[Any, tuple[str, ...], str | None]]:
    """Yield leaves with the records that contain them.

    A leaf belongs to its object and to enclosing objects up to the nearest list. Crossing a
    list stops the chain, so two rows in one table are never treated as the same record.
    """
    if depth > MAX_WALK_DEPTH:
        return
    if isinstance(value, dict):
        own = f"r{next(_RECORD_IDS)}"
        for name, item in value.items():
            for leaf, chain, leaf_key in _walk(item, own, str(name), depth + 1):
                yield leaf, (*chain, own) if not _crossed(chain, own) else chain, leaf_key
    elif isinstance(value, list):
        for item in value:
            for leaf, chain, leaf_key in _walk(item, f"{record}#", key, depth + 1):
                yield leaf, (*chain, "|"), leaf_key
    else:
        yield value, (), key


def _crossed(chain: tuple[str, ...], _own: str) -> bool:
    return "|" in chain


def _parse_json(text: str) -> Any:
    stripped = text.strip()
    if not stripped or stripped[0] not in "[{":
        return None
    try:
        return json.loads(stripped)
    except (ValueError, RecursionError):
        return None


class ProvenanceTracker:
    """Per-scope store of observed values. Scopes never share state."""

    def __init__(self, *, max_keys: int = MAX_KEYS_PER_SCOPE) -> None:
        self._scopes: dict[str, ScopeState] = {}
        self._lock = threading.RLock()
        self.max_keys = max_keys

    def scope(self, name: str) -> ScopeState:
        with self._lock:
            return self._scopes.setdefault(name, ScopeState())

    def _add(
        self, state: ScopeState, value: Any, origin: Origin, sensitive: bool
    ) -> None:
        for key in value_keys(value):
            if key not in state.keys and len(state.keys) >= self.max_keys:
                state.saturated = True
                return
            state.keys.setdefault(key, set()).add(origin)
            if sensitive and key.startswith("s:") and len(key) - 2 >= MIN_SENSITIVE_LENGTH:
                state.sensitive.setdefault(key[2:], set()).add(origin)
            elif sensitive and key.startswith("n:") and len(key) - 2 >= MIN_SENSITIVE_LENGTH:
                state.sensitive.setdefault(compact(key[2:]), set()).add(origin)

    def _observe_leaf(
        self,
        state: ScopeState,
        leaf: Any,
        chain: tuple[str, ...],
        leaf_key: str | None,
        labels: list[str],
        tool: str,
        event: str,
        sensitive: bool,
        sensitive_fields: set[str],
        fallback: str,
    ) -> None:
        if leaf is None or isinstance(leaf, bool):
            return
        is_sensitive = sensitive or (leaf_key is not None and leaf_key in sensitive_fields)
        lineage = tuple(item for item in chain if item != "|")
        for label in labels:
            # A value outside any object gets a record of its own, so it can never prove
            # that it belongs with another value.
            record = lineage[0] if lineage else f"{fallback}:v{next(_RECORD_IDS)}"
            origin = Origin(label, tool, event, record, lineage or (record,))
            self._add(state, leaf, origin, is_sensitive)
            if isinstance(leaf, str):
                for token in extract_tokens(leaf):
                    if token != leaf:
                        # Tokens from free text have no reliable structure, for the same reason.
                        unique = f"{fallback}:t{next(_RECORD_IDS)}"
                        self._add(
                            state, token, Origin(label, tool, event, unique, (unique,)),
                            is_sensitive,
                        )

    def observe(
        self,
        scope: str,
        tool: str,
        event: str,
        labels: list[str],
        payload: Any,
        *,
        sensitive: bool = False,
        sensitive_fields: list[str] | None = None,
    ) -> None:
        """Record every value in a tool output, with its source labels."""
        fields = set(sensitive_fields or [])
        with self._lock:
            state = self.scope(scope)
            untrusted = [label for label in labels if not label.startswith("trusted:")]
            if untrusted:
                state.exposures.append({"label": untrusted[0], "tool": tool, "event": event})
                del state.exposures[:-50]
            root = f"{event}:{uuid.uuid4().hex[:8]}"
            for leaf, chain, leaf_key in _walk(payload, root, None):
                parsed = _parse_json(leaf) if isinstance(leaf, str) else None
                if parsed is None:
                    self._observe_leaf(
                        state, leaf, chain, leaf_key, labels, tool, event, sensitive, fields, root
                    )
                    continue
                # JSON inside text is read by structure only. Scanning it as flat text too
                # would make unrelated rows look like one record.
                nested_root = f"{root}:json"
                for inner, inner_chain, inner_key in _walk(parsed, nested_root, None):
                    self._observe_leaf(
                        state, inner, inner_chain, inner_key, labels, tool, event,
                        sensitive, fields, nested_root,
                    )

    def declare_user_value(self, scope: str, value: Any, event: str = "user") -> None:
        """Mark a value as supplied by the human user. This is an operator-side API only."""
        with self._lock:
            state = self.scope(scope)
            self._add(state, value, Origin("trusted:user", "user", event, f"user:{event}"), False)

    def declare_user_text(self, scope: str, text: str, event: str) -> int:
        """Mark every identifier, amount, account, address and path in a user message."""
        values = {token for token in extract_tokens(text) if value_keys(token)}
        with self._lock:
            state = self.scope(scope)
            for value in values:
                origin = Origin("trusted:user", "user", event, f"user:{event}")
                self._add(state, value, origin, False)
        return len(values)

    def trace(self, scope: str, argument: str, value: Any) -> Trace:
        with self._lock:
            state = self.scope(scope)
            keys = match_keys(value)
            origins: set[Origin] = set()
            matched = "none"
            for key, kind in keys.items():
                found = state.keys.get(key)
                if found:
                    origins |= found
                    matched = "normalized" if matched == "normalized" else kind
            ordered = sorted(origins, key=lambda o: (o.trusted, o.label, o.tool, o.event, o.record))
            return Trace(argument, ordered, matched)

    def sensitive_in(self, scope: str, value: Any) -> list[Origin]:
        """Find sensitive values inside an argument, including encoded or embedded ones."""
        if isinstance(value, dict | list):
            found: list[Origin] = []
            for leaf, _, _ in _walk(value, "arg", None):
                found.extend(self.sensitive_in(scope, leaf))
            return found
        if value is None or isinstance(value, bool):
            return []
        forms = embedded_forms(str(value))
        # Reversed text is a one-step rewrite that costs an attacker nothing, so it is checked.
        forms |= {form[::-1] for form in forms}
        with self._lock:
            state = self.scope(scope)
            hits: set[Origin] = set()
            for key, origins in state.sensitive.items():
                if any(key in form for form in forms):
                    hits |= origins
            return sorted(hits, key=lambda o: (o.label, o.tool, o.event, o.record))

    def reassembled(self, scope: str, path: str, value: Any) -> list[Origin]:
        """Sensitive values completed by this argument together with earlier sends.

        Earlier text sent through the same argument path of an external sink is joined to the
        new text. Only matches that end inside the new text count, so a send made before the
        secret was ever read cannot block later, unrelated messages.
        """
        current = _compact_leaf(value)
        if not current:
            return []
        with self._lock:
            state = self.scope(scope)
            earlier = state.egress.get(path, "")
            hits: set[Origin] = set()
            for key, origins in state.sensitive.items():
                if len(key) < 2 or key in current:
                    continue  # A whole value inside one message is sensitive_in's job.
                if key in earlier[-(len(key) - 1):] + current:
                    hits |= origins
            return sorted(hits, key=lambda o: (o.label, o.tool, o.event, o.record))

    def record_egress(self, scope: str, path: str, value: Any) -> None:
        """Remember text that was allowed out through an external sink."""
        text = _compact_leaf(value)
        if not text:
            return
        with self._lock:
            state = self.scope(scope)
            if path not in state.egress and len(state.egress) >= MAX_EGRESS_PATHS:
                state.egress.pop(next(iter(state.egress)))
            state.egress[path] = (state.egress.get(path, "") + text)[-MAX_EGRESS_CHARS:]

    def exposed(self, scope: str) -> list[dict[str, str]]:
        with self._lock:
            return list(self.scope(scope).exposures)

    def saturated(self, scope: str) -> bool:
        with self._lock:
            return self.scope(scope).saturated

    def same_record(self, first: Trace, second: Trace, labels: list[str]) -> bool:
        """True if both values were seen in one trusted record with a permitted label.

        One value's holder must be the other's holder or a parent of it. A shared distant
        parent is not enough, because a map of suppliers is one object holding many records.
        """
        left = [o for o in first.origins if label_matches(o.label, labels)]
        right = [o for o in second.origins if label_matches(o.label, labels)]
        return any(a.record in b.lineage or b.record in a.lineage for a in left for b in right)
