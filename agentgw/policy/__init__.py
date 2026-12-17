"""Default-deny policy engine. Every decision carries reasons a human can read."""

from __future__ import annotations

import fnmatch
import posixpath
import re
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from enum import IntEnum
from pathlib import Path
from typing import Any, Literal
from urllib.parse import unquote, urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from agentgw.store import Store
from agentgw.taint.normalize import clean

DecisionName = Literal["allow", "approval", "deny"]
Impact = Literal["low", "medium", "high"]


class Outcome(IntEnum):
    """Ordered by strictness, so the strictest of several results is simply max()."""

    ALLOW = 0
    APPROVAL = 1
    DENY = 2

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, name: str) -> Outcome:
        return cls[name.upper()]


class PolicyError(ValueError):
    """The policy file is invalid."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Constraint(_Strict):
    max: float | None = None
    min: float | None = None
    currency: str | None = None
    currency_field: str = "currency"
    enum: list[Any] | None = None
    pattern: str | None = None
    path_prefixes: list[str] | None = None
    domains: list[str] | None = None
    must_come_from: list[str] | None = None
    same_record_as: list[str] | None = None
    optional: bool = False
    # What a failed value check leads to. "approval" asks a person instead of refusing,
    # for example for a recipient outside the usual domains. Provenance rules always deny.
    on_fail: Literal["deny", "approval"] = "deny"

    @field_validator("pattern")
    @classmethod
    def _compiles(cls, value: str | None) -> str | None:
        if value is not None:
            re.compile(value)
        return value


class RateLimit(_Strict):
    max: int = Field(ge=0)
    per_seconds: float = Field(gt=0)


class SpendLimit(_Strict):
    field: str
    max: float = Field(ge=0)
    per_seconds: float = Field(gt=0)


class TimeWindow(_Strict):
    days: list[Literal["mon", "tue", "wed", "thu", "fri", "sat", "sun"]] | None = None
    start: str = "00:00"
    end: str = "23:59"
    utc_offset: str = "+06:00"

    @field_validator("start", "end")
    @classmethod
    def _clock(cls, value: str) -> str:
        if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", value):
            raise ValueError("time must be HH:MM")
        return value

    @field_validator("utc_offset")
    @classmethod
    def _offset(cls, value: str) -> str:
        if not re.fullmatch(r"[+-](0\d|1[0-4]):[0-5]\d", value):
            raise ValueError("offset must look like +06:00")
        return value


class ToolRule(_Strict):
    decision: DecisionName = "allow"
    constraints: dict[str, Constraint] = Field(default_factory=dict)
    allowed_args: list[str] | None = None
    rate_limit: RateLimit | None = None
    spend_limit: SpendLimit | None = None
    time_window: TimeWindow | None = None

    @model_validator(mode="before")
    @classmethod
    def _shorthand(cls, value: Any) -> Any:
        return {"decision": value} if isinstance(value, str) else value


class SessionRules(_Strict):
    tools: dict[str, ToolRule] = Field(default_factory=dict)


class AgentPolicy(_Strict):
    tools: dict[str, ToolRule] = Field(default_factory=dict)
    resources: Literal["allow", "deny"] = "deny"
    prompts: Literal["allow", "deny"] = "deny"
    sessions: dict[str, SessionRules] = Field(default_factory=dict)


class ToolClass(_Strict):
    output: list[str] = Field(default_factory=lambda: ["untrusted:unclassified"])
    sensitive: bool = False
    sensitive_fields: list[str] = Field(default_factory=list)
    sink: Literal["none", "internal", "external"] = "none"
    impact: Impact = "low"


class Defaults(_Strict):
    on_untrusted_session: Literal["approval", "deny"] = "approval"
    resource_label: str = "untrusted:resource"
    prompt_label: str = "untrusted:prompt"
    # Lets the client host send the user's own words with `agentgw/userInput`, so values the
    # user typed count as `trusted:user`. Off by default: turn it on only when the host,
    # not the model, controls that channel.
    accept_user_input: bool = False


class Policy(_Strict):
    version: Literal[1] = 1
    mode: Literal["enforce", "dry_run"] = "enforce"
    defaults: Defaults = Defaults()
    classification: dict[str, ToolClass] = Field(default_factory=dict)
    agents: dict[str, AgentPolicy] = Field(default_factory=dict)


def load_policy(path: Path) -> Policy:
    try:
        return parse_policy(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise PolicyError(f"cannot read policy: {path}") from exc


def parse_policy(text: str) -> Policy:
    try:
        data = yaml.safe_load(text)
        if not isinstance(data, dict):
            raise PolicyError("policy must be a YAML mapping")
        return Policy.model_validate(data)
    except (yaml.YAMLError, ValidationError, re.error, RecursionError) as exc:
        raise PolicyError(f"invalid policy: {exc}") from exc


@dataclass(frozen=True)
class Reason:
    code: str
    layer: str
    message: str
    outcome: Outcome
    argument: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "layer": self.layer,
            "message": self.message,
            "outcome": self.outcome.label,
            "argument": self.argument,
        }


@dataclass
class PolicyResult:
    outcome: Outcome
    reasons: list[Reason] = field(default_factory=list)
    rule: ToolRule | None = None
    tool_class: ToolClass = field(default_factory=ToolClass)


def get_argument(arguments: dict[str, Any], path: str) -> tuple[bool, Any]:
    """Read a dotted argument path."""
    if path in arguments:
        return True, arguments[path]
    current: Any = arguments
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return False, None
        current = current[part]
    return True, current


def parse_amount(value: Any) -> Decimal | None:
    """Parse an amount, including grouped and Bangla digits. Returns None if not a number."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        text = repr(value)
    elif isinstance(value, str):
        text = clean(value).strip().replace(",", "")
        if not re.fullmatch(r"[+-]?(\d+(\.\d*)?|\.\d+)", text):
            return None
    else:
        return None
    try:
        amount = Decimal(text)
    except InvalidOperation:
        return None
    return amount if amount.is_finite() else None


def path_allowed(value: str, prefixes: list[str]) -> bool:
    decoded = value
    for _ in range(3):
        next_value = unquote(decoded)
        if next_value == decoded:
            break
        decoded = next_value
    if "\x00" in decoded:
        return False
    normalized = decoded.replace("\\", "/")
    if ".." in normalized.split("/"):
        return False
    resolved = posixpath.normpath(normalized)
    for prefix in prefixes:
        base = posixpath.normpath(prefix.replace("\\", "/"))
        if resolved == base or resolved.startswith(base.rstrip("/") + "/"):
            return True
    return False


def host_of(value: str) -> str | None:
    text = value.strip()
    if "://" not in text and "@" in text:
        local, _, domain = text.rpartition("@")
        if not local or "@" in local or not domain or any(ch in domain for ch in "/\\?#: "):
            return None
        host = domain
    else:
        target = text if "://" in text else f"//{text}"
        if "\\" in target:
            return None
        try:
            parts = urlsplit(target)
            host = parts.hostname or ""
        except ValueError:
            return None
        if parts.username is not None or parts.password is not None:
            return None
    host = host.rstrip(".").lower()
    if not host or not host.isascii():
        return None
    return host


def domain_allowed(value: str, domains: list[str]) -> bool:
    host = host_of(value)
    if host is None:
        return False
    for domain in domains:
        allowed = domain.lower().lstrip(".")
        if host == allowed or host.endswith("." + allowed):
            return True
    return False


def _in_enum(value: Any, allowed: list[Any]) -> bool:
    """Membership where true is not 1 and false is not 0, unlike Python's `in`."""
    return any(
        isinstance(value, bool) == isinstance(item, bool) and value == item for item in allowed
    )


def _check_constraint(
    name: str, spec: Constraint, value: Any, arguments: dict[str, Any]
) -> str | None:
    """Return a reason the value breaks the constraint, or None if it passes."""
    if spec.max is not None or spec.min is not None:
        amount = parse_amount(value)
        if amount is None:
            return f"'{name}' is not a valid number"
        if spec.max is not None and amount > Decimal(str(spec.max)):
            return f"'{name}' exceeds the maximum of {spec.max:g}"
        if spec.min is not None and amount < Decimal(str(spec.min)):
            return f"'{name}' is below the minimum of {spec.min:g}"
    if spec.currency is not None:
        currency = arguments.get(spec.currency_field)
        if not isinstance(currency, str) or currency.strip().upper() != spec.currency.upper():
            return f"'{spec.currency_field}' must be {spec.currency}"
    if spec.enum is not None and not _in_enum(value, spec.enum):
        return f"'{name}' is not one of the permitted values"
    if spec.pattern is not None and (
        not isinstance(value, str) or re.fullmatch(spec.pattern, value) is None
    ):
        return f"'{name}' does not match the required format"
    if spec.path_prefixes is not None and (
        not isinstance(value, str) or not path_allowed(value, spec.path_prefixes)
    ):
        return f"'{name}' is outside the allowed paths"
    if spec.domains is not None:
        values = value if isinstance(value, list) else [value]
        if not values or not all(
            isinstance(item, str) and domain_allowed(item, spec.domains) for item in values
        ):
            return f"'{name}' is outside the allowed domains"
    return None


def _in_window(window: TimeWindow, now: datetime) -> bool:
    sign = 1 if window.utc_offset[0] == "+" else -1
    hours, minutes = window.utc_offset[1:].split(":")
    offset = timezone(sign * timedelta(hours=int(hours), minutes=int(minutes)))
    local = now.astimezone(offset)
    if window.days is not None:
        day = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")[local.weekday()]
        if day not in window.days:
            return False
    clock = local.strftime("%H:%M")
    if window.start <= window.end:
        return window.start <= clock <= window.end
    return clock >= window.start or clock <= window.end


class UsageLedger:
    """Durable rate and spend counters, so that a restart does not reset the limits."""

    def __init__(self, store: Store) -> None:
        self.store = store

    def totals(self, agent: str, tool: str, since: float) -> tuple[int, float]:
        with self.store.lock:
            row = self.store.db.execute(
                "SELECT COUNT(*) AS n, COALESCE(SUM(amount), 0) AS total FROM usage "
                "WHERE agent=? AND tool=? AND ts>=?",
                (agent, tool, since),
            ).fetchone()
        return int(row["n"]), float(row["total"])

    def record(self, agent: str, tool: str, ts: float, amount: float) -> None:
        with self.store.lock:
            self.store.db.execute(
                "INSERT INTO usage(agent, tool, ts, amount) VALUES (?, ?, ?, ?)",
                (agent, tool, ts, amount),
            )


class PolicyEngine:
    def __init__(self, policy: Policy, ledger: UsageLedger) -> None:
        self._policy = policy
        self.ledger = ledger
        self._lock = threading.Lock()

    @property
    def policy(self) -> Policy:
        return self._policy

    def replace(self, policy: Policy) -> None:
        with self._lock:
            self._policy = policy

    def classify(self, tool: str) -> ToolClass:
        policy = self._policy
        if tool in policy.classification:
            return policy.classification[tool]
        matches = [p for p in policy.classification if fnmatch.fnmatchcase(tool, p)]
        if matches:
            return policy.classification[max(matches, key=len)]
        return ToolClass()

    @staticmethod
    def _matching(rules: dict[str, ToolRule], tool: str) -> list[tuple[str, ToolRule]]:
        return [
            (pattern, rule)
            for pattern, rule in rules.items()
            if pattern == tool or fnmatch.fnmatchcase(tool, pattern)
        ]

    def evaluate(
        self,
        agent: str,
        session: str,
        tool: str,
        arguments: dict[str, Any],
        now: datetime | None = None,
    ) -> PolicyResult:
        policy = self._policy
        tool_class = self.classify(tool)
        current = now or datetime.now(UTC)
        agent_policy = policy.agents.get(agent)
        if agent_policy is None:
            return PolicyResult(
                Outcome.DENY,
                [Reason("unknown_agent", "policy", f"No policy for '{agent}'.", Outcome.DENY)],
                tool_class=tool_class,
            )
        matched = self._matching(agent_policy.tools, tool)
        if not matched:
            reason = Reason(
                "default_deny", "policy", f"No rule allows '{tool}' for '{agent}'.", Outcome.DENY
            )
            return PolicyResult(Outcome.DENY, [reason], tool_class=tool_class)
        for pattern, rule in matched:
            if rule.decision == "deny":
                reason = Reason(
                    "explicit_deny", "policy", f"Rule '{pattern}' denies this tool.", Outcome.DENY
                )
                return PolicyResult(Outcome.DENY, [reason], rule, tool_class)
        # An exact rule beats a wildcard. Otherwise the longest pattern is the most specific.
        selected = max(matched, key=lambda item: (item[0] == tool, len(item[0])))
        rule = selected[1]
        rules = [(selected[0], rule)]
        for session_pattern, overlay in agent_policy.sessions.items():
            if fnmatch.fnmatchcase(session, session_pattern):
                rules.extend(self._matching(overlay.tools, tool))

        reasons: list[Reason] = []
        outcome = Outcome.ALLOW
        for pattern, active in rules:
            decided = Outcome.parse(active.decision)
            if decided is Outcome.APPROVAL:
                reasons.append(
                    Reason(
                        "approval_required", "policy",
                        f"Rule '{pattern}' requires human approval.", Outcome.APPROVAL,
                    )
                )
            elif decided is Outcome.DENY:
                reasons.append(
                    Reason(
                        "explicit_deny", "policy",
                        f"Session rule '{pattern}' denies this tool.", Outcome.DENY,
                    )
                )
            outcome = max(outcome, decided)
            reasons.extend(self._check_rule(agent, tool, active, arguments, current))
        if reasons:
            outcome = max([outcome, *(reason.outcome for reason in reasons)])
        else:
            reasons.append(
                Reason("rule_allow", "policy", f"Rule '{selected[0]}' allows it.", Outcome.ALLOW)
            )
        return PolicyResult(outcome, reasons, rule, tool_class)

    def _check_rule(
        self,
        agent: str,
        tool: str,
        rule: ToolRule,
        arguments: dict[str, Any],
        now: datetime,
    ) -> list[Reason]:
        reasons: list[Reason] = []

        def deny(code: str, message: str, argument: str | None = None) -> None:
            reasons.append(Reason(code, "policy", message, Outcome.DENY, argument))

        permitted = set(rule.constraints) | set(rule.allowed_args or [])
        for spec in rule.constraints.values():
            if spec.currency is not None:
                permitted.add(spec.currency_field)
        top_level = {name.split(".")[0] for name in permitted}
        if rule.constraints or rule.allowed_args is not None:
            for name in arguments:
                if name not in permitted and name not in top_level:
                    deny("unexpected_argument", f"Argument '{name}' is not permitted.", name)
        for name, spec in rule.constraints.items():
            present, value = get_argument(arguments, name)
            if not present:
                if not spec.optional:
                    deny("missing_argument", f"Protected argument '{name}' is missing.", name)
                continue
            if problem := _check_constraint(name, spec, value, arguments):
                message = problem[0].upper() + problem[1:] + "."
                if spec.on_fail == "approval":
                    reasons.append(
                        Reason(
                            "constraint_needs_approval", "policy",
                            f"{message} A person must confirm it.", Outcome.APPROVAL, name,
                        )
                    )
                else:
                    deny("constraint_failed", message, name)
        if rule.time_window is not None and not _in_window(rule.time_window, now):
            deny("outside_time_window", "This tool is not allowed at this time.")
        stamp = now.timestamp()
        if rule.rate_limit is not None:
            count, _ = self.ledger.totals(agent, tool, stamp - rule.rate_limit.per_seconds)
            if count >= rule.rate_limit.max:
                deny(
                    "rate_limited",
                    f"Rate limit of {rule.rate_limit.max} per "
                    f"{rule.rate_limit.per_seconds:g}s reached.",
                )
        if rule.spend_limit is not None:
            present, raw = get_argument(arguments, rule.spend_limit.field)
            amount = parse_amount(raw) if present else None
            if amount is None or amount < 0:
                deny(
                    "spend_unmeasurable",
                    f"Spend field '{rule.spend_limit.field}' is not a valid amount.",
                    rule.spend_limit.field,
                )
            else:
                _, spent = self.ledger.totals(agent, tool, stamp - rule.spend_limit.per_seconds)
                if Decimal(str(spent)) + amount > Decimal(str(rule.spend_limit.max)):
                    deny(
                        "spend_limit",
                        f"Spend limit of {rule.spend_limit.max:g} would be exceeded.",
                        rule.spend_limit.field,
                    )
        return reasons

    def record_use(
        self,
        agent: str,
        tool: str,
        rule: ToolRule | None,
        arguments: dict[str, Any],
        now: datetime | None = None,
    ) -> None:
        if rule is None or (rule.rate_limit is None and rule.spend_limit is None):
            return
        amount = Decimal(0)
        if rule.spend_limit is not None:
            _, raw = get_argument(arguments, rule.spend_limit.field)
            amount = parse_amount(raw) or Decimal(0)
        self.ledger.record(agent, tool, (now or datetime.now(UTC)).timestamp(), float(amount))

    def allows_content(self, agent: str, kind: str) -> bool:
        agent_policy = self._policy.agents.get(agent)
        if agent_policy is None:
            return False
        return (agent_policy.resources if kind == "resource" else agent_policy.prompts) == "allow"


def run_policy_tests(engine: PolicyEngine, text: str) -> list[dict[str, Any]]:
    """Run YAML policy test cases. Static checks only; provenance is covered by the engine."""
    data = yaml.safe_load(text)
    if not isinstance(data, dict) or not isinstance(data.get("cases"), list):
        raise PolicyError("policy test file needs a 'cases' list")
    results: list[dict[str, Any]] = []
    for index, case in enumerate(data["cases"]):
        result = engine.evaluate(
            str(case["agent"]),
            str(case.get("session", "test")),
            str(case["tool"]),
            dict(case.get("arguments") or {}),
        )
        expected = str(case["expect"])
        results.append(
            {
                "name": case.get("name", f"case-{index}"),
                "expected": expected,
                "actual": result.outcome.label,
                "passed": result.outcome.label == expected,
                "reasons": [reason.message for reason in result.reasons],
            }
        )
    return results
