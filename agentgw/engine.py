"""The enforcement pipeline: manifest, policy, provenance, approval, audit, output."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import logging
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agentgw.approvals import ApprovalService, action_hash
from agentgw.audit import AuditLog, AuditUnavailable
from agentgw.canonical import canonical_hash, canonical_json
from agentgw.keys import KeyStore
from agentgw.manifest import ManifestGate
from agentgw.policy import (
    Outcome,
    PolicyEngine,
    PolicyError,
    Reason,
    ToolClass,
    ToolRule,
    get_argument,
    load_policy,
)
from agentgw.proxy.gateway import CallOutcome, ClientSession, ToolRoute
from agentgw.proxy.jsonrpc import RpcError
from agentgw.redaction import Redactor
from agentgw.scanner import scan_tool
from agentgw.taint.provenance import Origin, ProvenanceTracker, Trace, label_matches

log = logging.getLogger("agentgw.engine")

META_DECISION = "agentgw/decision"
META_TRUST = "agentgw/trust"
MAX_MARKED_LABEL = 80
POLICY_CHECK_SECONDS = 1.0


def _mtime(path: Path | None) -> int:
    if path is None:
        return -1
    try:
        return path.stat().st_mtime_ns
    except OSError:
        return -1


def flatten(value: Any, path: str = "", depth: int = 0) -> Iterator[tuple[str, Any]]:
    if depth > 32:
        yield path, "<too deep>"
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from flatten(item, f"{path}.{key}" if path else str(key), depth + 1)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from flatten(item, f"{path}[{index}]", depth + 1)
    else:
        yield path, value


@dataclass
class Decision:
    id: str
    outcome: Outcome
    effective: Outcome
    reasons: list[Reason]
    tool_class: ToolClass
    rule: ToolRule | None = None
    graph: dict[str, Any] = field(default_factory=dict)
    approval_id: str | None = None
    action_hash: str | None = None
    dry_run: bool = False


class GraphBuilder:
    """Builds the source-to-sink graph shown in explanations. It holds no raw values."""

    def __init__(self, tool: str) -> None:
        self.tool = tool
        self.nodes: dict[str, dict[str, Any]] = {
            "sink": {"id": "sink", "type": "sink", "label": tool}
        }
        self.edges: list[dict[str, Any]] = []

    def argument(self, name: str, status: str) -> str:
        node_id = f"arg:{name}"
        current = self.nodes.get(node_id)
        if current is None or status == "blocked":
            self.nodes[node_id] = {
                "id": node_id, "type": "argument", "label": name, "status": status
            }
        if not any(e["from"] == node_id and e["to"] == "sink" for e in self.edges):
            self.edges.append({"from": node_id, "to": "sink", "kind": "argument"})
        return node_id

    def source(self, origin: Origin, target: str, match: str) -> None:
        node_id = f"src:{origin.tool}:{origin.label}"
        self.nodes[node_id] = {
            "id": node_id,
            "type": "source",
            "label": origin.tool,
            "trust": "trusted" if origin.trusted else "untrusted",
            "provenance": origin.label,
            "event": origin.event,
        }
        edge = {"from": node_id, "to": target, "kind": match}
        if edge not in self.edges:
            self.edges.append(edge)

    def exposure(self, item: dict[str, str]) -> None:
        node_id = f"src:{item['tool']}:{item['label']}"
        self.nodes.setdefault(
            node_id,
            {
                "id": node_id,
                "type": "source",
                "label": item["tool"],
                "trust": "untrusted",
                "provenance": item["label"],
                "event": item["event"],
            },
        )
        edge = {"from": node_id, "to": "sink", "kind": "session-taint"}
        if edge not in self.edges:
            self.edges.append(edge)

    def to_dict(self) -> dict[str, Any]:
        return {"nodes": list(self.nodes.values()), "edges": self.edges}


class GatewayEngine:
    """Implements the gateway's Enforcer protocol."""

    def __init__(
        self,
        policy: PolicyEngine,
        gate: ManifestGate | None,
        audit: AuditLog,
        approvals: ApprovalService,
        keys: KeyStore,
        *,
        tracker: ProvenanceTracker | None = None,
        redactor: Redactor | None = None,
        raw_arguments: bool = False,
        mark_untrusted: bool = True,
        enforce_provenance: bool = True,
        policy_path: Path | None = None,
    ) -> None:
        self.policy = policy
        self.gate = gate
        self.audit = audit
        self.approvals = approvals
        self.keys = keys
        self.tracker = tracker or ProvenanceTracker()
        self.redactor = redactor or Redactor()
        self.raw_arguments = raw_arguments
        self.mark_untrusted = mark_untrusted
        self.enforce_provenance = enforce_provenance  # Off only for the benchmark baseline.
        self._last_drift: str | None = None
        # The file the policy came from. When set, edits are picked up without a restart.
        self.policy_path = policy_path
        self._policy_checked = time.monotonic()
        self._policy_stamp = _mtime(policy_path)

    # ------------------------------------------------------------------ tool list

    def on_tools(self, routes: list[ToolRoute]) -> list[ToolRoute]:
        if self.gate is None:
            return routes
        visible = self.gate.filter(routes)
        report = self.gate.report.to_dict()
        digest = canonical_hash(report)
        if digest != self._last_drift:
            self._last_drift = digest
            if not self.gate.report.clean or self.gate.report.collisions:
                by_name = {route.exposed: route for route in routes}
                warnings = {
                    name: [finding.to_dict() for finding in scan_tool(by_name[name].definition)]
                    for name in self.gate.quarantined
                    if name in by_name
                }
                body = {
                    "added": report["added"],
                    "removed": report["removed"],
                    "changed": sorted(report["changed"]),
                    "diff": report["changed"],
                    "collisions": report["collisions"],
                    "scanner": {name: found for name, found in warnings.items() if found},
                }
                try:
                    self.audit.append("manifest_drift", body)
                except AuditUnavailable:
                    log.error("could not record manifest drift")
        return visible

    # ------------------------------------------------------------------ before the call

    def _fingerprint(self, value: Any) -> str:
        # Keyed, because a plain hash of a low-entropy value such as an amount can be reversed.
        data = canonical_json(value)
        return hmac.new(self.keys.secret("audit-fingerprint"), data, hashlib.sha256).hexdigest()

    def _argument_record(self, arguments: dict[str, Any]) -> dict[str, Any]:
        if self.raw_arguments:
            return arguments
        return {name: self._fingerprint(value) for name, value in arguments.items()}

    def _check_provenance(
        self,
        session: ClientSession,
        tool: str,
        rule: ToolRule | None,
        tool_class: ToolClass,
        arguments: dict[str, Any],
        graph: GraphBuilder,
    ) -> list[Reason]:
        scope = session.taint_scope
        reasons: list[Reason] = []

        def deny(code: str, message: str, argument: str | None = None) -> None:
            reasons.append(Reason(code, "provenance", message, Outcome.DENY, argument))

        protected = (
            {name: spec for name, spec in rule.constraints.items() if spec.must_come_from}
            if rule is not None
            else {}
        )
        for name, spec in protected.items():
            present, value = get_argument(arguments, name)
            if not present:
                continue
            labels = spec.must_come_from or []
            values = value if isinstance(value, list) else [value]
            if not values:
                deny("provenance_unknown", f"'{name}' is empty.", name)
                graph.argument(name, "blocked")
                continue
            for item in values:
                trace = self.tracker.trace(scope, name, item)
                accepted = [o for o in trace.origins if label_matches(o.label, labels)]
                node = graph.argument(name, "ok" if accepted else "blocked")
                for origin in trace.origins:
                    graph.source(origin, node, trace.match)
                if accepted:
                    # A value the human typed needs no registry record to vouch for it.
                    declared = any(origin.label == "trusted:user" for origin in accepted)
                    for other in [] if declared else spec.same_record_as or []:
                        found, other_value = get_argument(arguments, other)
                        other_trace = (
                            self.tracker.trace(scope, other, other_value)
                            if found
                            else Trace(other, [], "none")
                        )
                        if not self.tracker.same_record(trace, other_trace, labels):
                            graph.argument(name, "blocked")
                            deny(
                                "record_mismatch",
                                f"'{name}' and '{other}' do not come from the same "
                                f"record in {', '.join(labels)}.",
                                name,
                            )
                elif trace.origins:
                    sources = ", ".join(sorted({o.tool for o in trace.origins}))
                    deny(
                        "provenance_untrusted",
                        f"'{name}' came from {sources}, which is not a permitted source "
                        f"({', '.join(labels)}).",
                        name,
                    )
                else:
                    deny(
                        "provenance_unknown",
                        f"'{name}' has no known source. It must come from "
                        f"{', '.join(labels)}.",
                        name,
                    )
        if tool_class.sink == "external":
            for path, value in flatten(arguments):
                hits = self.tracker.sensitive_in(scope, value)
                if hits:
                    node = graph.argument(path, "blocked")
                    for origin in hits:
                        graph.source(origin, node, "sensitive")
                    sources = ", ".join(sorted({o.tool for o in hits}))
                    deny(
                        "sensitive_to_external",
                        f"'{path}' contains sensitive data from {sources}, and '{tool}' "
                        "sends data outside.",
                        path,
                    )
                elif pieces := self.tracker.reassembled(scope, path, value):
                    node = graph.argument(path, "blocked")
                    for origin in pieces:
                        graph.source(origin, node, "reassembled")
                    sources = ", ".join(sorted({o.tool for o in pieces}))
                    deny(
                        "sensitive_reassembled",
                        f"'{path}' completes sensitive data from {sources} together with "
                        f"earlier messages, and '{tool}' sends data outside.",
                        path,
                    )
        if tool_class.impact == "high":
            if self.tracker.saturated(scope):
                deny("provenance_saturated", "Provenance tracking is full for this session.")
            exposures = self.tracker.exposed(scope)
            if exposures:
                for item in exposures[-5:]:
                    graph.exposure(item)
                sources = ", ".join(sorted({item["tool"] for item in exposures}))
                strict = self.policy.policy.defaults.on_untrusted_session == "deny"
                level = Outcome.DENY if strict else Outcome.APPROVAL
                reasons.append(
                    Reason(
                        "session_tainted",
                        "provenance",
                        f"This session read untrusted content from {sources}, and "
                        f"'{tool}' is high impact.",
                        level,
                    )
                )
        return reasons

    def _blocked_result(self, decision: Decision, tool: str) -> dict[str, Any]:
        lines = [
            f"[AgentGW] "
            f"{'Approval required' if decision.outcome is Outcome.APPROVAL else 'Blocked'}"
            f": {tool}"
        ]
        lines.extend(
            f"- {reason.message}" for reason in decision.reasons
            if reason.outcome is not Outcome.ALLOW
        )
        if decision.approval_id:
            lines.append(
                f"A human must approve request {decision.approval_id}. "
                "Retry the identical call after approval."
            )
        return {
            "content": [{"type": "text", "text": "\n".join(lines)}],
            "isError": True,
            "_meta": {
                META_DECISION: {
                    "id": decision.id,
                    "outcome": decision.outcome.label,
                    "codes": [reason.code for reason in decision.reasons],
                    "approval_id": decision.approval_id,
                }
            },
        }

    def _decide(
        self, session: ClientSession, route: ToolRoute | None, name: str, arguments: dict[str, Any]
    ) -> Decision:
        decision_id = uuid.uuid4().hex
        graph = GraphBuilder(name)
        tool_class = self.policy.classify(name)
        if route is None:
            reason_text = self.gate.quarantined.get(name) if self.gate else None
            code = "quarantined" if reason_text else "unknown_tool"
            message = (
                f"'{name}' is quarantined: {reason_text}."
                if reason_text
                else f"'{name}' is not a known tool."
            )
            reasons = [Reason(code, "manifest", message, Outcome.DENY)]
            return Decision(
                decision_id, Outcome.DENY, Outcome.DENY, reasons, tool_class,
                graph=graph.to_dict(),
            )
        result = self.policy.evaluate(session.agent, session.id, name, arguments)
        provenance = (
            self._check_provenance(session, name, result.rule, result.tool_class, arguments, graph)
            if self.enforce_provenance
            else []
        )
        for path, _ in flatten(arguments):
            top = path.split(".")[0].split("[")[0]
            if f"arg:{top}" not in graph.nodes and f"arg:{path}" not in graph.nodes:
                graph.argument(top, "unchecked")
        reasons = [*result.reasons, *provenance]
        outcome = max([result.outcome, *(reason.outcome for reason in provenance)])
        for reason in reasons:
            if reason.outcome is Outcome.DENY and reason.argument:
                graph.argument(reason.argument, "blocked")
        decision = Decision(
            decision_id, outcome, outcome, reasons, result.tool_class, result.rule,
            graph=graph.to_dict(),
        )
        if self.policy.policy.mode == "dry_run":
            decision.dry_run = True
            decision.effective = Outcome.ALLOW
            return decision
        if outcome is Outcome.APPROVAL:
            tool_hash = self.gate.tool_hash_for(name) if self.gate else None
            digest = action_hash(session.agent, session.taint_scope, name, tool_hash, arguments)
            decision.action_hash = digest
            granted = self.approvals.consume(digest)
            if granted:
                decision.approval_id = granted
                decision.effective = Outcome.ALLOW
                decision.reasons = [
                    *reasons,
                    Reason(
                        "approval_granted", "approval",
                        "A human approved this exact action.", Outcome.ALLOW,
                    ),
                ]
            else:
                decision.approval_id = self.approvals.request(
                    digest, session.agent, session.taint_scope, name, arguments,
                    {
                        "decision_id": decision_id,
                        "impact": result.tool_class.impact,
                        "reasons": [reason.to_dict() for reason in reasons],
                        "graph": decision.graph,
                    },
                )
        return decision

    @staticmethod
    def _risky(decision: Decision) -> bool:
        tool_class = decision.tool_class
        return tool_class.impact != "low" or tool_class.sink != "none"

    def before_call(
        self, session: ClientSession, route: ToolRoute | None, name: str, arguments: dict[str, Any]
    ) -> CallOutcome:
        try:
            self.reload_policy()
            decision = self._decide(session, route, name, arguments)
        except Exception:
            # I8: a failure in any security layer must never let the call through.
            log.exception("enforcement failed for %s", name)
            decision = Decision(
                uuid.uuid4().hex, Outcome.DENY, Outcome.DENY,
                [Reason("engine_error", "engine", "Security check failed.", Outcome.DENY)],
                ToolClass(),
            )
        body = {
            "decision_id": decision.id,
            "agent": session.agent,
            "session": session.id,
            "tool": name,
            "outcome": decision.outcome.label,
            "effective": decision.effective.label,
            "dry_run": decision.dry_run,
            "impact": decision.tool_class.impact,
            "reasons": [reason.to_dict() for reason in decision.reasons],
            "approval_id": decision.approval_id,
            "action_hash": decision.action_hash,
            "graph": decision.graph,
        }
        try:
            body["arguments"] = self._argument_record(arguments)
            self.audit.append("decision", body)
        except (AuditUnavailable, ValueError) as exc:
            log.error("audit unavailable: %s", exc)
            if decision.effective is Outcome.ALLOW and self._risky(decision):
                decision.outcome = decision.effective = Outcome.DENY
                decision.reasons = [
                    Reason(
                        "audit_unavailable", "audit",
                        "The audit log is unavailable, so risky tools are blocked.", Outcome.DENY,
                    )
                ]
        if decision.effective is not Outcome.ALLOW:
            return CallOutcome(forward=False, result=self._blocked_result(decision, name))
        if decision.tool_class.sink == "external":
            for path, value in flatten(arguments):
                self.tracker.record_egress(session.taint_scope, path, value)
        try:
            self.policy.record_use(session.agent, name, decision.rule, arguments)
        except Exception:
            log.exception("usage recording failed for %s", name)
            if decision.rule is not None and (
                decision.rule.rate_limit is not None or decision.rule.spend_limit is not None
            ):
                decision.outcome = Outcome.DENY
                decision.reasons = [
                    Reason("engine_error", "engine", "Usage limits unavailable.", Outcome.DENY)
                ]
                return CallOutcome(forward=False, result=self._blocked_result(decision, name))
        return CallOutcome(forward=True, context=decision)

    # ------------------------------------------------------------------ after the call

    @staticmethod
    def _observable(result: dict[str, Any]) -> dict[str, Any]:
        texts: list[Any] = []
        for item in result.get("content", []) if isinstance(result.get("content"), list) else []:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                texts.append(item["text"])
            elif isinstance(item, dict) and isinstance(item.get("resource"), dict):
                texts.append(item["resource"].get("text"))
        return {"text": texts, "structured": result.get("structuredContent")}

    def _mark(self, result: dict[str, Any], tool: str, labels: list[str]) -> None:
        untrusted = [label for label in labels if not label.startswith("trusted:")]
        meta = dict(result.get("_meta") or {})
        meta[META_TRUST] = {"labels": labels, "untrusted": bool(untrusted)}
        result["_meta"] = meta
        if not (untrusted and self.mark_untrusted):
            return
        content = result.get("content")
        if not isinstance(content, list):
            return
        source = "".join(ch for ch in tool if ch.isalnum() or ch in "._-")[:MAX_MARKED_LABEL]
        for item in content:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                # Neutralize a closing tag so the content cannot escape its marker.
                safe = item["text"].replace("</agentgw-untrusted", "<\\/agentgw-untrusted")
                item["text"] = (
                    f'<agentgw-untrusted source="{source}">\n{safe}\n</agentgw-untrusted>'
                )

    def after_call(
        self,
        session: ClientSession,
        route: ToolRoute,
        arguments: dict[str, Any],
        result: dict[str, Any],
        context: Any,
    ) -> dict[str, Any]:
        decision: Decision | None = context if isinstance(context, Decision) else None
        tool_class = decision.tool_class if decision else self.policy.classify(route.exposed)
        event = decision.id if decision else uuid.uuid4().hex
        clean, redactions = self.redactor.redact(result)
        labels = list(tool_class.output)
        self.tracker.observe(
            session.taint_scope,
            route.exposed,
            event,
            labels,
            self._observable(clean),
            sensitive=tool_class.sensitive,
            sensitive_fields=tool_class.sensitive_fields,
        )
        self._mark(clean, route.exposed, labels)
        try:
            self.audit.append(
                "tool_result",
                {
                    "decision_id": event,
                    "tool": route.exposed,
                    "agent": session.agent,
                    "labels": labels,
                    "is_error": bool(clean.get("isError")),
                    "output_fingerprint": self._fingerprint(clean),
                    "redactions": redactions,
                },
            )
        except (AuditUnavailable, ValueError):
            log.error("could not record tool result for %s", route.exposed)
        output: dict[str, Any] = clean
        return output

    def on_call_failed(
        self, session: ClientSession, route: ToolRoute, error: RpcError, context: Any
    ) -> None:
        event = context.id if isinstance(context, Decision) else None
        try:
            self.audit.append(
                "tool_failed",
                {"decision_id": event, "tool": route.exposed, "code": error.code},
            )
        except AuditUnavailable:
            log.error("could not record tool failure for %s", route.exposed)

    # ------------------------------------------------------------------ user input

    def on_user_input(self, session: ClientSession, text: str) -> dict[str, Any]:
        """Record what the user typed, so values from it count as `trusted:user`."""
        self.reload_policy()
        if not self.policy.policy.defaults.accept_user_input:
            return {
                "accepted": False,
                "values": 0,
                "reason": "The policy does not accept user input (defaults.accept_user_input).",
            }
        event = uuid.uuid4().hex
        try:
            self.audit.append(
                "user_input",
                {
                    "event": event,
                    "agent": session.agent,
                    "session": session.id,
                    "text_fingerprint": self._fingerprint(text),
                    "chars": len(text),
                },
            )
        except (AuditUnavailable, ValueError):
            # Declared values widen what an agent may do, so they need a record first.
            log.error("could not record user input")
            return {"accepted": False, "values": 0, "reason": "The audit log is unavailable."}
        count = self.tracker.declare_user_text(session.taint_scope, text, event)
        return {"accepted": True, "values": count}

    # ------------------------------------------------------------------ policy reload

    def reload_policy(self) -> None:
        """Pick up an edited policy file. An invalid edit keeps the last good policy."""
        path = self.policy_path
        if path is None:
            return
        now = time.monotonic()
        if now - self._policy_checked < POLICY_CHECK_SECONDS:
            return
        self._policy_checked = now
        try:
            stamp = path.stat().st_mtime_ns
        except OSError:
            stamp = -1
        if stamp == self._policy_stamp:
            return
        self._policy_stamp = stamp
        try:
            policy = load_policy(path)
        except PolicyError as exc:
            log.error("policy reload failed, keeping the previous policy: %s", exc)
            with contextlib.suppress(AuditUnavailable):
                self.audit.append("policy_rejected", {"error": str(exc)[:500]})
            return
        self.policy.replace(policy)
        with contextlib.suppress(AuditUnavailable):
            self.audit.append(
                "policy_loaded", {"policy_hash": canonical_hash(policy.model_dump(mode="json"))}
            )

    # ------------------------------------------------------------------ resources and prompts

    def allow_content(self, session: ClientSession, kind: str, server: str, ref: str) -> bool:
        allowed = self.policy.allows_content(session.agent, kind)
        try:
            self.audit.append(
                "content_access",
                {
                    "agent": session.agent,
                    "kind": kind,
                    "server": server,
                    "ref": self._fingerprint(ref),
                    "allowed": allowed,
                },
            )
        except AuditUnavailable:
            log.error("could not record %s access", kind)
            return False
        return allowed

    def after_content(
        self, session: ClientSession, kind: str, server: str, ref: str, result: dict[str, Any]
    ) -> dict[str, Any]:
        clean, _ = self.redactor.redact(result)
        defaults = self.policy.policy.defaults
        label = defaults.resource_label if kind == "resource" else defaults.prompt_label
        payload = clean.get("contents") if kind == "resource" else clean.get("messages")
        self.tracker.observe(
            session.taint_scope, f"{server}:{kind}", uuid.uuid4().hex, [label], payload
        )
        meta = dict(clean.get("_meta") or {})
        meta[META_TRUST] = {"labels": [label], "untrusted": not label.startswith("trusted:")}
        clean["_meta"] = meta
        output: dict[str, Any] = clean
        return output
