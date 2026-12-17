"""Signed tool manifests, drift detection and quarantine."""

from __future__ import annotations

import json
import unicodedata
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from agentgw.canonical import canonical_hash, canonical_json
from agentgw.keys import key_id, public_key_b64, sign_b64, verify_b64
from agentgw.proxy.gateway import ToolRoute

MANIFEST_VERSION = 1


class ManifestError(ValueError):
    """The manifest is missing, malformed or has an invalid signature."""


def tool_hash(definition: dict[str, Any]) -> str:
    """Hash the whole definition, so that an unknown future field cannot change unnoticed."""
    return canonical_hash(definition)


def build_manifest(
    routes: list[ToolRoute], key: Ed25519PrivateKey, *, created_at: str | None = None
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "version": MANIFEST_VERSION,
        "created_at": created_at or datetime.now(UTC).isoformat(timespec="seconds"),
        "key_id": key_id(key.public_key()),
        "tools": {
            route.exposed: {
                "server": route.server,
                "hash": tool_hash(route.definition),
                "definition": route.definition,
            }
            for route in sorted(routes, key=lambda item: item.exposed)
        },
    }
    return {**body, "signature": sign_b64(key, canonical_json(body))}


def verify_manifest(manifest: dict[str, Any], key: Ed25519PublicKey) -> None:
    if not isinstance(manifest, dict) or manifest.get("version") != MANIFEST_VERSION:
        raise ManifestError("unsupported manifest")
    signature = manifest.get("signature")
    if not isinstance(signature, str):
        raise ManifestError("manifest has no signature")
    body = {name: value for name, value in manifest.items() if name != "signature"}
    if not verify_b64(key, signature, canonical_json(body)):
        raise ManifestError("manifest signature is invalid")
    tools = manifest.get("tools")
    if not isinstance(tools, dict):
        raise ManifestError("manifest has no tools")
    for name, entry in tools.items():
        if tool_hash(entry["definition"]) != entry["hash"]:
            raise ManifestError(f"manifest entry for {name} is inconsistent")


def save_manifest(manifest: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    temporary.replace(path)


def load_manifest(path: Path, key: Ed25519PublicKey) -> dict[str, Any]:
    try:
        manifest: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ManifestError(f"cannot read manifest: {path}") from exc
    verify_manifest(manifest, key)
    return manifest


def manifest_public_key_b64(key: Ed25519PublicKey) -> str:
    return public_key_b64(key)


def diff_values(old: Any, new: Any, path: str = "") -> list[dict[str, Any]]:
    """Return a field-level diff between two JSON values."""
    if isinstance(old, dict) and isinstance(new, dict):
        changes: list[dict[str, Any]] = []
        for key in sorted(set(old) | set(new)):
            child = f"{path}.{key}" if path else key
            if key not in old:
                changes.append({"path": child, "change": "added", "new": new[key]})
            elif key not in new:
                changes.append({"path": child, "change": "removed", "old": old[key]})
            else:
                changes.extend(diff_values(old[key], new[key], child))
        return changes
    if isinstance(old, list) and isinstance(new, list) and len(old) == len(new):
        out: list[dict[str, Any]] = []
        for index, (left, right) in enumerate(zip(old, new, strict=True)):
            out.extend(diff_values(left, right, f"{path}[{index}]"))
        return out
    if type(old) is not type(new) or old != new:
        return [{"path": path, "change": "changed", "old": old, "new": new}]
    return []


CONFUSABLES = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
        "ѕ": "s", "ј": "j", "һ": "h", "ԁ": "d", "ո": "n", "ν": "v", "ο": "o", "α": "a",
        "ι": "i", "κ": "k", "ρ": "p", "τ": "t", "υ": "u", "0": "o", "1": "l", "|": "l",
        "-": "_", ".": "_", " ": "_",
    }
)


def name_skeleton(name: str) -> str:
    """Reduce a name to a form where lookalike names compare equal."""
    text = unicodedata.normalize("NFKC", name)
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    return text.casefold().translate(CONFUSABLES)


def find_collisions(routes: list[ToolRoute]) -> list[dict[str, Any]]:
    """Find tools on different servers whose bare names are the same or look the same."""
    groups: dict[str, list[ToolRoute]] = {}
    for route in routes:
        groups.setdefault(name_skeleton(route.name), []).append(route)
    collisions: list[dict[str, Any]] = []
    for skeleton, members in sorted(groups.items()):
        if len({member.server for member in members}) > 1:
            names = {member.name for member in members}
            collisions.append(
                {
                    "skeleton": skeleton,
                    "kind": "exact" if len(names) == 1 else "lookalike",
                    "tools": sorted(member.exposed for member in members),
                }
            )
    return collisions


@dataclass
class DriftReport:
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    changed: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    collisions: list[dict[str, Any]] = field(default_factory=list)

    @property
    def clean(self) -> bool:
        return not (self.added or self.removed or self.changed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "clean": self.clean,
            "added": self.added,
            "removed": self.removed,
            "changed": self.changed,
            "collisions": self.collisions,
        }


def compare(manifest: dict[str, Any], routes: list[ToolRoute]) -> DriftReport:
    trusted: dict[str, Any] = manifest["tools"]
    current = {route.exposed: route for route in routes}
    report = DriftReport(collisions=find_collisions(routes))
    report.added = sorted(set(current) - set(trusted))
    report.removed = sorted(set(trusted) - set(current))
    for name in sorted(set(current) & set(trusted)):
        route = current[name]
        entry = trusted[name]
        if entry["server"] != route.server or entry["hash"] != tool_hash(route.definition):
            changes = diff_values(entry["definition"], route.definition)
            if entry["server"] != route.server:
                changes.append(
                    {"path": "server", "change": "changed", "old": entry["server"],
                     "new": route.server}
                )
            report.changed[name] = changes
    return report


class ManifestGate:
    """Exposes only tools whose current definition matches the signed manifest."""

    def __init__(self, manifest: dict[str, Any] | None) -> None:
        self.manifest = manifest
        self.report = DriftReport()
        self.quarantined: dict[str, str] = {}

    def filter(self, routes: list[ToolRoute]) -> list[ToolRoute]:
        if self.manifest is None:
            # Fail closed: without a signed manifest nothing is trusted.
            self.report = DriftReport(
                added=sorted(route.exposed for route in routes),
                collisions=find_collisions(routes),
            )
            self.quarantined = {route.exposed: "no signed manifest" for route in routes}
            return []
        self.report = compare(self.manifest, routes)
        quarantined = dict.fromkeys(self.report.added, "new tool, not reviewed")
        quarantined.update(
            dict.fromkeys(self.report.changed, "definition changed since it was trusted")
        )
        self.quarantined = quarantined
        return [route for route in routes if route.exposed not in quarantined]

    def tool_hash_for(self, name: str) -> str | None:
        if self.manifest is None:
            return None
        entry = self.manifest["tools"].get(name)
        return str(entry["hash"]) if entry else None
