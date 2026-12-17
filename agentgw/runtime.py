"""Loads configuration and assembles a running gateway."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from agentgw.approvals import ApprovalService
from agentgw.audit import AuditLog
from agentgw.engine import GatewayEngine
from agentgw.keys import KeyStore
from agentgw.manifest import ManifestError, ManifestGate, load_manifest
from agentgw.policy import PolicyEngine, UsageLedger, load_policy
from agentgw.proxy.downstream import Downstream, HttpDownstream, StdioDownstream
from agentgw.proxy.gateway import Gateway
from agentgw.redaction import Redactor
from agentgw.store import Store

MANIFEST_KEY = "manifest"


class ConfigError(ValueError):
    """The AgentGW configuration is invalid."""


class ServerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    command: list[str] | None = None
    env: dict[str, str] | None = None
    cwd: str | None = None
    url: str | None = None
    headers: dict[str, str] | None = None

    @model_validator(mode="after")
    def _one_transport(self) -> ServerConfig:
        if bool(self.command) == bool(self.url):
            raise ValueError("a server needs exactly one of 'command' or 'url'")
        return self


class AuditConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    raw_arguments: bool = False
    checkpoint_every: int = Field(default=100, ge=1)


class RedactionConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    patterns: list[str] = Field(default_factory=list)


class GatewayConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    state_dir: str = ".agentgw"
    policy: str = "policy.yaml"
    namespace: bool = True
    call_timeout: float = Field(default=60.0, gt=0)
    approval_ttl: float = Field(default=300.0, gt=0)
    mark_untrusted: bool = True
    audit: AuditConfig = AuditConfig()
    redaction: RedactionConfig = RedactionConfig()
    servers: dict[str, ServerConfig] = Field(default_factory=dict)

    base_dir: str = Field(default=".", exclude=True)

    @property
    def state_path(self) -> Path:
        return (Path(self.base_dir) / self.state_dir).resolve()

    @property
    def policy_path(self) -> Path:
        return (Path(self.base_dir) / self.policy).resolve()

    @property
    def manifest_path(self) -> Path:
        return self.state_path / "manifest.json"


def load_config(path: Path) -> GatewayConfig:
    try:
        data: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ConfigError("config must be a YAML mapping")
        return GatewayConfig.model_validate({**data, "base_dir": str(path.resolve().parent)})
    except OSError as exc:
        raise ConfigError(f"cannot read config: {path}") from exc
    except (yaml.YAMLError, ValidationError) as exc:
        raise ConfigError(f"invalid config: {exc}") from exc


def build_downstreams(config: GatewayConfig) -> dict[str, Downstream]:
    servers: dict[str, Downstream] = {}
    for name, server in config.servers.items():
        if server.command:
            cwd = str((Path(config.base_dir) / server.cwd).resolve()) if server.cwd else None
            command = [sys.executable if part == "{python}" else part for part in server.command]
            # Windows child processes need the base environment, such as SYSTEMROOT.
            env = {**os.environ, **server.env} if server.env else None
            servers[name] = StdioDownstream(name, command, env=env, cwd=cwd)
        else:
            servers[name] = HttpDownstream(name, str(server.url), headers=server.headers)
    return servers


@dataclass
class Runtime:
    config: GatewayConfig
    store: Store
    keys: KeyStore
    audit: AuditLog
    approvals: ApprovalService
    policy: PolicyEngine
    gate: ManifestGate
    engine: GatewayEngine
    gateway: Gateway

    async def close(self) -> None:
        await self.gateway.close()
        self.audit.checkpoint()
        self.store.close()


def open_keys(config: GatewayConfig) -> KeyStore:
    return KeyStore(config.state_path / "keys")


def open_store(config: GatewayConfig) -> Store:
    return Store(config.state_path / "agentgw.db")


def build_runtime(config: GatewayConfig) -> Runtime:
    keys = open_keys(config)
    store = open_store(config)
    audit = AuditLog(store, keys, checkpoint_every=config.audit.checkpoint_every)
    approvals = ApprovalService(store, keys, ttl=config.approval_ttl)
    policy = PolicyEngine(load_policy(config.policy_path), UsageLedger(store))
    manifest: dict[str, Any] | None = None
    if config.manifest_path.exists():
        try:
            manifest = load_manifest(config.manifest_path, keys.public_key(MANIFEST_KEY))
        except ManifestError as exc:
            # A forged manifest leaves every tool quarantined.
            audit.append("manifest_invalid", {"error": str(exc)})
    gate = ManifestGate(manifest)
    engine = GatewayEngine(
        policy,
        gate,
        audit,
        approvals,
        keys,
        redactor=Redactor(config.redaction.patterns),
        raw_arguments=config.audit.raw_arguments,
        mark_untrusted=config.mark_untrusted,
        policy_path=config.policy_path,
    )
    gateway = Gateway(
        build_downstreams(config),
        engine,
        namespace=config.namespace,
        call_timeout=config.call_timeout,
    )
    return Runtime(config, store, keys, audit, approvals, policy, gate, engine, gateway)
