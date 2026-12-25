"""Configuration schema and loader.

Every setting is validated at start-up, and unknown keys are rejected, so a typo
stops the service instead of silently disabling a protection.
"""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Mode = Literal["observe", "approve", "auto"]
ActionKind = Literal[
    "block_ip", "quarantine_file", "restore_file", "heal_service", "patch_dependency"
]
ACTION_KINDS: tuple[str, ...] = (
    "block_ip", "quarantine_file", "restore_file", "heal_service", "patch_dependency",
)
Severity = Literal["low", "medium", "high", "critical"]
SEVERITIES: tuple[str, ...] = ("low", "medium", "high", "critical")


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ServerConfig(Strict):
    host: str = "127.0.0.1"
    port: int = Field(8443, ge=1, le=65535)
    tls_cert: Path | None = None
    tls_key: Path | None = None
    trusted_proxies: list[str] = []
    session_hours: int = Field(12, ge=1, le=168)

    @model_validator(mode="after")
    def _tls_pair(self) -> ServerConfig:
        if bool(self.tls_cert) != bool(self.tls_key):
            raise ValueError("tls_cert and tls_key must be set together")
        return self


class LogSource(Strict):
    name: str
    path: Path
    format: Literal["access", "sshd", "json"]
    from_start: bool = False


class FirewallConfig(Strict):
    backend: Literal["dry-run", "nftables"] = "dry-run"
    block_seconds: int = Field(3600, ge=60, le=2_592_000)
    max_auto_blocks_per_hour: int = Field(100, ge=1)
    never_block: list[str] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]

    @field_validator("never_block")
    @classmethod
    def _networks(cls, value: list[str]) -> list[str]:
        return [str(ipaddress.ip_network(v, strict=False)) for v in value]


class ResponseConfig(Strict):
    default_mode: Mode = "approve"
    modes: dict[ActionKind, Mode] = {}
    proposal_ttl_hours: int = Field(24, ge=1)

    def mode_for(self, kind: str) -> str:
        return self.modes.get(kind, self.default_mode)  # type: ignore[call-overload]


class HealConfig(Strict):
    command: list[str] = Field(min_length=1)
    timeout_seconds: int = Field(60, ge=1, le=900)
    verify_seconds: int = Field(30, ge=1, le=600)
    max_attempts: int = Field(3, ge=1)
    window_minutes: int = Field(30, ge=1)


class ServiceMonitor(Strict):
    name: str
    type: Literal["http", "tcp", "command"]
    url: str | None = None
    expect_status: int = 200
    host: str | None = None
    port: int | None = Field(None, ge=1, le=65535)
    command: list[str] | None = None
    interval_seconds: float = Field(15, ge=1)
    timeout_seconds: float = Field(5, gt=0, le=60)
    failures: int = Field(3, ge=1)
    heal: HealConfig | None = None

    @model_validator(mode="after")
    def _target(self) -> ServiceMonitor:
        missing = (
            (self.type == "http" and not self.url)
            or (self.type == "tcp" and not (self.host and self.port))
            or (self.type == "command" and not self.command)
        )
        if missing:
            raise ValueError(f"service {self.name!r}: {self.type} check has no target")
        if self.url and not self.url.startswith(("http://", "https://")):
            raise ValueError(f"service {self.name!r}: url must be http or https")
        return self


class IntegrityConfig(Strict):
    paths: list[Path] = []
    exclude: list[str] = []
    interval_seconds: float = Field(60, ge=1)
    max_file_mb: int = Field(20, ge=1)
    malware_hashes: Path | None = None


class VulnerabilityConfig(Strict):
    manifests: list[Path] = []
    interval_hours: float = Field(24, gt=0)
    api_url: str = "https://api.osv.dev"
    post_patch_command: list[str] | None = None
    post_patch_timeout_seconds: int = Field(600, ge=1)


class AnomalyConfig(Strict):
    enabled: bool = True
    bucket_seconds: int = Field(10, ge=1, le=300)
    warmup_buckets: int = Field(30, ge=5)
    threshold_sigma: float = Field(4.0, gt=0)
    minimum_requests: int = Field(50, ge=1)


class WebhookConfig(Strict):
    """URLs and secrets are read from the environment, never from this file."""

    url_env: str
    secret_env: str | None = None
    format: Literal["json", "slack"] = "json"
    min_severity: Severity = "high"


class Config(Strict):
    data_dir: Path = Path("/var/lib/phola")
    server: ServerConfig = ServerConfig()
    sources: list[LogSource] = []
    rules_files: list[Path] = []
    disabled_rules: list[str] = []
    firewall: FirewallConfig = FirewallConfig()
    response: ResponseConfig = ResponseConfig()
    services: list[ServiceMonitor] = []
    integrity: IntegrityConfig = IntegrityConfig()
    vulnerabilities: VulnerabilityConfig = VulnerabilityConfig()
    anomaly: AnomalyConfig = AnomalyConfig()
    webhooks: list[WebhookConfig] = []
    retention_days: int = Field(90, ge=1)
    demo: bool = False

    @model_validator(mode="after")
    def _unique(self) -> Config:
        for label, names in (
            ("source", [s.name for s in self.sources]),
            ("service", [s.name for s in self.services]),
        ):
            if len(names) != len(set(names)):
                raise ValueError(f"{label} names must be unique")
        return self


def load_config(path: str | os.PathLike[str]) -> Config:
    with open(path, encoding="utf-8") as handle:
        raw = yaml.safe_load(handle) or {}
    if not isinstance(raw, dict):
        raise ValueError("configuration must be a YAML mapping")
    return Config.model_validate(raw)
