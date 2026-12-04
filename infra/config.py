"""Typed configuration read from CDK context (``cdk.json`` or ``-c key=value``)."""

import json
from dataclasses import dataclass

from constructs import Construct

VALID_BASELINES_MIB = (512, 1024, 2048, 4096, 8192)
EGRESS_MODES = ("isolated", "allowlist")


@dataclass(frozen=True)
class Tier:
    name: str
    memory_mib: int
    max_idle_seconds: int
    suspended_seconds: int
    auto_resume: bool


@dataclass(frozen=True)
class AppConfig:
    prefix: str
    egress_mode: str
    egress_allowed_domains: tuple[str, ...]
    base_image_version: str | None
    architecture: str
    tiers: tuple[Tier, ...]
    auth_token_minutes: int
    tenant_credential_seconds: int
    reconciler_rate_minutes: int
    rotation_lead_minutes: int
    drain_grace_seconds: int
    max_code_bundle_mb: int
    log_retention_days: int
    max_azs: int
    enable_image_pipeline: bool
    alarm_email: str | None

    def tier(self, name: str) -> Tier:
        return next(t for t in self.tiers if t.name == name)


def _ctx(scope: Construct, key: str, default=None):
    value = scope.node.try_get_context(key)
    if value is None:
        return default
    # Values passed with -c arrive as strings.
    if isinstance(value, str) and isinstance(default, (bool, int, list, dict)) and not isinstance(default, str):
        if isinstance(default, bool):
            return value.lower() in ("1", "true", "yes")
        if isinstance(default, int):
            return int(value)
        return json.loads(value)
    return value


def load(scope: Construct) -> AppConfig:
    tiers_raw = _ctx(scope, "tiers", {})
    tiers = []
    for name, t in tiers_raw.items():
        tier = Tier(
            name=name,
            memory_mib=int(t["memoryMiB"]),
            max_idle_seconds=int(t["maxIdleSeconds"]),
            suspended_seconds=int(t["suspendedSeconds"]),
            auto_resume=bool(t["autoResume"]),
        )
        if tier.memory_mib not in VALID_BASELINES_MIB:
            raise ValueError(f"tier {name}: memoryMiB must be one of {VALID_BASELINES_MIB}")
        if not 60 <= tier.max_idle_seconds <= 28800:
            raise ValueError(f"tier {name}: maxIdleSeconds must be 60-28800")
        tiers.append(tier)
    if {t.name for t in tiers} != {"basic", "premium"}:
        raise ValueError("tiers must define exactly 'basic' and 'premium'")

    cfg = AppConfig(
        prefix=_ctx(scope, "prefix", "saas-microvm"),
        egress_mode=_ctx(scope, "egressMode", "isolated"),
        egress_allowed_domains=tuple(_ctx(scope, "egressAllowedDomains", [])),
        base_image_version=_ctx(scope, "baseImageVersion") or None,
        architecture=_ctx(scope, "architecture", "ARM_64"),
        tiers=tuple(tiers),
        auth_token_minutes=_ctx(scope, "authTokenMinutes", 5),
        tenant_credential_seconds=_ctx(scope, "tenantCredentialSeconds", 900),
        reconciler_rate_minutes=_ctx(scope, "reconcilerRateMinutes", 5),
        rotation_lead_minutes=_ctx(scope, "rotationLeadMinutes", 30),
        drain_grace_seconds=_ctx(scope, "drainGraceSeconds", 120),
        max_code_bundle_mb=_ctx(scope, "maxCodeBundleMb", 50),
        log_retention_days=_ctx(scope, "logRetentionDays", 30),
        max_azs=_ctx(scope, "maxAzs", 2),
        enable_image_pipeline=_ctx(scope, "enableImagePipeline", False),
        alarm_email=_ctx(scope, "alarmEmail") or None,
    )
    if cfg.egress_mode not in EGRESS_MODES:
        raise ValueError(f"egressMode must be one of {EGRESS_MODES}")
    if cfg.egress_mode == "allowlist" and not cfg.egress_allowed_domains:
        raise ValueError("egressMode=allowlist requires egressAllowedDomains")
    if cfg.architecture not in ("ARM_64", "X86_64"):
        raise ValueError("architecture must be ARM_64 or X86_64")
    if not 900 <= cfg.tenant_credential_seconds <= 3600:
        raise ValueError("tenantCredentialSeconds must be 900-3600 (role chaining limit)")
    return cfg
