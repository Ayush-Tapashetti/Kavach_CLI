"""Shared enumerations. Plain data, no I/O, safe for the pure domain layer."""

from __future__ import annotations

from enum import StrEnum


class Framework(StrEnum):
    EXPRESS = "express"
    FASTAPI = "fastapi"


class AuthScheme(StrEnum):
    NONE = "none"
    JWT = "jwt"
    API_KEY = "api_key"
    OAUTH2 = "oauth2"
    SESSION = "session"
    UNKNOWN = "unknown"


class RuleKind(StrEnum):
    STATIC = "static"
    POLICY = "policy"
    ANOMALY = "anomaly"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class FindingStatus(StrEnum):
    OPEN = "open"
    FIX_APPLIED = "fix_applied"
    RESOLVED = "resolved"
    SUPPRESSED = "suppressed"


class FixOrigin(StrEnum):
    TEMPLATE = "template"
    LOCAL_LLM = "local_llm"  # reserved for the P2 feature


class FixStatus(StrEnum):
    PROPOSED = "proposed"
    APPLIED = "applied"
    REJECTED = "rejected"
    STALE = "stale"


class BaselineState(StrEnum):
    LEARNING = "learning"
    READY = "ready"
    STALE = "stale"


class ScanTrigger(StrEnum):
    MANUAL = "manual"
    WATCH = "watch"
    PROXY = "proxy"


class ScanStatus(StrEnum):
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class PolicySource(StrEnum):
    DEFAULT = "default"
    FILE = "file"


class PolicyRequirement(StrEnum):
    AUTHN = "authn"
    AUTHZ = "authz"
    TLS = "tls"
    CORS = "cors"
    SCOPE = "scope"


class PolicyEffect(StrEnum):
    REQUIRE = "require"
    ALLOW = "allow"
    DENY = "deny"


class Language(StrEnum):
    TYPESCRIPT = "typescript"
    PYTHON = "python"


class FindingSource(StrEnum):
    STATIC = "static"
    POLICY = "policy"
    ANOMALY = "anomaly"
