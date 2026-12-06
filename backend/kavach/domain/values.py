"""Immutable value types shared by the pure domain functions."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from kavach.domain.enums import (
    AuthScheme,
    FindingSource,
    Framework,
    Language,
    PolicyEffect,
    PolicyRequirement,
    RuleKind,
    Severity,
)

WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


@dataclass(frozen=True)
class SourceFile:
    path: str
    language: Language
    text: str


@dataclass(frozen=True)
class EndpointDescriptor:
    method: str
    path: str  # normalised to {param} style, prefixes applied
    framework: Framework
    file_path: str
    line: int
    end_line: int
    handler_name: str | None
    auth_scheme: AuthScheme
    has_authn: bool
    has_authz: bool
    middlewares: tuple[str, ...] = ()
    path_params: tuple[str, ...] = ()
    id_params: tuple[str, ...] = ()
    request_schema: dict[str, Any] | None = None
    response_schema: dict[str, Any] | None = None
    body_text: str = ""  # handler source, used by rules only
    body_start_line: int = 0
    body_params: tuple[str, ...] = ()  # names that hold the request body (FastAPI params, 'req.body')
    mount_unresolved: bool = False  # router mounted in another file: inherited auth is unknown

    @property
    def key(self) -> str:
        return f"{self.method} {self.path}"

    @property
    def state_changing(self) -> bool:
        return self.method in WRITE_METHODS


@dataclass(frozen=True)
class CorsFact:
    line: int
    with_credentials: bool
    snippet: str


@dataclass(frozen=True)
class UrlFact:
    line: int
    url: str


@dataclass(frozen=True)
class FileFacts:
    path: str
    cors_wildcards: tuple[CorsFact, ...] = ()
    plaintext_urls: tuple[UrlFact, ...] = ()


@dataclass(frozen=True)
class SecretHit:
    line: int
    kind: str
    name: str | None = None  # variable name when known; never the value


@dataclass(frozen=True)
class RawFinding:
    rule_key: str
    severity: Severity
    confidence: float
    source: FindingSource
    file_path: str | None
    line_start: int | None
    line_end: int | None
    message: str
    evidence: str | None
    endpoint_key: str | None
    context: str  # normalised snippet, the stable part of the fingerprint


@dataclass(frozen=True)
class RuleDef:
    key: str
    owasp_category: str
    title: str
    description: str
    kind: RuleKind
    default_severity: Severity
    languages: tuple[Language, ...]
    fixable: bool
    enabled_by_default: bool = True


@dataclass(frozen=True)
class PolicyRuleDef:
    name: str
    match_method: str | None  # comma-separated methods or None for any
    match_path: str
    requirement: PolicyRequirement
    effect: PolicyEffect
    params: dict[str, Any] | None = None
    reason: str | None = None
    expires_at: str | None = None  # ISO-8601 date or datetime, compared by mergePolicy


@dataclass(frozen=True)
class PolicyDoc:
    version: int
    rules: tuple[PolicyRuleDef, ...] = field(default_factory=tuple)
