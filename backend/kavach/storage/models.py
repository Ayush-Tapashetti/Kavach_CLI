"""SQLModel tables generated from docs/pipeline/domain.json. Structure only: no business rules."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Column, Index, LargeBinary, UniqueConstraint
from sqlmodel import Field, SQLModel

from kavach.domain.enums import (
    AuthScheme,
    BaselineState,
    FindingSource,
    FindingStatus,
    FixOrigin,
    FixStatus,
    Framework,
    PolicyEffect,
    PolicyRequirement,
    PolicySource,
    RuleKind,
    ScanStatus,
    ScanTrigger,
    Severity,
)


def _uuid() -> uuid.UUID:
    return uuid.uuid4()


class Project(SQLModel, table=True):
    id: uuid.UUID = Field(default_factory=_uuid, primary_key=True)
    root_path: str = Field(unique=True)
    name: str
    languages: list[str] = Field(sa_column=Column(JSON, nullable=False))
    created_at: datetime
    updated_at: datetime


class Endpoint(SQLModel, table=True):
    __table_args__ = (
        UniqueConstraint("project_id", "method", "path", name="uq_endpoint_project_method_path"),
        Index("ix_endpoint_project_file", "project_id", "file_path"),
    )
    id: uuid.UUID = Field(default_factory=_uuid, primary_key=True)
    project_id: uuid.UUID = Field(foreign_key="project.id", ondelete="CASCADE")
    method: str
    path: str
    framework: Framework
    file_path: str
    line: int
    handler_name: str | None = None
    auth_scheme: AuthScheme
    request_schema: dict[str, Any] | None = Field(default=None, sa_column=Column(JSON, nullable=True))
    response_schema: dict[str, Any] | None = Field(default=None, sa_column=Column(JSON, nullable=True))
    is_active: bool = True
    created_at: datetime
    updated_at: datetime


class Rule(SQLModel, table=True):
    id: uuid.UUID = Field(default_factory=_uuid, primary_key=True)
    key: str = Field(unique=True)
    owasp_category: str
    title: str
    description: str
    kind: RuleKind
    default_severity: Severity
    languages: list[str] = Field(sa_column=Column(JSON, nullable=False))
    fixable: bool
    enabled_by_default: bool


class Policy(SQLModel, table=True):
    id: uuid.UUID = Field(default_factory=_uuid, primary_key=True)
    project_id: uuid.UUID = Field(foreign_key="project.id", ondelete="CASCADE", unique=True)
    source: PolicySource
    file_hash: str | None = None
    version: int = 1
    loaded_at: datetime


class PolicyRule(SQLModel, table=True):
    __table_args__ = (Index("ix_policyrule_policy_requirement", "policy_id", "requirement"),)
    id: uuid.UUID = Field(default_factory=_uuid, primary_key=True)
    policy_id: uuid.UUID = Field(foreign_key="policy.id", ondelete="CASCADE")
    name: str
    match_method: str | None = None
    match_path: str
    requirement: PolicyRequirement
    effect: PolicyEffect
    params: dict[str, Any] | None = Field(default=None, sa_column=Column(JSON, nullable=True))
    reason: str | None = None
    expires_at: datetime | None = None


class ScanRun(SQLModel, table=True):
    __table_args__ = (Index("ix_scanrun_project_started", "project_id", "started_at"),)
    id: uuid.UUID = Field(default_factory=_uuid, primary_key=True)
    project_id: uuid.UUID = Field(foreign_key="project.id", ondelete="CASCADE")
    trigger: ScanTrigger
    status: ScanStatus
    files_scanned: int = 0
    duration_ms: int | None = None
    new_findings: int = 0
    resolved_findings: int = 0
    started_at: datetime
    finished_at: datetime | None = None


class Finding(SQLModel, table=True):
    __table_args__ = (
        UniqueConstraint("project_id", "fingerprint", name="uq_finding_project_fingerprint"),
        Index("ix_finding_project_status_severity", "project_id", "status", "severity"),
        Index("ix_finding_endpoint", "endpoint_id"),
    )
    id: uuid.UUID = Field(default_factory=_uuid, primary_key=True)
    project_id: uuid.UUID = Field(foreign_key="project.id", ondelete="CASCADE")
    rule_id: uuid.UUID = Field(foreign_key="rule.id", ondelete="RESTRICT")
    endpoint_id: uuid.UUID | None = Field(default=None, foreign_key="endpoint.id", ondelete="SET NULL")
    scan_run_id: uuid.UUID | None = Field(default=None, foreign_key="scanrun.id", ondelete="SET NULL")
    fingerprint: str
    source: FindingSource
    severity: Severity
    confidence: float
    status: FindingStatus = FindingStatus.OPEN
    file_path: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    message: str
    evidence_masked: str | None = None
    suppressed_reason: str | None = None
    first_seen_at: datetime
    last_seen_at: datetime
    resolved_at: datetime | None = None


class FixSuggestion(SQLModel, table=True):
    __table_args__ = (Index("ix_fixsuggestion_finding_status", "finding_id", "status"),)
    id: uuid.UUID = Field(default_factory=_uuid, primary_key=True)
    finding_id: uuid.UUID = Field(foreign_key="finding.id", ondelete="CASCADE")
    origin: FixOrigin
    diff_text: str
    explanation: str
    base_file_hash: str
    status: FixStatus = FixStatus.PROPOSED
    created_at: datetime
    applied_at: datetime | None = None


class TrafficSample(SQLModel, table=True):
    __table_args__ = (Index("ix_trafficsample_endpoint_observed", "endpoint_id", "observed_at"),)
    id: uuid.UUID = Field(default_factory=_uuid, primary_key=True)
    endpoint_id: uuid.UUID = Field(foreign_key="endpoint.id", ondelete="CASCADE")
    shape: dict[str, Any] = Field(sa_column=Column(JSON, nullable=False))  # keys, types, sizes only
    body_size_bytes: int
    entropy_bits: float
    status_code: int | None = None
    anomaly_score: float | None = None
    is_anomalous: bool = False
    observed_at: datetime


class PayloadBaseline(SQLModel, table=True):
    id: uuid.UUID = Field(default_factory=_uuid, primary_key=True)
    endpoint_id: uuid.UUID = Field(foreign_key="endpoint.id", ondelete="CASCADE", unique=True)
    state: BaselineState = BaselineState.LEARNING
    sample_count: int = 0
    key_stats: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    size_mean: float = 0.0
    size_m2: float = 0.0
    entropy_mean: float = 0.0
    entropy_m2: float = 0.0
    model_blob: bytes | None = Field(default=None, sa_column=Column(LargeBinary, nullable=True))
    updated_at: datetime
