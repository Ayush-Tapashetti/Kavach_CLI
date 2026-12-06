from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import Field

from kavach.domain.enums import FindingSource, FindingStatus, FixOrigin, FixStatus, Severity
from kavach.schemas.common import ApiModel, ApiRequest


class RuleInfo(ApiModel):
    key: str
    owasp_category: str
    title: str
    default_severity: Severity


class FindingResponse(ApiModel):
    id: UUID
    rule: RuleInfo
    endpoint_id: UUID | None
    source: FindingSource
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    status: FindingStatus
    file_path: str | None
    line_start: int | None
    line_end: int | None
    message: str
    evidence_masked: str | None
    suppressed_reason: str | None
    fixable: bool
    first_seen_at: datetime
    last_seen_at: datetime
    resolved_at: datetime | None


class FindingPage(ApiModel):
    items: list[FindingResponse]
    next_cursor: str | None


class SuppressRequest(ApiRequest):
    reason: str = Field(min_length=3, max_length=500)


class FixResponse(ApiModel):
    id: UUID
    finding_id: UUID
    origin: FixOrigin
    diff_text: str
    explanation: str
    status: FixStatus
    created_at: datetime
    applied_at: datetime | None


class ApplyFixResponse(ApiModel):
    fix: FixResponse
    finding: FindingResponse
