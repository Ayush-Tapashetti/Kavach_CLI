from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import Field

from kavach.domain.enums import ScanStatus, ScanTrigger
from kavach.schemas.common import ApiModel, ApiRequest
from kavach.schemas.findings import FindingResponse


class ScanRequest(ApiRequest):
    project_root: str | None = Field(default=None, max_length=4096)
    paths: list[str] | None = Field(default=None, max_length=1000)  # limit the scan to these files
    full: bool = False  # true: rescan every file even if unchanged


class ScanRunResponse(ApiModel):
    id: UUID
    trigger: ScanTrigger
    status: ScanStatus
    files_scanned: int
    duration_ms: int | None
    new_findings: int
    resolved_findings: int
    started_at: datetime
    finished_at: datetime | None


class ScanResponse(ApiModel):
    run: ScanRunResponse
    new: list[FindingResponse]
    resolved_ids: list[UUID]
    open_total: int
