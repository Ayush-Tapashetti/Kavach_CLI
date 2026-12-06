from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import Field

from kavach.schemas.common import ApiModel, ApiRequest


class WatchStartRequest(ApiRequest):
    project_root: str | None = Field(default=None, max_length=4096)


class WatchStatusResponse(ApiModel):
    running: bool
    project_id: UUID | None
    root: str | None
    started_at: datetime | None


class WatchEvent(ApiModel):
    """One server-sent event on GET /v1/watch/events."""

    type: Literal["finding_new", "finding_resolved", "scan_completed", "heartbeat"]
    data: dict[str, Any]
