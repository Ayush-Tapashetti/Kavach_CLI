from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import Field

from kavach.domain.enums import BaselineState
from kavach.schemas.common import ApiModel, ApiRequest


class ProxyStartRequest(ApiRequest):
    upstream_url: str | None = Field(default=None, max_length=2048)
    listen_port: int | None = Field(default=None, ge=1, le=65535)


class ProxyStatusResponse(ApiModel):
    running: bool
    listen_port: int | None
    upstream_url: str | None
    requests_seen: int
    anomalies: int


class BaselineKeyStat(ApiModel):
    name: str
    types: dict[str, int]
    seen_ratio: float = Field(ge=0, le=1)


class BaselineResponse(ApiModel):
    endpoint_id: UUID
    state: BaselineState
    sample_count: int
    detector: Literal["model", "fallback"]  # which detector produces anomaly scores for this endpoint
    keys: list[BaselineKeyStat]
    updated_at: datetime
