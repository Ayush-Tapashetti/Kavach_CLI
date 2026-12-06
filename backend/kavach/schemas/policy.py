from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import Field

from kavach.domain.enums import PolicyEffect, PolicyRequirement, PolicySource
from kavach.schemas.common import ApiModel, ApiRequest


class PolicyRuleModel(ApiModel):
    name: str
    match_method: str | None
    match_path: str
    requirement: PolicyRequirement
    effect: PolicyEffect
    params: dict[str, Any] | None
    reason: str | None
    expires_at: datetime | None


class PolicyResponse(ApiModel):
    source: PolicySource
    file_hash: str | None
    version: int
    loaded_at: datetime
    rules: list[PolicyRuleModel]


class PolicyUpdateRequest(ApiRequest):
    yaml: str = Field(min_length=1, max_length=65536)


class PolicyValidateRequest(ApiRequest):
    yaml: str = Field(min_length=1, max_length=65536)


class PolicyIssue(ApiModel):
    path: str
    message: str


class PolicyValidateResponse(ApiModel):
    valid: bool
    issues: list[PolicyIssue]
