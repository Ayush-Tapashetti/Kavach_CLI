"""Shared API schemas: error envelope and base config. JSON field names are snake_case."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict


class ApiModel(BaseModel):
    model_config = ConfigDict(extra="forbid", use_enum_values=False)


class ApiRequest(ApiModel):
    """Request bodies are strict: `{"full": 0}` is rejected rather than coerced to false."""

    model_config = ConfigDict(extra="forbid", use_enum_values=False, strict=True)


class ErrorBody(ApiModel):
    code: str  # rewritten to the ErrorCode enum component in the generated OpenAPI
    message: str
    details: Any | None = None
    request_id: str


class ErrorEnvelope(ApiModel):
    error: ErrorBody
