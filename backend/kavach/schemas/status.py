from __future__ import annotations

from typing import Literal

from kavach.schemas.common import ApiModel


class StatusResponse(ApiModel):
    mode: Literal["live", "fallback"]  # fallback = ML detector disabled, strict schema diff only
    db: bool
    version: str
