from __future__ import annotations

from uuid import UUID

from kavach.domain.enums import AuthScheme, Framework
from kavach.schemas.common import ApiModel


class EndpointResponse(ApiModel):
    id: UUID
    method: str
    path: str
    framework: Framework
    file_path: str
    line: int
    handler_name: str | None
    auth_scheme: AuthScheme
    is_active: bool


class EndpointPage(ApiModel):
    items: list[EndpointResponse]
    next_cursor: str | None
