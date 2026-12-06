from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query

from kavach.routers.common import Svc, errs
from kavach.schemas.endpoints import EndpointPage

router = APIRouter(tags=["endpoints"])


@router.get("/endpoints", operation_id="listEndpoints", response_model=EndpointPage, responses=errs(422))
def list_endpoints(
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    cursor: str | None = None,
    *,
    svc: Svc,
) -> EndpointPage:
    return svc.endpoints.list_endpoints(limit=limit, cursor=cursor)
