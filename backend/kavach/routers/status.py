from __future__ import annotations

from fastapi import APIRouter

from kavach.routers.common import Svc, errs
from kavach.schemas.status import StatusResponse

router = APIRouter(tags=["system"])


@router.get("/status", operation_id="getStatus", response_model=StatusResponse, responses=errs())
def get_status(*, svc: Svc) -> StatusResponse:
    return svc.status.get_status()
