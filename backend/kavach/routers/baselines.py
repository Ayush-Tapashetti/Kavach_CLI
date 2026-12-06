from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter

from kavach.routers.common import Svc, errs
from kavach.schemas.proxy import BaselineResponse

router = APIRouter(tags=["proxy"])


@router.get(
    "/baselines/{endpoint_id}",
    operation_id="getBaseline",
    response_model=BaselineResponse,
    responses=errs(404, 422),
)
def get_baseline(endpoint_id: UUID, *, svc: Svc) -> BaselineResponse:
    return svc.proxy.get_baseline(endpoint_id)
