from __future__ import annotations

from fastapi import APIRouter

from kavach.routers.common import Svc, errs
from kavach.schemas.proxy import ProxyStartRequest, ProxyStatusResponse

router = APIRouter(tags=["proxy"])


@router.post(
    "/proxy/start",
    operation_id="startProxy",
    response_model=ProxyStatusResponse,
    responses=errs(404, 409, 422, 503),
)
async def start_proxy(body: ProxyStartRequest, *, svc: Svc) -> ProxyStatusResponse:
    return await svc.proxy.start(body)


@router.post("/proxy/stop", operation_id="stopProxy", response_model=ProxyStatusResponse, responses=errs(409))
async def stop_proxy(*, svc: Svc) -> ProxyStatusResponse:
    return await svc.proxy.stop()
