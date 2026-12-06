from __future__ import annotations

from fastapi import APIRouter

from kavach.routers.common import Svc, errs
from kavach.schemas.scan import ScanRequest, ScanResponse

router = APIRouter(tags=["scan"])


@router.post("/scan", operation_id="startScan", response_model=ScanResponse, responses=errs(404, 422))
def start_scan(body: ScanRequest, *, svc: Svc) -> ScanResponse:
    return svc.scan.scan(body)
