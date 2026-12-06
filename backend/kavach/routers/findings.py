from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Query

from kavach.domain.enums import FindingStatus, Severity
from kavach.routers.common import Svc, errs
from kavach.schemas.findings import (
    ApplyFixResponse,
    FindingPage,
    FindingResponse,
    FixResponse,
    SuppressRequest,
)

router = APIRouter(tags=["findings"])


@router.get("/findings", operation_id="listFindings", response_model=FindingPage, responses=errs(422))
def list_findings(
    status: FindingStatus | None = None,
    min_severity: Severity | None = None,
    min_confidence: Annotated[float, Query(ge=0, le=1)] = 0.5,  # balanced default; 0 shows everything
    endpoint_id: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    cursor: str | None = None,
    *,
    svc: Svc,
) -> FindingPage:
    return svc.findings.list_findings(
        status=status,
        min_severity=min_severity,
        min_confidence=min_confidence,
        endpoint_id=endpoint_id,
        limit=limit,
        cursor=cursor,
    )


@router.get(
    "/findings/{finding_id}",
    operation_id="getFinding",
    response_model=FindingResponse,
    responses=errs(404, 422),
)
def get_finding(finding_id: UUID, *, svc: Svc) -> FindingResponse:
    return svc.findings.get_finding(finding_id)


@router.post(
    "/findings/{finding_id}/suppress",
    operation_id="suppressFinding",
    response_model=FindingResponse,
    responses=errs(404, 409, 422),
)
def suppress_finding(finding_id: UUID, body: SuppressRequest, *, svc: Svc) -> FindingResponse:
    return svc.findings.suppress(finding_id, body.reason)


@router.get(
    "/findings/{finding_id}/fix",
    operation_id="getFixSuggestion",
    tags=["fixes"],
    response_model=FixResponse,
    responses=errs(404, 409, 422),
)
def get_fix(finding_id: UUID, *, svc: Svc) -> FixResponse:
    return svc.fixes.get_fix(finding_id)


@router.post(
    "/findings/{finding_id}/fix/apply",
    operation_id="applyFix",
    tags=["fixes"],
    response_model=ApplyFixResponse,
    responses=errs(404, 409, 422),
)
def apply_fix(finding_id: UUID, *, svc: Svc) -> ApplyFixResponse:
    return svc.fixes.apply_fix(finding_id)
