from __future__ import annotations

from fastapi import APIRouter

from kavach.routers.common import Svc, errs
from kavach.schemas.policy import (
    PolicyResponse,
    PolicyUpdateRequest,
    PolicyValidateRequest,
    PolicyValidateResponse,
)

router = APIRouter(tags=["policy"])


@router.get("/policy", operation_id="getPolicy", response_model=PolicyResponse, responses=errs())
def get_policy(*, svc: Svc) -> PolicyResponse:
    return svc.policy.get_policy()


@router.put("/policy", operation_id="putPolicy", response_model=PolicyResponse, responses=errs(422))
def put_policy(body: PolicyUpdateRequest, *, svc: Svc) -> PolicyResponse:
    return svc.policy.update_policy(body.yaml)


@router.post(
    "/policy/validate",
    operation_id="validatePolicy",
    response_model=PolicyValidateResponse,
    responses=errs(422),
)
def validate_policy(body: PolicyValidateRequest, *, svc: Svc) -> PolicyValidateResponse:
    return svc.policy.validate_policy(body.yaml)
