"""Shared router helpers: documented error responses and the service container."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Annotated, Any

from fastapi import Depends, Request

from kavach.schemas.common import ErrorEnvelope
from kavach.services.ports import (
    EndpointService,
    FindingService,
    FixService,
    PolicyService,
    ProxyService,
    ScanService,
    StatusService,
    WatchService,
)


def errs(*codes: int) -> dict[int | str, dict[str, Any]]:
    """Documented error responses; every one points at the shared envelope. 401 is always included."""
    wanted = sorted({401, *codes})
    return {c: {"model": ErrorEnvelope, "description": f"Error {c}"} for c in wanted}


@dataclass
class Services:
    status: StatusService
    scan: ScanService
    findings: FindingService
    endpoints: EndpointService
    policy: PolicyService
    watch: WatchService
    fixes: FixService
    proxy: ProxyService


def get_services(request: Request) -> Services:
    services: Services = request.app.state.services
    return services


Svc = Annotated[Services, Depends(get_services)]
