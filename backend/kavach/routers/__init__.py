"""Route registration. The API lives under /v1; /health and /ready are unprefixed (see app.py)."""

from __future__ import annotations

from fastapi import Depends, FastAPI

from kavach.control_token import require_token
from kavach.routers import baselines, endpoints, findings, policy, proxy, scan, status, watch

API_PREFIX = "/v1"


def register_routes(app: FastAPI) -> None:
    for module in (status, scan, findings, endpoints, policy, watch, proxy, baselines):
        app.include_router(module.router, prefix=API_PREFIX, dependencies=[Depends(require_token)])
