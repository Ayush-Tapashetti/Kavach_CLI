"""Build the published OpenAPI document from the FastAPI app, normalised to the contract rules."""

from __future__ import annotations

import copy
from typing import Any

from fastapi import FastAPI

from kavach.errors_registry import REGISTRY
from kavach.schemas.watch import WatchEvent

DESCRIPTION = (
    "Local control API of the Kavach daemon. Binds to 127.0.0.1 only. Every /v1 request must send the "
    "per-session token from .kavach/token in the X-Kavach-Token header; /health and /ready are exempt. "
    "Errors always use the ErrorEnvelope with a code from backend/errors.json."
)


def build_openapi(app: FastAPI) -> dict[str, Any]:
    spec: dict[str, Any] = copy.deepcopy(app.openapi())
    spec["info"] = {"title": "Kavach control API", "version": "1.0.0", "description": DESCRIPTION}
    spec["servers"] = [{"url": "/"}]  # api prefix is real (/v1), nothing strips it

    schemas: dict[str, Any] = spec.setdefault("components", {}).setdefault("schemas", {})
    schemas["ErrorCode"] = {"type": "string", "enum": list(REGISTRY)}
    schemas["ErrorBody"]["properties"]["code"] = {"$ref": "#/components/schemas/ErrorCode"}
    for unused in ("HTTPValidationError", "ValidationError"):
        schemas.pop(unused, None)

    for item in spec["paths"].values():
        for op in item.values():
            if op.get("operationId") == "streamWatchEvents":
                schemas.setdefault(
                    "WatchEvent", WatchEvent.model_json_schema(ref_template="#/components/schemas/{model}")
                )
                op["responses"]["200"] = {
                    "description": "Server-sent events; each event's data is a WatchEvent as JSON",
                    "content": {"text/event-stream": {"schema": {"$ref": "#/components/schemas/WatchEvent"}}},
                }
    return spec
