"""Global error handling: maps exceptions to the shared response envelope. It maps, it does not decide."""

from __future__ import annotations

import re
import uuid
from collections.abc import Awaitable, Callable
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import IntegrityError
from starlette.exceptions import HTTPException as StarletteHTTPException

from kavach.errors import AppError
from kavach.log import get_logger

log = get_logger("errors")


def _request_id(request: Request) -> str:
    return str(getattr(request.state, "request_id", ""))


def envelope(err: AppError, request_id: str) -> dict[str, Any]:
    return {
        "error": {"code": err.code, "message": str(err), "details": err.details, "request_id": request_id}
    }


def to_app_error(exc: BaseException) -> AppError:
    if isinstance(exc, AppError):
        return exc
    if isinstance(exc, RequestValidationError):
        # Only location, message and type: never echo the submitted value (it may hold secrets).
        details = [
            {"loc": [str(x) for x in e["loc"]], "msg": e["msg"], "type": e["type"]} for e in exc.errors()
        ]
        return AppError("VALIDATION_FAILED", details=details)
    if isinstance(exc, StarletteHTTPException):
        if exc.status_code == 404:
            return AppError("NOT_FOUND")
        if exc.status_code == 405:
            return AppError("METHOD_NOT_ALLOWED")
        if 400 <= exc.status_code < 500:  # e.g. FastAPI's 400 for a body it cannot decode
            return AppError(
                "VALIDATION_FAILED",
                details=[{"loc": ["body"], "msg": "malformed request", "type": "value_error"}],
            )
        return AppError("INTERNAL")
    if isinstance(exc, UnicodeDecodeError):  # request body that is not valid UTF-8 JSON
        return AppError(
            "VALIDATION_FAILED",
            details=[{"loc": ["body"], "msg": "body must be UTF-8 JSON", "type": "value_error"}],
        )
    if isinstance(exc, IntegrityError):
        return AppError("CONFLICT", cause=exc)
    return AppError("INTERNAL", cause=exc)


def _allowed_methods(request: Request) -> str:
    """`Allow` must list every method the resource supports (RFC 9110): derive it from the documented paths."""
    for template, item in request.app.openapi().get("paths", {}).items():
        if re.fullmatch(re.sub(r"\{[^}]+\}", "[^/]+", template), request.url.path):
            return ", ".join(
                sorted(m.upper() for m in item if m in {"get", "post", "put", "patch", "delete"})
            )
    return ""


def register_error_handling(app: FastAPI) -> None:
    async def handler(request: Request, exc: Exception) -> JSONResponse:
        err = to_app_error(exc)
        if err.status >= 500:
            log.error(
                "unhandled error",
                extra={"code": err.code, "err": type(exc).__name__, "path": request.url.path},
            )
        else:
            log.info("request failed", extra={"code": err.code, "path": request.url.path})
        headers = None
        if err.code == "METHOD_NOT_ALLOWED":
            allow = _allowed_methods(request)
            headers = {"Allow": allow} if allow else None
        return JSONResponse(
            envelope(err, _request_id(request)), status_code=err.status, headers=headers
        )  # keeps `Allow` on 405

    for exc_type in (
        AppError,
        RequestValidationError,
        StarletteHTTPException,
        IntegrityError,
        UnicodeDecodeError,
    ):
        app.add_exception_handler(exc_type, handler)

    @app.middleware("http")
    async def request_id_middleware(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        request.state.request_id = request.headers.get("x-request-id") or uuid.uuid4().hex
        try:
            response = await call_next(request)
        except Exception as exc:  # noqa: BLE001  catch-all so internals never leak
            response = await handler(request, exc)
        response.headers["x-request-id"] = request.state.request_id
        return response
