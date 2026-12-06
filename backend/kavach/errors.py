"""AppError: the single exception type for expected failures. Pure: no framework imports."""

from __future__ import annotations

from typing import Any

from kavach.errors_registry import REGISTRY, ErrorCode


class AppError(Exception):
    """Raised by domain and service code. Carries a registered code; never an HTTP object."""

    def __init__(
        self,
        code: ErrorCode,
        *,
        message: str | None = None,
        details: Any = None,
        cause: BaseException | None = None,
    ) -> None:
        entry = REGISTRY[code]
        super().__init__(message or entry["message"])
        self.code: ErrorCode = code
        self.status: int = int(entry["status"])
        self.details = details
        if cause is not None:
            self.__cause__ = cause
