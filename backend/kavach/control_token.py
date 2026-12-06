"""Local control token. Zero-trust applied to Kavach itself: even on loopback, other local processes and
browser pages must not be able to drive the scanner. The token lives in a 0600 file next to the database."""

from __future__ import annotations

import hmac
import os
import secrets
from pathlib import Path

from fastapi import Request

from kavach.errors import AppError

HEADER = "X-Kavach-Token"


def token_path(db_path: str) -> Path:
    return Path(db_path).resolve().parent / "token"


def load_or_create_token(db_path: str) -> str:
    path = token_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        existing = path.read_text(encoding="utf-8").strip()
        if len(existing) >= 32:
            path.chmod(0o600)
            return existing
    token = secrets.token_urlsafe(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(token + "\n")
    return token


def require_token(request: Request) -> None:
    """Dependency for every /v1 route. /health and /ready stay open for probes."""
    expected: str | None = getattr(request.app.state, "token", None)
    given = request.headers.get(HEADER, "")
    if not expected or not hmac.compare_digest(given.encode(), expected.encode()):
        raise AppError("LOCAL_TOKEN_INVALID")
