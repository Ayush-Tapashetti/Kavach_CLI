"""Daemon entry point. uvicorn handles SIGINT/SIGTERM and runs the lifespan shutdown."""

from __future__ import annotations

import uvicorn

from kavach.app import create_app
from kavach.config import get_settings


def run() -> None:
    cfg = get_settings()
    uvicorn.run(create_app(cfg), host=cfg.host, port=cfg.port, log_config=None, timeout_graceful_shutdown=5)
