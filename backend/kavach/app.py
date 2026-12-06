"""FastAPI app factory with liveness and readiness probes."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from kavach.composition import build_services
from kavach.config import Settings, get_settings
from kavach.control_token import load_or_create_token
from kavach.error_handlers import register_error_handling
from kavach.log import configure_logging, get_logger
from kavach.routers import register_routes
from kavach.storage.session import check_database, init_db

log = get_logger("app")


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or get_settings()
    configure_logging(cfg.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.engine = init_db(cfg.db_path)
        app.state.token = load_or_create_token(cfg.db_path)
        app.state.services = build_services(app.state.engine, cfg)
        log.info("started", extra={"host": cfg.host, "port": cfg.port})
        try:
            yield
        finally:
            app.state.engine.dispose()  # graceful shutdown: release the database file
            log.info("stopped")

    app = FastAPI(title="Kavach", version="0.1.0", lifespan=lifespan, docs_url=None, redoc_url=None)
    app.state.settings = cfg

    # Liveness: dependency-free, always 200 while the process is up.
    @app.get("/health", include_in_schema=True, tags=["system"], operation_id="getHealth")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    # Readiness: checks the database.
    @app.get("/ready", tags=["system"], operation_id="getReady")
    def ready(request: Request) -> JSONResponse:
        ok = check_database(request.app.state.engine)
        return JSONResponse(
            {"status": "ready" if ok else "unavailable", "db": ok}, status_code=200 if ok else 503
        )

    register_routes(app)
    register_error_handling(app)
    return app
