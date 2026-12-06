"""Local reverse proxy: forwards to the developer's own API and reports each exchange for inspection.

Bodies are parsed only to JSON objects for shape inspection and are never logged or stored raw. The proxy
refuses non-loopback upstreams unless explicitly allow-listed, so it cannot become an egress path.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urlsplit

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from kavach.errors import AppError
from kavach.log import get_logger

log = get_logger("proxy")
_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
        "transfer-encoding", "upgrade", "content-length", "host", "content-encoding"}  # fmt: skip
OnExchange = Callable[[dict[str, Any]], Awaitable[None]]


def check_upstream(url: str, allow_hosts: list[str]) -> None:
    host = urlsplit(url).hostname or ""
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"
    if not loopback and host not in allow_hosts:
        raise AppError(
            "VALIDATION_FAILED", details={"upstream_url": "must be a loopback address or allow-listed"}
        )


def build_proxy_app(
    upstream_url: str,
    on_exchange: OnExchange,
    *,
    client: httpx.AsyncClient | None = None,
    max_body: int = 1_048_576,
) -> Starlette:
    http = client or httpx.AsyncClient(base_url=upstream_url, timeout=30.0, follow_redirects=False)

    async def handle(request: Request) -> Response:
        raw = await request.body()
        headers = {k: v for k, v in request.headers.items() if k.lower() not in _HOP}
        try:
            up = await http.request(
                request.method, request.url.path, params=request.query_params, content=raw, headers=headers
            )
        except httpx.HTTPError:
            return Response("upstream unavailable", status_code=502)
        body: Any = None
        if raw and len(raw) <= max_body and "json" in request.headers.get("content-type", ""):
            try:
                parsed = json.loads(raw)
                body = parsed if isinstance(parsed, dict) else None
            except ValueError:
                body = None
        exchange = {"method": request.method, "path": request.url.path, "body": body, "size": len(raw),
                    "status_code": up.status_code}  # fmt: skip
        try:
            await on_exchange(exchange)  # inspection must never break the developer's request
        except Exception:  # noqa: BLE001
            log.warning("inspection failed")
        out = {k: v for k, v in up.headers.items() if k.lower() not in _HOP}
        return Response(up.content, status_code=up.status_code, headers=out)

    app = Starlette(
        routes=[
            Route(
                "/{path:path}", handle, methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]
            )
        ]
    )
    app.state.http = http
    return app


class HttpxReverseProxy:
    def __init__(self, allow_hosts: list[str] | None = None, max_body: int = 1_048_576) -> None:
        self._allow = allow_hosts or []
        self._max = max_body
        self._server: uvicorn.Server | None = None
        self._task: asyncio.Task[None] | None = None
        self._app: Starlette | None = None

    async def start(self, *, listen_port: int, upstream_url: str, on_exchange: OnExchange) -> None:
        check_upstream(upstream_url, self._allow)
        self._app = build_proxy_app(upstream_url, on_exchange, max_body=self._max)
        cfg = uvicorn.Config(
            self._app, host="127.0.0.1", port=listen_port, log_level="warning", access_log=False
        )
        self._server = uvicorn.Server(cfg)
        self._task = asyncio.create_task(self._serve(self._server), name="kavach-proxy")
        for _ in range(100):  # wait until it is listening (or died, e.g. port in use)
            if self._server.started:
                return
            if self._task.done():
                raise AppError("SERVICE_UNAVAILABLE", details={"reason": "proxy could not bind the port"})
            await asyncio.sleep(0.02)
        raise AppError("SERVICE_UNAVAILABLE", details={"reason": "proxy start timed out"})

    @staticmethod
    async def _serve(server: uvicorn.Server) -> None:
        try:
            await server.serve()
        except SystemExit:  # uvicorn exits the process on bind failure; report it as an error instead
            return

    async def stop(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._task is not None:
            await self._task
        if self._app is not None:
            await self._app.state.http.aclose()
        self._server = self._task = self._app = None
