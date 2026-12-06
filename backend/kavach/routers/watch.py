from __future__ import annotations

import json
from collections.abc import AsyncIterator

from fastapi import APIRouter, Response
from fastapi.responses import StreamingResponse

from kavach.routers.common import Svc, errs
from kavach.schemas.watch import WatchEvent, WatchStartRequest, WatchStatusResponse

router = APIRouter(tags=["watch"])


@router.post(
    "/watch/start",
    operation_id="startWatch",
    response_model=WatchStatusResponse,
    responses=errs(404, 409, 422),
)
async def start_watch(body: WatchStartRequest, *, svc: Svc) -> WatchStatusResponse:
    return await svc.watch.start(body)


@router.post("/watch/stop", operation_id="stopWatch", response_model=WatchStatusResponse, responses=errs(409))
async def stop_watch(*, svc: Svc) -> WatchStatusResponse:
    return await svc.watch.stop()


# Server-sent events. The documented response is rewritten to text/event-stream in the generated OpenAPI.
@router.get(
    "/watch/events",
    operation_id="streamWatchEvents",
    response_model=WatchEvent,
    response_class=Response,
    responses=errs(409),
)
def stream_watch_events(*, svc: Svc) -> Response:
    async def frames() -> AsyncIterator[str]:
        async for ev in svc.watch.events():
            yield f"event: {ev.type}\ndata: {json.dumps(ev.data)}\n\n"

    return StreamingResponse(
        frames(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )
