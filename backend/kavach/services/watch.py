"""Watch service: initial scan, then rescan only the files that change."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import suppress
from datetime import datetime

from sqlalchemy import Engine
from sqlmodel import Session

from kavach.config import Settings
from kavach.domain.enums import ScanTrigger
from kavach.domain.parsing import language_for_path
from kavach.errors import AppError
from kavach.log import get_logger
from kavach.schemas.scan import ScanRequest
from kavach.schemas.watch import WatchEvent, WatchStartRequest, WatchStatusResponse
from kavach.services.common import SKIP_DIRS, Clock, db_time, ensure_project, resolve_root, utcnow
from kavach.services.events import EventBus
from kavach.services.ports import FileWatcher, ScanService

log = get_logger("watch")
HEARTBEAT_SECONDS = 15.0


def relevant(path: str) -> bool:
    parts = path.replace("\\", "/").split("/")
    return language_for_path(path) is not None and not any(p in SKIP_DIRS for p in parts)


def create_watch_service(  # type: ignore[no-untyped-def]
    *,
    engine: Engine,
    settings: Settings,
    watcher: FileWatcher,
    scan: ScanService,
    bus: EventBus,
    clock: Clock = utcnow,
    heartbeat_seconds: float = HEARTBEAT_SECONDS,
):
    state: dict[str, object] = {"task": None, "root": None, "project": None, "started": None}

    def status() -> WatchStatusResponse:
        task = state["task"]
        running = isinstance(task, asyncio.Task) and not task.done()
        started = state["started"]
        return WatchStatusResponse(
            running=running,
            project_id=state["project"] if running else None,
            root=str(state["root"]) if running else None,
            started_at=started if running and isinstance(started, datetime) else None,
        )

    async def _loop(root: str) -> None:
        try:
            async for batch in watcher.watch(root, debounce_ms=settings.scan_debounce_ms):
                paths = sorted(p for p in batch if relevant(p))
                if not paths:
                    continue
                try:
                    await asyncio.to_thread(
                        scan.scan, ScanRequest(project_root=root, paths=paths), ScanTrigger.WATCH
                    )
                except AppError as err:  # one bad batch must not kill the daemon
                    log.warning("watch scan failed", extra={"code": err.code})
        except asyncio.CancelledError:
            raise

    class _Watch:
        async def start(self, req: WatchStartRequest) -> WatchStatusResponse:
            if status().running:
                raise AppError("WATCH_ALREADY_RUNNING")
            root = resolve_root(settings, req.project_root)
            with Session(engine) as s, s.begin():
                project = ensure_project(s, root, clock())
                state["project"] = project.id
            await asyncio.to_thread(
                scan.scan, ScanRequest(project_root=str(root), full=True), ScanTrigger.WATCH
            )  # initial full scan so the baseline of findings exists
            state["root"], state["started"] = str(root), db_time(clock())
            state["task"] = asyncio.create_task(_loop(str(root)), name="kavach-watch")
            return status()

        async def stop(self) -> WatchStatusResponse:
            task = state["task"]
            if not (isinstance(task, asyncio.Task) and not task.done()):
                raise AppError("WATCH_NOT_RUNNING")
            watcher.stop()
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task
            return status()

        def events(self) -> AsyncIterator[WatchEvent]:
            async def gen() -> AsyncIterator[WatchEvent]:
                q = bus.subscribe()
                try:
                    while True:
                        try:
                            yield await asyncio.wait_for(q.get(), timeout=heartbeat_seconds)
                        except TimeoutError:
                            yield WatchEvent(type="heartbeat", data={})
                finally:
                    bus.unsubscribe(q)

            return gen()

        def current(self) -> WatchStatusResponse:
            return status()

    return _Watch()
