"""In-process event fan-out for the watch SSE stream. Slow consumers drop events, never block scans."""

from __future__ import annotations

import asyncio
from contextlib import suppress

from kavach.schemas.watch import WatchEvent

_MAX_QUEUE = 256


class EventBus:
    def __init__(self) -> None:
        self._subs: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[WatchEvent]]] = []

    def subscribe(self) -> asyncio.Queue[WatchEvent]:
        q: asyncio.Queue[WatchEvent] = asyncio.Queue(maxsize=_MAX_QUEUE)
        self._subs.append((asyncio.get_running_loop(), q))
        return q

    def unsubscribe(self, q: asyncio.Queue[WatchEvent]) -> None:
        self._subs = [(loop, x) for loop, x in self._subs if x is not q]

    def publish(self, event: WatchEvent) -> None:
        """Safe from any thread."""
        for loop, q in list(self._subs):
            with suppress(RuntimeError):  # loop already closed
                loop.call_soon_threadsafe(self._put, q, event)

    @staticmethod
    def _put(q: asyncio.Queue[WatchEvent], event: WatchEvent) -> None:
        with suppress(asyncio.QueueFull):
            q.put_nowait(event)
