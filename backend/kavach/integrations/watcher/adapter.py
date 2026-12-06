"""Real file watcher on top of watchfiles (Rust notify). Debounced batches of changed paths."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from pathlib import Path

from watchfiles import awatch

from kavach.services.common import SKIP_DIRS


class WatchfilesWatcher:
    def __init__(self) -> None:
        self._stop = asyncio.Event()

    async def watch(self, root: str, *, debounce_ms: int) -> AsyncIterator[set[str]]:
        base = Path(root).resolve()
        self._stop = asyncio.Event()

        def keep(_change: object, path: str) -> bool:
            try:
                parts = Path(path).relative_to(base).parts
            except ValueError:
                return False
            return not any(p in SKIP_DIRS for p in parts)

        async for changes in awatch(
            base,
            debounce=max(debounce_ms, 1),
            stop_event=self._stop,
            watch_filter=keep,
            yield_on_timeout=False,
        ):
            yield {Path(p).relative_to(base).as_posix() for _, p in changes}

    def stop(self) -> None:
        self._stop.set()
