"""In-memory watcher for tests: push batches by hand."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator


class MockFileWatcher:
    def __init__(self) -> None:
        self._q: asyncio.Queue[set[str] | None] = asyncio.Queue()
        self.fail_next = False

    def push(self, *paths: str) -> None:
        self._q.put_nowait(set(paths))

    async def watch(self, root: str, *, debounce_ms: int) -> AsyncIterator[set[str]]:
        if self.fail_next:
            self.fail_next = False
            raise OSError("mock watcher failure")
        while True:
            batch = await self._q.get()
            if batch is None:
                return
            yield batch

    def stop(self) -> None:
        self._q.put_nowait(None)
