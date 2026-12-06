"""FEAT-003: a saved insecure route surfaces (and its fix clears) within the 300 ms budget, with the real watcher."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path

from kavach.config import Settings
from kavach.integrations.watcher.adapter import WatchfilesWatcher
from kavach.schemas.watch import WatchEvent, WatchStartRequest
from kavach.services.events import EventBus
from kavach.services.scan import create_scan_service
from kavach.services.watch import create_watch_service
from sqlalchemy import Engine

BAD = "const app = express();\napp.post('/admin/purge', (req, res) => res.json({ ok: true }));\n"
GOOD = "const app = express();\napp.post('/admin/purge', requireAuth, requireRole('admin'), (req, res) => res.json({ ok: true }));\n"


async def _until(q: asyncio.Queue[WatchEvent], kinds: set[str]) -> float:
    while True:
        ev = await asyncio.wait_for(q.get(), 10)
        if ev.type in kinds:
            return time.perf_counter()


def p95(xs: list[float]) -> float:
    return sorted(xs)[max(0, int(len(xs) * 0.95) - 1)]


async def test_finding_appears_and_clears_within_budget(engine: Engine, tmp_path: Path) -> None:
    root = tmp_path / "p"
    root.mkdir()
    (root / "a.ts").write_text(GOOD)
    cfg = Settings(project_root=str(root), db_path=str(tmp_path / "w.db"), log_level="error")
    bus = EventBus()
    scan = create_scan_service(engine=engine, settings=cfg, publish=bus.publish)
    svc = create_watch_service(engine=engine, settings=cfg, watcher=WatchfilesWatcher(), scan=scan, bus=bus)
    q = bus.subscribe()
    await svc.start(WatchStartRequest())
    await asyncio.sleep(0.5)  # let the OS watcher settle
    while not q.empty():
        q.get_nowait()
    appear, clear = [], []
    try:
        for _ in range(8):
            t0 = time.perf_counter()
            (root / "a.ts").write_text(BAD)
            appear.append((await _until(q, {"finding_new"}) - t0) * 1000)
            await asyncio.sleep(0.2)
            t0 = time.perf_counter()
            (root / "a.ts").write_text(GOOD)
            clear.append((await _until(q, {"finding_resolved"}) - t0) * 1000)
            await asyncio.sleep(0.2)
    finally:
        await svc.stop()
    print(f"watch latency p95: appear={p95(appear):.0f}ms clear={p95(clear):.0f}ms")
    assert p95(appear) < 300 and p95(clear) < 300, (appear, clear)
