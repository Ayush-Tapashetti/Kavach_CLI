"""5C: adapters, mocks and factories. Everything runs locally with no network beyond loopback."""

from __future__ import annotations

import asyncio
import json
import random
import socket
from pathlib import Path
from typing import Any

import httpx
import pytest
from kavach.config import Settings
from kavach.domain.enums import Language
from kavach.errors import AppError
from kavach.integrations.isolation_forest.adapter import NumpyIsolationForest
from kavach.integrations.isolation_forest.forest_mock import MockAnomalyModel
from kavach.integrations.isolation_forest.index import create_anomaly_model
from kavach.integrations.parser.adapter import CachedTreeParser
from kavach.integrations.parser.index import create_tree_parser
from kavach.integrations.parser.parser_mock import MockTreeParser
from kavach.integrations.proxy.adapter import HttpxReverseProxy, build_proxy_app, check_upstream
from kavach.integrations.proxy.index import create_proxy_runner
from kavach.integrations.proxy.proxy_mock import MockProxyRunner
from kavach.integrations.watcher.adapter import WatchfilesWatcher
from kavach.integrations.watcher.index import create_file_watcher
from kavach.integrations.watcher.watcher_mock import MockFileWatcher
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route


def _cfg(**kw: Any) -> Settings:
    return Settings(log_level="error", **kw)


# ------------------------------------------------------------------ factories: mock mode needs nothing
def test_mock_mode_returns_in_memory_fakes_and_needs_no_keys() -> None:
    cfg = _cfg(integration_mode="mock")
    assert isinstance(create_file_watcher(cfg), MockFileWatcher)
    assert isinstance(create_tree_parser(cfg), MockTreeParser)
    assert isinstance(create_proxy_runner(cfg), MockProxyRunner)
    assert isinstance(create_anomaly_model(cfg), MockAnomalyModel)


def test_live_mode_returns_real_adapters_and_force_fallback_disables_the_model() -> None:
    cfg = _cfg(integration_mode="live")
    assert isinstance(create_file_watcher(cfg), WatchfilesWatcher)
    assert isinstance(create_tree_parser(cfg), CachedTreeParser)
    assert isinstance(create_anomaly_model(cfg), NumpyIsolationForest)
    assert create_anomaly_model(_cfg(integration_mode="live", force_fallback=True)) is None


# ------------------------------------------------------------------ parser
def test_parser_caches_by_content_and_evicts() -> None:
    p = CachedTreeParser(max_entries=2)
    a = p.parse(Language.PYTHON, b"x = 1\n")
    assert p.parse(Language.PYTHON, b"x = 1\n") is a and (p.hits, p.misses) == (1, 1)
    p.parse(Language.PYTHON, b"y = 2\n")
    p.parse(Language.PYTHON, b"z = 3\n")
    assert len(p._cache) == 2


def test_parser_tolerates_half_typed_code() -> None:
    tree = CachedTreeParser().parse(Language.TYPESCRIPT, b"app.get('/x', (req, res) => {")
    assert tree.root_node.has_error


def test_mock_parser_can_be_told_to_fail() -> None:
    m = MockTreeParser()
    m.fail_next = True
    with pytest.raises(AppError) as exc:
        m.parse(Language.PYTHON, b"")
    assert exc.value.code == "PARSE_FAILED" and m.parse(Language.PYTHON, b"ab")["size"] == 2


# ------------------------------------------------------------------ isolation forest
def _rows(n: int, seed: int = 3) -> list[list[float]]:
    rnd = random.Random(seed)
    return [[3 + rnd.random() * 0.2, 1, 60 + rnd.random() * 6, 3.2 + rnd.random() * 0.2] for _ in range(n)]


def test_forest_scores_outliers_above_normal_points_and_is_deterministic() -> None:
    f = NumpyIsolationForest()
    blob = f.fit(_rows(200))
    assert blob == f.fit(_rows(200))
    normal = [f.score(blob, r) for r in _rows(20, seed=99)]
    outlier = f.score(blob, [40, 6, 5000, 7.5])
    assert outlier is not None and all(n is not None and n < outlier for n in normal)
    assert outlier > 0.65 > max(n for n in normal if n is not None)


def test_forest_returns_none_when_untrained_or_corrupted_and_json_not_pickle() -> None:
    f = NumpyIsolationForest()
    assert f.fit(_rows(5)) == b""  # too little data to train
    assert f.score(None, [1, 1, 1, 1]) is None and f.score(b"", [1, 1, 1, 1]) is None
    assert f.score(b"not json", [1, 1, 1, 1]) is None
    assert f.score(b'{"n": 10, "trees": [[[0, 1.0, 5, 6, 3]]]}', [1, 1, 1, 1]) is None
    assert json.loads(f.fit(_rows(50)))["trees"]


def test_mock_model_can_fail() -> None:
    m = MockAnomalyModel()
    blob = m.fit([[1.0], [3.0]])
    assert m.score(blob, [2.0]) == pytest.approx(0.0)
    m.fail_next = True
    assert m.score(blob, [2.0]) is None


# ------------------------------------------------------------------ watcher
async def test_real_watcher_reports_changed_files_and_skips_ignored_dirs(tmp_path: Path) -> None:
    (tmp_path / "node_modules").mkdir()
    w = WatchfilesWatcher()
    stream = w.watch(str(tmp_path), debounce_ms=50)
    first: asyncio.Future[set[str]] = asyncio.ensure_future(anext(stream))
    await asyncio.sleep(0.3)
    (tmp_path / "node_modules" / "x.ts").write_text("ignored")
    (tmp_path / "a.ts").write_text("const a = 1;")
    batch = await asyncio.wait_for(first, 10)
    assert batch == {"a.ts"}
    w.stop()
    await stream.aclose()  # type: ignore[attr-defined]


async def test_mock_watcher_delivers_pushed_batches_and_stops() -> None:
    w = MockFileWatcher()
    w.push("a.ts", "b.py")
    got = [b async for b in _take(w, 1)]
    assert got == [{"a.ts", "b.py"}]
    w.stop()
    assert [b async for b in w.watch(".", debounce_ms=1)] == []


async def _take(w: MockFileWatcher, n: int) -> Any:
    it = w.watch(".", debounce_ms=1)
    for _ in range(n):
        yield await anext(it)


# ------------------------------------------------------------------ proxy
def _upstream() -> Starlette:
    async def echo(request: Request) -> JSONResponse:
        return JSONResponse({"ok": True, "path": request.url.path}, status_code=201)

    return Starlette(routes=[Route("/{p:path}", echo, methods=["GET", "POST"])])


async def test_proxy_forwards_and_reports_parsed_json_bodies() -> None:
    seen: list[dict[str, Any]] = []

    async def cb(ex: dict[str, Any]) -> None:
        seen.append(ex)

    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=_upstream()), base_url="http://up")
    app = build_proxy_app("http://up", cb, client=client)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://p") as c:
        r = await c.post("/api/users/1", json={"name": "a"})
        assert r.status_code == 201 and r.json()["path"] == "/api/users/1"
        await c.post("/api/raw", content=b"not json", headers={"content-type": "text/plain"})
        await c.get("/api/list")
    assert seen[0]["body"] == {"name": "a"} and seen[0]["status_code"] == 201 and seen[0]["method"] == "POST"
    assert seen[1]["body"] is None and seen[2]["body"] is None


async def test_proxy_survives_a_failing_inspector_and_a_dead_upstream() -> None:
    async def bad(_: dict[str, Any]) -> None:
        raise RuntimeError("inspector crashed")

    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=_upstream()), base_url="http://up")
    app = build_proxy_app("http://up", bad, client=client)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://p") as c:
        assert (await c.post("/x", json={"a": 1})).status_code == 201  # developer traffic is unaffected

    def dead(_: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    client2 = httpx.AsyncClient(transport=httpx.MockTransport(dead), base_url="http://up")
    app2 = build_proxy_app("http://up", bad, client=client2)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app2), base_url="http://p") as c:
        assert (await c.get("/x")).status_code == 502


def test_proxy_refuses_routable_upstreams_unless_allow_listed() -> None:
    check_upstream("http://127.0.0.1:3000", [])
    check_upstream("http://localhost:3000", [])
    check_upstream("http://[::1]:3000", [])
    check_upstream("http://dev.internal:3000", ["dev.internal"])
    for bad in ("http://93.184.216.34", "https://api.example.com"):
        with pytest.raises(AppError) as exc:
            check_upstream(bad, [])
        assert exc.value.code == "VALIDATION_FAILED"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


async def test_real_proxy_starts_forwards_over_a_socket_and_stops() -> None:
    import uvicorn

    up_port, px_port = _free_port(), _free_port()
    up = uvicorn.Server(uvicorn.Config(_upstream(), host="127.0.0.1", port=up_port, log_level="error"))
    up_task = asyncio.create_task(up.serve())
    while not up.started:
        await asyncio.sleep(0.02)
    seen: list[dict[str, Any]] = []

    async def cb(ex: dict[str, Any]) -> None:
        seen.append(ex)

    proxy = HttpxReverseProxy()
    await proxy.start(listen_port=px_port, upstream_url=f"http://127.0.0.1:{up_port}", on_exchange=cb)
    try:
        async with httpx.AsyncClient() as c:
            r = await c.post(f"http://127.0.0.1:{px_port}/api/x", json={"k": 1})
        assert r.status_code == 201 and seen and seen[0]["body"] == {"k": 1}
        with pytest.raises(AppError) as busy:  # the port is taken now
            await HttpxReverseProxy().start(
                listen_port=px_port, upstream_url=f"http://127.0.0.1:{up_port}", on_exchange=cb
            )
        assert busy.value.code == "SERVICE_UNAVAILABLE"
    finally:
        await proxy.stop()
        up.should_exit = True
        await up_task


async def test_real_proxy_refuses_external_upstream_before_binding() -> None:
    with pytest.raises(AppError):
        await HttpxReverseProxy().start(
            listen_port=_free_port(), upstream_url="https://api.example.com", on_exchange=_noop
        )


async def _noop(_: dict[str, Any]) -> None:
    return None


async def test_mock_proxy_runner_injects_exchanges() -> None:
    got: list[dict[str, Any]] = []

    async def cb(ex: dict[str, Any]) -> None:
        got.append(ex)

    r = MockProxyRunner()
    await r.start(listen_port=1, upstream_url="http://127.0.0.1", on_exchange=cb)
    await r.inject({"a": 1})
    await r.stop()
    assert got == [{"a": 1}] and not r.running
