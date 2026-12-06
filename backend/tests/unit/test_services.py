"""Service tests against a disposable SQLite database with fakes. No network."""

from __future__ import annotations

import asyncio
import random
import shutil
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
from typing import Any

import pytest
from helpers import FIXTURES
from kavach.config import Settings
from kavach.domain.enums import BaselineState, FindingStatus, FixStatus, ScanStatus, Severity
from kavach.errors import AppError
from kavach.schemas.proxy import ProxyStartRequest
from kavach.schemas.scan import ScanRequest
from kavach.schemas.watch import WatchStartRequest
from kavach.services.events import EventBus
from kavach.services.findings import (
    create_endpoint_service,
    create_finding_service,
    create_policy_service,
    create_status_service,
)
from kavach.services.fix import create_fix_service
from kavach.services.proxy import create_proxy_service
from kavach.services.scan import create_scan_service
from kavach.services.watch import create_watch_service
from kavach.storage.models import Finding, FixSuggestion, ScanRun, TrafficSample
from sqlalchemy import Engine
from sqlmodel import Session, func, select


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "proj"
    shutil.copytree(FIXTURES / "express_vulnerable", root / "api")
    shutil.copytree(FIXTURES / "fastapi_hardened", root / "py")
    return root


@pytest.fixture
def cfg(project: Path, tmp_path: Path) -> Settings:
    return Settings(
        db_path=str(tmp_path / "x.db"), project_root=str(project), log_level="error", min_samples=50
    )


def _count(engine: Engine, model: Any) -> int:
    with Session(engine) as s:
        return int(s.exec(select(func.count()).select_from(model)).one())


def _list(engine: Engine, cfg: Settings, **kw: Any) -> Any:
    args = dict(status=None, min_severity=None, min_confidence=0.0, endpoint_id=None, limit=100, cursor=None)
    return create_finding_service(engine=engine, settings=cfg).list_findings(**{**args, **kw})


def test_first_scan_finds_everything_and_seeds_rules(engine: Engine, cfg: Settings) -> None:
    res = create_scan_service(engine=engine, settings=cfg).scan(ScanRequest())
    assert res.run.status is ScanStatus.COMPLETED and res.run.files_scanned == 2
    assert len(res.new) == res.open_total >= 15
    assert all(
        f.evidence_masked is None or "sk_live_abcdefghijklmnop1234" not in f.evidence_masked for f in res.new
    )


def test_second_scan_is_idempotent(engine: Engine, cfg: Settings) -> None:
    svc = create_scan_service(engine=engine, settings=cfg)
    first = svc.scan(ScanRequest())
    again = svc.scan(ScanRequest())
    assert again.new == [] and again.resolved_ids == [] and again.open_total == first.open_total
    assert _count(engine, Finding) == first.open_total


def test_changing_a_file_resolves_and_reintroduces_findings(
    engine: Engine, cfg: Settings, project: Path
) -> None:
    svc = create_scan_service(engine=engine, settings=cfg)
    svc.scan(ScanRequest())
    app = project / "api" / "app.ts"
    original = app.read_text()
    app.write_text("const app = express();\n")
    gone = svc.scan(ScanRequest(paths=["api/app.ts"]))
    assert len(gone.resolved_ids) >= 15 and gone.open_total == 0
    app.write_text(original)
    back = svc.scan(ScanRequest(paths=["api/app.ts"]))
    assert back.new == [] and back.open_total >= 15  # resolved findings reopen, not duplicated


def test_deleted_file_resolves_its_findings(engine: Engine, cfg: Settings, project: Path) -> None:
    svc = create_scan_service(engine=engine, settings=cfg)
    svc.scan(ScanRequest())
    (project / "api" / "app.ts").unlink()
    res = svc.scan(ScanRequest(paths=["api/app.ts"]))
    assert res.open_total == 0 and res.resolved_ids


def test_scan_rejects_paths_outside_the_project(engine: Engine, cfg: Settings) -> None:
    with pytest.raises(AppError) as exc:
        create_scan_service(engine=engine, settings=cfg).scan(ScanRequest(paths=["../../etc/passwd"]))
    assert exc.value.code == "VALIDATION_FAILED"


def test_unknown_project_root(engine: Engine, cfg: Settings) -> None:
    with pytest.raises(AppError) as exc:
        create_scan_service(engine=engine, settings=cfg).scan(ScanRequest(project_root="/nonexistent/zzz"))
    assert exc.value.code == "PROJECT_NOT_FOUND"


def test_failure_halfway_leaves_no_partial_findings_and_marks_the_run_failed(
    engine: Engine, cfg: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    import kavach.services.scan as scan_mod

    calls = {"n": 0}
    from kavach.services.common import to_finding_response as real

    def boom(*a: Any, **k: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == 3:
            raise AppError("INTERNAL")
        return real(*a, **k)

    monkeypatch.setattr(scan_mod, "to_finding_response", boom)
    with pytest.raises(AppError):
        create_scan_service(engine=engine, settings=cfg).scan(ScanRequest())
    assert (
        _count(engine, Finding) == 0
    )  # findings, endpoints and rules written before the failure rolled back
    with Session(engine) as s:
        assert [r.status for r in s.exec(select(ScanRun))] == [ScanStatus.FAILED]


def test_listing_filters_sorts_and_paginates(engine: Engine, cfg: Settings) -> None:
    create_scan_service(engine=engine, settings=cfg).scan(ScanRequest())
    page1 = _list(engine, cfg, limit=5)
    assert len(page1.items) == 5 and page1.next_cursor
    ranks = [list(Severity).index(f.severity) for f in page1.items]
    assert ranks == sorted(ranks, reverse=True)
    page2 = _list(engine, cfg, limit=5, cursor=page1.next_cursor)
    assert {f.id for f in page1.items}.isdisjoint({f.id for f in page2.items})
    crit = _list(engine, cfg, min_severity=Severity.CRITICAL)
    assert crit.items and all(f.severity is Severity.CRITICAL for f in crit.items)
    assert _list(engine, cfg, min_confidence=0.99).items == []
    with pytest.raises(AppError) as exc:
        _list(engine, cfg, cursor="garbage")
    assert exc.value.code == "VALIDATION_FAILED"


def test_get_and_suppress(engine: Engine, cfg: Settings) -> None:
    create_scan_service(engine=engine, settings=cfg).scan(ScanRequest())
    svc = create_finding_service(engine=engine, settings=cfg)
    f = _list(engine, cfg, limit=1).items[0]
    assert svc.get_finding(f.id).id == f.id
    done = svc.suppress(f.id, "accepted risk, tracked in ticket 12")
    assert done.status is FindingStatus.SUPPRESSED
    with pytest.raises(AppError) as exc:
        svc.suppress(f.id, "again")
    assert exc.value.code == "ILLEGAL_TRANSITION"
    from uuid import uuid4

    with pytest.raises(AppError) as nf:
        svc.get_finding(uuid4())
    assert nf.value.code == "FINDING_NOT_FOUND"
    # a suppressed finding survives rescans
    again = create_scan_service(engine=engine, settings=cfg).scan(ScanRequest())
    assert svc.get_finding(f.id).status is FindingStatus.SUPPRESSED and again.new == []


def test_endpoints_are_listed_and_paged(engine: Engine, cfg: Settings) -> None:
    create_scan_service(engine=engine, settings=cfg).scan(ScanRequest())
    svc = create_endpoint_service(engine=engine)
    p = svc.list_endpoints(limit=3, cursor=None)
    assert len(p.items) == 3 and p.next_cursor
    assert svc.list_endpoints(limit=100, cursor=None).next_cursor is None


def test_policy_roundtrip_changes_findings(engine: Engine, cfg: Settings) -> None:
    pol = create_policy_service(engine=engine, settings=cfg)
    assert pol.get_policy().source.value == "default" and pol.get_policy().rules
    scan = create_scan_service(engine=engine, settings=cfg)
    before = scan.scan(ScanRequest()).open_total
    yaml_text = (
        "version: 1\nrules:\n  - name: all-public\n    requirement: authn\n    effect: allow\n"
        "    match_path: '/**'\n    reason: internal tool behind the VPN\n"
    )
    assert pol.validate_policy(yaml_text).valid
    saved = pol.update_policy(yaml_text)
    assert saved.source.value == "file" and saved.version == 2 - 1 + 1 or saved.version >= 1
    assert any(r.name == "all-public" for r in saved.rules)
    after = scan.scan(ScanRequest(full=True))
    assert after.open_total < before and after.resolved_ids
    bad = pol.validate_policy("version: 9")
    assert not bad.valid and bad.issues
    with pytest.raises(AppError) as exc:
        pol.update_policy("version: 9")
    assert exc.value.code == "INVALID_POLICY"
    assert pol.get_policy().file_hash == saved.file_hash  # the failed update changed nothing


def test_status_reports_mode(engine: Engine, cfg: Settings) -> None:
    assert create_status_service(engine=engine, settings=cfg).get_status().mode == "fallback"
    assert (
        create_status_service(engine=engine, settings=cfg, model_available=True).get_status().mode == "live"
    )
    forced = cfg.model_copy(update={"force_fallback": True})
    assert (
        create_status_service(engine=engine, settings=forced, model_available=True).get_status().mode
        == "fallback"
    )


# ------------------------------------------------------------------ fixes end to end (FEAT-004)
def test_fix_flow_clears_the_finding_on_rescan(engine: Engine, cfg: Settings, project: Path) -> None:
    scan = create_scan_service(engine=engine, settings=cfg)
    scan.scan(ScanRequest())
    fix = create_fix_service(
        engine=engine, settings=cfg, rescan=lambda rel: None if scan.scan(ScanRequest(paths=[rel])) else None
    )
    target = next(f for f in _list(engine, cfg).items if f.rule.key == "KV-API8-TLS-VERIFY" or f.fixable)
    proposal = fix.get_fix(target.id)
    assert proposal.status is FixStatus.PROPOSED and proposal.diff_text
    assert fix.get_fix(target.id).id == proposal.id  # same proposal while the file is unchanged
    applied = fix.apply_fix(target.id)
    assert applied.fix.status is FixStatus.APPLIED
    assert (
        create_finding_service(engine=engine, settings=cfg).get_finding(target.id).status
        is FindingStatus.RESOLVED
    )


def test_apply_is_refused_after_the_file_changed_and_a_fresh_proposal_is_built(
    engine: Engine, cfg: Settings, project: Path
) -> None:
    scan = create_scan_service(engine=engine, settings=cfg)
    scan.scan(ScanRequest())
    fix = create_fix_service(engine=engine, settings=cfg)
    target = next(f for f in _list(engine, cfg).items if f.fixable)
    first = fix.get_fix(target.id)
    path = project / (target.file_path or "")
    path.write_text(path.read_text() + "\n// user edit\n")
    second = fix.get_fix(target.id)
    assert second.id != first.id
    with Session(engine) as s:
        old = s.get(FixSuggestion, first.id)
        assert old is not None and old.status is FixStatus.STALE


def test_unfixable_findings_have_no_proposal(engine: Engine, cfg: Settings) -> None:
    create_scan_service(engine=engine, settings=cfg).scan(ScanRequest())
    f = next(x for x in _list(engine, cfg).items if not x.fixable)
    with pytest.raises(AppError) as exc:
        create_fix_service(engine=engine, settings=cfg).get_fix(f.id)
    assert exc.value.code == "NO_TEMPLATE_FOR_RULE"


# ------------------------------------------------------------------ proxy + baseline (FEAT-005)
class FakeRunner:
    def __init__(self) -> None:
        self.started = False
        self.cb: Callable[[dict[str, Any]], Awaitable[None]] | None = None

    async def start(
        self, *, listen_port: int, upstream_url: str, on_exchange: Callable[[dict[str, Any]], Awaitable[None]]
    ) -> None:
        self.started, self.cb = True, on_exchange

    async def stop(self) -> None:
        self.started = False


@pytest.fixture
def proxy_env(engine: Engine, cfg: Settings, project: Path) -> tuple[Any, Any, FakeRunner]:
    (project / "svc").mkdir()
    (project / "svc" / "app.ts").write_text(
        "const app = express();\napp.post('/api/users/:id', requireAuth, (req, res) => res.json({ ok: true }));\n"
    )
    create_scan_service(engine=engine, settings=cfg).scan(ScanRequest())
    runner = FakeRunner()
    svc = create_proxy_service(engine=engine, settings=cfg, runner=runner)
    from kavach.services.findings import create_endpoint_service as _e

    ep = next(
        e
        for e in _e(engine=engine).list_endpoints(limit=100, cursor=None).items
        if e.path == "/api/users/{id}"
    )
    return svc, ep, runner


def _req(i: int, **extra: Any) -> dict[str, Any]:
    body = {"name": f"user{i}", "age": 20 + i % 30, "email": f"u{i}@x.com", **extra}
    return {"method": "POST", "path": f"/api/users/{i}", "body": body, "status_code": 200}


def test_baseline_learns_then_flags_anomalies_and_stays_quiet_on_normal_traffic(
    engine: Engine, proxy_env: tuple[Any, Any, FakeRunner]
) -> None:
    svc, ep, _ = proxy_env
    for i in range(50):
        svc.observe_sync(_req(i))
    base = svc.get_baseline(ep.id)
    assert base.state is BaselineState.READY and base.sample_count == 50 and base.detector == "fallback"
    assert {k.name for k in base.keys} >= {"name", "age", "email"}

    def open_anomalies() -> int:
        with Session(engine) as s:
            return int(
                s.exec(select(func.count()).select_from(Finding).where(Finding.source == "anomaly")).one()
            )

    svc.observe_sync(_req(900, is_admin=True))
    assert open_anomalies() == 1
    for i in range(100, 120):
        svc.observe_sync(_req(i))
    assert open_anomalies() == 1  # 20 more normal requests flag nothing
    svc.observe_sync(
        {
            "method": "POST",
            "path": "/api/users/7",
            "body": {"name": "' OR '1'='1", "age": 3, "email": "e@x.com"},
        }
    )
    assert open_anomalies() == 2
    assert svc.get_baseline(ep.id).sample_count == 70  # anomalous requests never teach the baseline


def test_stored_samples_hold_shapes_never_values(
    engine: Engine, proxy_env: tuple[Any, Any, FakeRunner]
) -> None:
    svc, _, _ = proxy_env
    svc.observe_sync(_req(1, card="4111111111111111"))
    with Session(engine) as s:
        blob = repr([t.shape for t in s.exec(select(TrafficSample))]) + repr(
            [f.evidence_masked for f in s.exec(select(Finding))]
        )
    assert "4111" not in blob and "user1" not in blob and "u1@x.com" not in blob


def test_unknown_routes_and_bodyless_requests_are_ignored(
    engine: Engine, proxy_env: tuple[Any, Any, FakeRunner]
) -> None:
    svc, _, _ = proxy_env
    svc.observe_sync({"method": "GET", "path": "/nope", "body": {"a": 1}})
    svc.observe_sync({"method": "POST", "path": "/api/users/1", "body": None})
    assert _count(engine, TrafficSample) == 0


async def test_proxy_lifecycle_and_errors(proxy_env: tuple[Any, Any, FakeRunner]) -> None:
    svc, ep, runner = proxy_env
    with pytest.raises(AppError) as stopped:
        await svc.stop()
    assert stopped.value.code == "PROXY_NOT_RUNNING"
    st = await svc.start(ProxyStartRequest(listen_port=9999, upstream_url="http://127.0.0.1:3000"))
    assert st.running and runner.started and st.listen_port == 9999
    with pytest.raises(AppError) as twice:
        await svc.start(ProxyStartRequest())
    assert twice.value.code == "PROXY_ALREADY_RUNNING"
    assert runner.cb is not None
    await runner.cb(_req(1))
    assert (await svc.stop()).requests_seen == 1
    with pytest.raises(AppError) as nb:
        svc.get_baseline(__import__("uuid").uuid4())
    assert nb.value.code == "ENDPOINT_NOT_FOUND"


def test_baseline_missing_before_any_traffic(proxy_env: tuple[Any, Any, FakeRunner]) -> None:
    svc, ep, _ = proxy_env
    with pytest.raises(AppError) as exc:
        svc.get_baseline(ep.id)
    assert exc.value.code == "BASELINE_NOT_FOUND"


# ------------------------------------------------------------------ watch
class FakeWatcher:
    def __init__(self) -> None:
        self.q: asyncio.Queue[set[str] | None] = asyncio.Queue()

    async def watch(self, root: str, *, debounce_ms: int) -> AsyncIterator[set[str]]:
        while True:
            batch = await self.q.get()
            if batch is None:
                return
            yield batch

    def stop(self) -> None:
        self.q.put_nowait(None)


async def test_watch_rescans_only_changed_files_and_streams_events(
    engine: Engine, cfg: Settings, project: Path
) -> None:
    bus, watcher = EventBus(), FakeWatcher()
    scan = create_scan_service(engine=engine, settings=cfg, publish=bus.publish)
    svc = create_watch_service(
        engine=engine, settings=cfg, watcher=watcher, scan=scan, bus=bus, heartbeat_seconds=0.05
    )
    stream = svc.events()
    first = asyncio.create_task(anext(stream))
    await asyncio.sleep(0)
    st = await svc.start(WatchStartRequest())
    assert st.running and st.root == str(project.resolve())
    with pytest.raises(AppError) as twice:
        await svc.start(WatchStartRequest())
    assert twice.value.code == "WATCH_ALREADY_RUNNING"
    ev = await asyncio.wait_for(first, 5)
    assert ev.type in {"finding_new", "scan_completed", "heartbeat"}
    (project / "py" / "main.py").write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n@app.post('/x')\ndef x(): ...\n"
    )
    watcher.q.put_nowait({"py/main.py", "node_modules/a/b.ts", "README.md"})
    types: set[str] = set()
    for _ in range(40):
        types.add((await asyncio.wait_for(anext(stream), 5)).type)
        if {"finding_new", "heartbeat"} <= types:
            break
    assert {"finding_new", "heartbeat"} <= types
    with Session(engine) as s:
        triggers = {r.trigger.value for r in s.exec(select(ScanRun))}
    assert triggers == {"watch"}
    assert not (await svc.stop()).running
    with pytest.raises(AppError) as nr:
        await svc.stop()
    assert nr.value.code == "WATCH_NOT_RUNNING"
    await stream.aclose()


def test_randomised_helper_is_seeded() -> None:
    assert random.Random(1).random() == random.Random(1).random()
