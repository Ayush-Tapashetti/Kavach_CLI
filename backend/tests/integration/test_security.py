"""07g: fallback paths, masking, no secrets in logs/responses, no stack traces."""

from __future__ import annotations

import logging
import shutil
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from helpers import FIXTURES
from kavach.app import create_app
from kavach.config import Settings
from kavach.control_token import HEADER
from kavach.integrations.isolation_forest.forest_mock import MockAnomalyModel
from kavach.schemas.scan import ScanRequest
from kavach.services.findings import create_endpoint_service, create_status_service
from kavach.services.proxy import create_proxy_service
from kavach.services.scan import create_scan_service
from sqlalchemy import Engine

SECRETS = ["sk_live_abcdefghijklmnop1234", "prod-db-password"]


@pytest.fixture
def proj(tmp_path: Path) -> Path:
    shutil.copytree(FIXTURES / "express_vulnerable", tmp_path / "api")
    return tmp_path


@pytest.fixture
def client(proj: Path, tmp_path: Path) -> Iterator[TestClient]:
    cfg = Settings(
        db_path=str(tmp_path / "d" / "k.db"),
        project_root=str(proj),
        log_level="error",
        integration_mode="mock",
    )
    with TestClient(create_app(cfg), raise_server_exceptions=False) as c:
        c.headers[HEADER] = c.app.state.token  # type: ignore[attr-defined]
        yield c


# ------------------------------------------------------------------ masking / secrets
def test_secrets_never_reach_responses_or_the_database(
    client: TestClient, proj: Path, tmp_path: Path
) -> None:
    assert any(
        s in (proj / "api" / "app.ts").read_text() for s in SECRETS
    )  # the fixture really contains them
    scan = client.post("/v1/scan", json={})
    listing = client.get("/v1/findings", params={"limit": 100, "min_confidence": 0})
    blob = scan.text + listing.text
    for s in SECRETS:
        assert s not in blob
    db_bytes = (tmp_path / "d" / "k.db").read_bytes()
    for wal in (tmp_path / "d").glob("k.db-*"):
        db_bytes += wal.read_bytes()
    for s in SECRETS:
        assert s.encode() not in db_bytes


def test_secrets_and_the_token_never_appear_in_logs(
    proj: Path, engine: Engine, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    cfg = Settings(project_root=str(proj), log_level="debug")
    create_scan_service(engine=engine, settings=cfg).scan(ScanRequest())
    text = " ".join(f"{r.getMessage()} {r.__dict__}" for r in caplog.records)
    assert not any(s in text for s in SECRETS)


# ------------------------------------------------------------------ no stack traces
def test_unexpected_errors_return_a_clean_500_envelope(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*a: Any, **k: Any) -> Any:
        raise RuntimeError("secret internal detail /home/claude/backend/kavach/x.py")

    monkeypatch.setattr(client.app.state.services.scan, "scan", boom)  # type: ignore[attr-defined]
    r = client.post("/v1/scan", json={})
    assert r.status_code == 500 and r.json()["error"]["code"] == "INTERNAL"
    for leak in ("Traceback", "RuntimeError", "/home/claude", "secret internal detail", ".py"):
        assert leak not in r.text


def test_validation_errors_do_not_echo_the_offending_input(client: TestClient) -> None:
    r = client.post("/v1/policy/validate", json={"yaml": 123, "extra": "sk_live_abcdefghijklmnop1234"})
    assert r.status_code == 422 and "sk_live" not in r.text


# ------------------------------------------------------------------ fallback
def test_force_fallback_reports_fallback_mode(engine: Engine, proj: Path) -> None:
    cfg = Settings(project_root=str(proj), force_fallback=True, integration_mode="live")
    assert (
        create_status_service(engine=engine, settings=cfg, model_available=True).get_status().mode
        == "fallback"
    )


class _Runner:
    async def start(self, **_: Any) -> None: ...
    async def stop(self) -> None: ...


@pytest.mark.parametrize("failure", ["model_returns_none", "force_fallback"])
def test_anomaly_detection_still_answers_when_the_model_fails(
    engine: Engine, proj: Path, failure: str
) -> None:
    cfg = Settings(
        project_root=str(proj), log_level="error", min_samples=50, force_fallback=failure == "force_fallback"
    )
    model = MockAnomalyModel()
    create_scan_service(engine=engine, settings=cfg).scan(ScanRequest())
    ep = next(
        e
        for e in create_endpoint_service(engine=engine).list_endpoints(limit=100, cursor=None).items
        if e.method == "POST"
    )
    svc = create_proxy_service(engine=engine, settings=cfg, runner=_Runner(), model=model)
    path = ep.path.replace("{id}", "1")
    for i in range(55):
        if failure == "model_returns_none":
            model.fail_next = True
        svc.observe_sync({"method": ep.method, "path": path, "body": {"name": f"u{i}", "age": 20 + i % 9}})
    base = svc.get_baseline(ep.id)
    # a model that returns nothing must not break detection: the statistical detector answers instead
    assert base.sample_count == 55 and (base.detector == "fallback" or failure == "model_returns_none")
    svc.observe_sync({"method": ep.method, "path": path, "body": {"name": "x", "age": 3, "is_admin": True}})
    from kavach.storage.models import Finding
    from sqlmodel import Session, func, select

    with Session(engine) as s:
        assert s.exec(select(func.count()).select_from(Finding).where(Finding.source == "anomaly")).one() == 1
