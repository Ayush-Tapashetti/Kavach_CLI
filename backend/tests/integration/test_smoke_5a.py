from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path

import kavach.storage.models as m
import pytest
from fastapi.testclient import TestClient
from kavach.app import create_app
from kavach.config import Settings
from kavach.domain.enums import (
    AuthScheme,
    BaselineState,
    FindingSource,
    FixOrigin,
    Framework,
    PolicyEffect,
    PolicyRequirement,
    PolicySource,
    RuleKind,
    ScanStatus,
    ScanTrigger,
    Severity,
)
from kavach.storage.session import apply_migrations, make_engine
from pydantic import ValidationError
from sqlalchemy import inspect
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, SQLModel, create_engine, func, select

NOW = datetime(2026, 1, 1, tzinfo=UTC)


def test_config_rejects_non_loopback_host() -> None:
    with pytest.raises(ValidationError):
        Settings(host="0.0.0.0")  # noqa: S104
    assert Settings(host="127.0.0.1").host == "127.0.0.1"


def test_config_rejects_bad_port() -> None:
    with pytest.raises(ValidationError):
        Settings(port=0)


def test_health_and_ready(settings: Settings) -> None:
    with TestClient(create_app(settings)) as client:
        assert client.get("/health").json() == {"status": "ok"}
        r = client.get("/ready")
        assert r.status_code == 200 and r.json()["db"] is True


def test_ready_is_503_when_db_unreachable(settings: Settings) -> None:
    with TestClient(create_app(settings)) as client:
        client.app.state.engine = create_engine("sqlite+pysqlite:////nonexistent_kavach_dir/x.db")  # type: ignore[attr-defined]
        assert client.get("/ready").status_code == 503
        assert client.get("/health").status_code == 200  # liveness stays independent


def test_migration_matches_models(tmp_path: Path) -> None:
    eng = make_engine(str(tmp_path / "mig.db"))
    assert apply_migrations(eng) >= 1
    insp = inspect(eng)
    for name, table in SQLModel.metadata.tables.items():
        assert {c["name"] for c in insp.get_columns(name)} == {c.name for c in table.columns}, name
        assert {i["name"] for i in insp.get_indexes(name)} >= {i.name for i in table.indexes}, name


def _count(session: Session, model: type[SQLModel]) -> int:
    return int(session.exec(select(func.count()).select_from(model)).one())


def _project() -> m.Project:
    return m.Project(
        root_path="/p/" + uuid.uuid4().hex, name="p", languages=["python"], created_at=NOW, updated_at=NOW
    )


def test_one_row_per_entity_roundtrips(session: Session) -> None:
    proj = _project()
    session.add(proj)
    session.commit()
    ep = m.Endpoint(
        project_id=proj.id,
        method="GET",
        path="/x",
        framework=Framework.FASTAPI,
        file_path="a.py",
        line=1,
        auth_scheme=AuthScheme.NONE,
        created_at=NOW,
        updated_at=NOW,
    )
    rule = m.Rule(
        key="KV-TEST",
        owasp_category="API1:2023",
        title="t",
        description="d",
        kind=RuleKind.STATIC,
        default_severity=Severity.HIGH,
        languages=["python"],
        fixable=False,
        enabled_by_default=True,
    )
    pol = m.Policy(project_id=proj.id, source=PolicySource.DEFAULT, loaded_at=NOW)
    run = m.ScanRun(project_id=proj.id, trigger=ScanTrigger.MANUAL, status=ScanStatus.RUNNING, started_at=NOW)
    session.add_all([ep, rule, pol, run])
    session.commit()
    pr = m.PolicyRule(
        policy_id=pol.id,
        name="n",
        match_path="/*",
        requirement=PolicyRequirement.AUTHN,
        effect=PolicyEffect.REQUIRE,
    )
    fnd = m.Finding(
        project_id=proj.id,
        rule_id=rule.id,
        endpoint_id=ep.id,
        scan_run_id=run.id,
        fingerprint="fp",
        source=FindingSource.STATIC,
        severity=Severity.HIGH,
        confidence=0.9,
        message="msg",
        first_seen_at=NOW,
        last_seen_at=NOW,
    )
    smp = m.TrafficSample(
        endpoint_id=ep.id, shape={"a": "int"}, body_size_bytes=3, entropy_bits=1.0, observed_at=NOW
    )
    bl = m.PayloadBaseline(endpoint_id=ep.id, state=BaselineState.LEARNING, key_stats={}, updated_at=NOW)
    session.add_all([pr, fnd, smp, bl])
    session.commit()
    fix = m.FixSuggestion(
        finding_id=fnd.id,
        origin=FixOrigin.TEMPLATE,
        diff_text="--- a",
        explanation="e",
        base_file_hash="h",
        created_at=NOW,
    )
    session.add(fix)
    session.commit()
    for model in (
        m.Project,
        m.Endpoint,
        m.Rule,
        m.Policy,
        m.PolicyRule,
        m.ScanRun,
        m.Finding,
        m.FixSuggestion,
        m.TrafficSample,
        m.PayloadBaseline,
    ):
        assert _count(session, model) == 1, model.__name__
    assert session.get(m.Finding, fnd.id).confidence == 0.9  # type: ignore[union-attr]


def test_constraints_are_enforced(session: Session) -> None:
    a = _project()
    session.add(a)
    session.commit()
    dup = m.Project(root_path=a.root_path, name="dup", languages=[], created_at=NOW, updated_at=NOW)
    session.add(dup)
    with pytest.raises(IntegrityError):
        session.commit()
    session.rollback()
    orphan = m.Endpoint(
        project_id=uuid.uuid4(),
        method="GET",
        path="/",
        framework=Framework.EXPRESS,
        file_path="a.ts",
        line=1,
        auth_scheme=AuthScheme.NONE,
        created_at=NOW,
        updated_at=NOW,
    )
    session.add(orphan)
    with pytest.raises(IntegrityError):  # foreign keys are really on
        session.commit()


def test_cascade_delete(session: Session) -> None:
    proj = _project()
    session.add(proj)
    session.commit()
    session.add(
        m.ScanRun(project_id=proj.id, trigger=ScanTrigger.WATCH, status=ScanStatus.COMPLETED, started_at=NOW)
    )
    session.commit()
    session.delete(proj)
    session.commit()
    assert _count(session, m.ScanRun) == 0
