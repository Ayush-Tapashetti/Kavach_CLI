"""Scan service: files -> endpoints + findings, reconciled and persisted in one transaction."""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from uuid import UUID

from sqlalchemy import Engine
from sqlmodel import Session, func, select

from kavach.config import Settings
from kavach.domain.enums import FindingStatus, ScanStatus, ScanTrigger
from kavach.domain.extract import extract_endpoints, extract_file_facts
from kavach.domain.findings import (
    ExistingFinding,
    ScanScope,
    assign_fingerprints,
    reconcile_findings,
    transition_finding,
)
from kavach.domain.parsing import language_for_path
from kavach.domain.policy import evaluate_policy
from kavach.domain.rules.catalog import RULES
from kavach.domain.rules.static import evaluate_static_rules
from kavach.domain.secrets import mask_sensitive
from kavach.domain.values import EndpointDescriptor, FileFacts, RawFinding, SourceFile
from kavach.errors import AppError
from kavach.log import get_logger
from kavach.schemas.findings import FindingResponse
from kavach.schemas.scan import ScanRequest, ScanResponse, ScanRunResponse
from kavach.schemas.watch import WatchEvent
from kavach.services.common import (
    SKIP_DIRS,
    Clock,
    db_time,
    effective_policy,
    ensure_project,
    ensure_rules,
    resolve_root,
    to_finding_response,
    utcnow,
)
from kavach.storage.models import Endpoint, Finding, Project, ScanRun

log = get_logger("scan")
_STATIC_RULES = [r for r in RULES if r.kind.value == "static"]
Publish = Callable[[WatchEvent], None]


def _rel(root: Path, p: Path) -> str:
    return p.relative_to(root).as_posix()


def collect_sources(
    root: Path, paths: list[str] | None, max_bytes: int
) -> tuple[list[SourceFile], set[str], int]:
    """Return (sources, deleted relative paths, skipped count). Walks `root` unless `paths` is given."""
    sources: list[SourceFile] = []
    deleted: set[str] = set()
    skipped = 0
    candidates: list[Path] = []
    if paths is None:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            candidates += [Path(dirpath) / f for f in sorted(filenames)]
    else:
        for raw in paths:
            try:
                p = (root / raw).resolve() if not Path(raw).is_absolute() else Path(raw).resolve()
                inside = p.is_relative_to(root)
                skip = inside and any(part in SKIP_DIRS for part in p.relative_to(root).parts)
                is_file, exists = (p.is_file(), p.exists()) if inside and not skip else (False, True)
            except (OSError, ValueError) as err:  # over-long names, NUL bytes
                raise AppError("VALIDATION_FAILED", details={"paths": "invalid path"}) from err
            if not inside:
                raise AppError("VALIDATION_FAILED", details={"paths": "must be inside the project root"})
            if skip:
                continue
            if is_file:
                candidates.append(p)
            elif not exists and language_for_path(str(p)) is not None:
                deleted.add(_rel(root, p))
    for p in candidates:
        lang = language_for_path(str(p))
        if lang is None:
            continue
        try:
            if p.stat().st_size > max_bytes:
                skipped += 1
                continue
            sources.append(SourceFile(_rel(root, p), lang, p.read_text(encoding="utf-8", errors="replace")))
        except OSError:
            skipped += 1
    return sources, deleted, skipped


def _analyse(
    sources: list[SourceFile],
) -> tuple[list[EndpointDescriptor], list[FileFacts], list[RawFinding], int]:
    endpoints: list[EndpointDescriptor] = []
    facts: list[FileFacts] = []
    raws: list[RawFinding] = []
    failed = 0
    for src in sources:
        try:
            eps = extract_endpoints(src)
            raws += evaluate_static_rules(eps, src, _STATIC_RULES)
            facts.append(extract_file_facts(src))
            endpoints += eps
        except AppError as err:  # an unparsable file must not abort the whole scan
            failed += 1
            log.warning("file skipped", extra={"file": src.path, "code": err.code})
    return endpoints, facts, raws, failed


def _upsert_endpoints(
    session: Session,
    project: Project,
    found: list[EndpointDescriptor],
    scope_files: set[str],
    full: bool,
    now: datetime,
) -> dict[str, UUID]:
    rows = {
        (e.method, e.path): e for e in session.exec(select(Endpoint).where(Endpoint.project_id == project.id))
    }
    seen: set[tuple[str, str]] = set()
    for d in found:
        key = (d.method, d.path)
        seen.add(key)
        row = rows.get(key)
        if row is None:
            row = Endpoint(
                project_id=project.id, method=d.method, path=d.path, framework=d.framework,
                file_path=d.file_path, line=d.line, handler_name=d.handler_name, auth_scheme=d.auth_scheme,
                request_schema=d.request_schema, response_schema=d.response_schema, is_active=True,
                created_at=now, updated_at=now,
            )  # fmt: skip
            session.add(row)
            rows[key] = row
        else:
            row.file_path, row.line, row.handler_name = d.file_path, d.line, d.handler_name
            row.framework, row.auth_scheme, row.is_active, row.updated_at = (
                d.framework,
                d.auth_scheme,
                True,
                now,
            )
            row.request_schema, row.response_schema = d.request_schema, d.response_schema
    for key, row in rows.items():
        if key not in seen and row.is_active and (full or row.file_path in scope_files):
            row.is_active, row.updated_at = False, now
    session.flush()
    return {f"{m} {p}": e.id for (m, p), e in rows.items()}


def _count_open(session: Session, project_id: UUID) -> int:
    stmt = (
        select(func.count())
        .select_from(Finding)
        .where(Finding.project_id == project_id, Finding.status == FindingStatus.OPEN)
    )
    return int(session.exec(stmt).one())


def _run_response(run: ScanRun) -> ScanRunResponse:
    return ScanRunResponse(
        id=run.id, trigger=run.trigger, status=run.status, files_scanned=run.files_scanned,
        duration_ms=run.duration_ms, new_findings=run.new_findings, resolved_findings=run.resolved_findings,
        started_at=run.started_at, finished_at=run.finished_at,
    )  # fmt: skip


class _Service:
    def __init__(self, engine: Engine, settings: Settings, clock: Clock, publish: Publish | None) -> None:
        self.engine, self.settings, self.clock, self.publish = engine, settings, clock, publish

    def scan(self, req: ScanRequest, trigger: ScanTrigger = ScanTrigger.MANUAL) -> ScanResponse:
        t0 = time.perf_counter()
        root = resolve_root(self.settings, req.project_root)
        started = db_time(self.clock())
        with Session(self.engine) as s:
            project = ensure_project(s, root, started)
            run = ScanRun(
                project_id=project.id, trigger=trigger, status=ScanStatus.RUNNING, started_at=started
            )
            s.add(run)
            s.commit()
            run_id, project_id = run.id, project.id
        try:
            response, reopened = self._run(root, req, trigger, run_id, project_id, t0)
        except BaseException:
            self._mark_failed(run_id, t0)
            raise
        self._publish(response, reopened)
        return response

    def _run(
        self, root: Path, req: ScanRequest, trigger: ScanTrigger, run_id: UUID, project_id: UUID, t0: float
    ) -> tuple[ScanResponse, list[FindingResponse]]:
        full = req.paths is None or req.full
        sources, deleted, skipped = collect_sources(root, req.paths, self.settings.max_file_bytes)
        endpoints, facts, raws_static, failed = _analyse(sources)
        now = self.clock()
        now_db = db_time(now)
        scope_files = {s.path for s in sources} | deleted
        with Session(self.engine) as s, s.begin():  # one transaction: all writes commit or none do
            project = s.get(Project, project_id)
            run = s.get(ScanRun, run_id)
            if project is None or run is None:
                raise AppError("PROJECT_NOT_FOUND")
            rules = ensure_rules(s)
            policy = effective_policy(s, project_id, now)
            raws = raws_static + evaluate_policy(endpoints, facts, policy)
            ep_ids = _upsert_endpoints(s, project, endpoints, scope_files, full, now_db)

            existing_rows = {
                f.fingerprint: f for f in s.exec(select(Finding).where(Finding.project_id == project_id))
            }
            existing = [
                ExistingFinding(f.fingerprint, f.status, f.file_path, f) for f in existing_rows.values()
            ]
            current = assign_fingerprints(raws)
            diff = reconcile_findings(existing, current, ScanScope(frozenset(scope_files), full), now)
            by_fp = dict(current)

            new_rows: list[tuple[Finding, str]] = []
            for fp, raw in diff.new:
                row = Finding(
                    project_id=project_id, rule_id=rules[raw.rule_key].id,
                    endpoint_id=ep_ids.get(raw.endpoint_key) if raw.endpoint_key else None,
                    scan_run_id=run_id, fingerprint=fp, source=raw.source, severity=raw.severity,
                    confidence=raw.confidence, status=FindingStatus.OPEN, file_path=raw.file_path,
                    line_start=raw.line_start, line_end=raw.line_end, message=mask_sensitive(raw.message),
                    evidence_masked=mask_sensitive(raw.evidence) if raw.evidence else None,
                    first_seen_at=now_db, last_seen_at=now_db,
                )  # fmt: skip
                s.add(row)
                new_rows.append((row, raw.rule_key))
            for fp in diff.persisting:
                row, raw = existing_rows[fp], by_fp[fp]
                row.last_seen_at, row.line_start, row.line_end = now_db, raw.line_start, raw.line_end
                row.severity, row.confidence, row.scan_run_id = raw.severity, raw.confidence, run_id
            reopened_rows: list[Finding] = []
            for e in diff.reopen:
                row = e.ref
                row.status = transition_finding(row.status, "rescan_present")
                row.resolved_at = None
                reopened_rows.append(row)
            resolved_ids: list[UUID] = []
            for e in diff.resolve:
                row = e.ref
                row.status = transition_finding(row.status, "rescan_absent")
                row.resolved_at = now_db
                resolved_ids.append(row.id)

            run.status = ScanStatus.COMPLETED
            run.files_scanned = len(sources)
            run.new_findings, run.resolved_findings = len(new_rows), len(resolved_ids)
            run.finished_at = now_db
            run.duration_ms = int((time.perf_counter() - t0) * 1000)
            s.flush()
            new: list[FindingResponse] = [to_finding_response(r, rules[k]) for r, k in new_rows]
            rule_by_id = {r.id: r for r in rules.values()}
            reopened = [to_finding_response(r, rule_by_id[r.rule_id]) for r in reopened_rows]
            response = ScanResponse(
                run=_run_response(run),
                new=new,
                resolved_ids=resolved_ids,
                open_total=_count_open(s, project_id),
            )
        log.info(
            "scan complete",
            extra={"trigger": trigger.value, "files": len(sources), "failed_files": failed,
                   "skipped": skipped, "new": len(new), "resolved": len(resolved_ids)},
        )  # fmt: skip
        return response, reopened

    def _mark_failed(self, run_id: UUID, t0: float) -> None:
        with Session(self.engine) as s, s.begin():
            run = s.get(ScanRun, run_id)
            if run is not None:
                run.status = ScanStatus.FAILED
                run.finished_at = db_time(self.clock())
                run.duration_ms = int((time.perf_counter() - t0) * 1000)

    def _publish(self, resp: ScanResponse, reopened: list[FindingResponse]) -> None:
        if self.publish is None:
            return
        for f in [*resp.new, *reopened]:  # a regression is as noteworthy as a brand-new finding
            self.publish(WatchEvent(type="finding_new", data=f.model_dump(mode="json")))
        for rid in resp.resolved_ids:
            self.publish(WatchEvent(type="finding_resolved", data={"id": str(rid)}))
        self.publish(
            WatchEvent(
                type="scan_completed",
                data={
                    "run_id": str(resp.run.id),
                    "open_total": resp.open_total,
                    "new": len(resp.new),
                    "resolved": len(resp.resolved_ids),
                    "files": resp.run.files_scanned,
                },
            )  # fmt: skip
        )


def create_scan_service(
    *, engine: Engine, settings: Settings, clock: Clock = utcnow, publish: Publish | None = None
) -> _Service:
    return _Service(engine, settings, clock, publish)


__all__ = ["collect_sources", "create_scan_service"]
