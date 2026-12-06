"""Fix service: propose a template patch, apply it only if the file is unchanged since."""

from __future__ import annotations

import os
import tempfile
from collections.abc import Callable
from pathlib import Path
from uuid import UUID

from sqlalchemy import Engine
from sqlmodel import Session, col, select

from kavach.config import Settings
from kavach.domain.enums import FixOrigin, FixStatus
from kavach.domain.findings import transition_finding
from kavach.domain.fixes import FixTarget, apply_patch, build_template_patch, file_hash, transition_fix
from kavach.domain.parsing import language_for_path
from kavach.domain.values import SourceFile
from kavach.errors import AppError
from kavach.schemas.findings import ApplyFixResponse, FixResponse
from kavach.services.common import Clock, db_time, load_finding, resolve_root, to_finding_response, utcnow
from kavach.storage.models import Endpoint, Finding, FixSuggestion, Project


def _resp(fix: FixSuggestion) -> FixResponse:
    return FixResponse(
        id=fix.id, finding_id=fix.finding_id, origin=fix.origin, diff_text=fix.diff_text,
        explanation=fix.explanation, status=fix.status, created_at=fix.created_at, applied_at=fix.applied_at,
    )  # fmt: skip


def _read(root: Path, finding: Finding) -> SourceFile:
    if not finding.file_path:
        raise AppError("PATCH_NOT_APPLICABLE", details={"reason": "finding is not tied to a file"})
    path = (root / finding.file_path).resolve()
    lang = language_for_path(str(path))
    if not path.is_relative_to(root) or lang is None or not path.is_file():
        raise AppError("PATCH_NOT_APPLICABLE", details={"reason": "file not found"})
    return SourceFile(finding.file_path, lang, path.read_text(encoding="utf-8"))


def _write_atomic(path: Path, text: str) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".kavach-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def create_fix_service(  # type: ignore[no-untyped-def]
    *, engine: Engine, settings: Settings, clock: Clock = utcnow, rescan: Callable[[str], None] | None = None
):
    def _root(s: Session, f: Finding) -> Path:
        project = s.get(Project, f.project_id)
        if project is None:
            raise AppError("PROJECT_NOT_FOUND")
        return resolve_root(settings, project.root_path)

    def _proposal(s: Session, f: Finding, rule_key: str, src: SourceFile) -> FixSuggestion:
        """Latest still-valid proposal for the file as it is now, else build a new one."""
        current = file_hash(src.text)
        for fx in s.exec(
            select(FixSuggestion)
            .where(FixSuggestion.finding_id == f.id, FixSuggestion.status == FixStatus.PROPOSED)
            .order_by(col(FixSuggestion.created_at).desc())
        ):
            if fx.base_file_hash == current:
                return fx
            fx.status = transition_fix(fx.status, "file_changed", {"base_matches": False})
        endpoint = s.get(Endpoint, f.endpoint_id) if f.endpoint_id else None
        patch = build_template_patch(
            FixTarget(
                rule_key,
                src.path,
                f.line_start or 0,
                f"{endpoint.method} {endpoint.path}" if endpoint else None,
            ),
            src,
        )
        fx = FixSuggestion(
            finding_id=f.id, origin=FixOrigin.TEMPLATE, diff_text=patch.diff_text, explanation=patch.explanation,
            base_file_hash=patch.base_file_hash, status=FixStatus.PROPOSED, created_at=db_time(clock()),
        )  # fmt: skip
        s.add(fx)
        s.flush()
        return fx

    class _Fix:
        def get_fix(self, finding_id: UUID) -> FixResponse:
            with Session(engine) as s, s.begin():
                f, rule = load_finding(s, finding_id)
                return _resp(_proposal(s, f, rule.key, _read(_root(s, f), f)))

        def apply_fix(self, finding_id: UUID) -> ApplyFixResponse:
            stale = False
            with Session(engine) as s, s.begin():
                f, rule = load_finding(s, finding_id)
                root = _root(s, f)
                src = _read(root, f)
                fx = _proposal(s, f, rule.key, src)  # re-proposes if the file moved on
                matches = fx.base_file_hash == file_hash(src.text)
                try:
                    new_text = apply_patch(src, fx.diff_text, fx.base_file_hash)
                except AppError as err:
                    if err.code != "STALE_BASE":
                        raise
                    stale, matches = True, False
                if matches and not stale:
                    f.status = transition_finding(f.status, "apply_fix", {"fix_applied": True})
                    fx.status = transition_fix(fx.status, "apply", {"base_matches": True})
                    fx.applied_at = db_time(clock())
                    # DB changes commit with the transaction; the file is written last so a failure rolls both back.
                    _write_atomic(root / src.path, new_text)
                    out = ApplyFixResponse(fix=_resp(fx), finding=to_finding_response(f, rule))
                    rel = src.path
                else:
                    fx.status = FixStatus.STALE
            if stale:
                raise AppError("STALE_BASE")
            if rescan is not None:
                rescan(rel)
            return out

    return _Fix()
