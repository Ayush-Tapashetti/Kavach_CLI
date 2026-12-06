"""Finding, endpoint, status and policy services (read-mostly, transactional writes)."""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import Engine
from sqlmodel import Session, col, select

from kavach import __version__
from kavach.config import Settings
from kavach.domain.enums import FindingStatus, PolicySource, Severity
from kavach.domain.findings import transition_finding
from kavach.domain.policy import parse_policy_yaml, validate_policy_yaml
from kavach.errors import AppError
from kavach.schemas.endpoints import EndpointPage, EndpointResponse
from kavach.schemas.findings import FindingPage, FindingResponse
from kavach.schemas.policy import PolicyIssue, PolicyResponse, PolicyRuleModel, PolicyValidateResponse
from kavach.schemas.status import StatusResponse
from kavach.services.common import (
    SEVERITY_RANK,
    Clock,
    db_time,
    decode_cursor,
    effective_policy,
    encode_cursor,
    ensure_project,
    ensure_rules,
    load_finding,
    resolve_root,
    sha,
    stored_override,
    to_finding_response,
    utcnow,
)
from kavach.storage.models import Endpoint, Finding, Policy, PolicyRule, Rule
from kavach.storage.session import check_database


def create_status_service(*, engine: Engine, settings: Settings, model_available: bool = False):  # type: ignore[no-untyped-def]
    class _Status:
        def get_status(self) -> StatusResponse:
            live = model_available and not settings.force_fallback
            return StatusResponse(
                mode="live" if live else "fallback", db=check_database(engine), version=__version__
            )

    return _Status()


def create_finding_service(*, engine: Engine, settings: Settings, clock: Clock = utcnow):  # type: ignore[no-untyped-def]
    class _Findings:
        def list_findings(
            self,
            *,
            status: FindingStatus | None,
            min_severity: Severity | None,
            min_confidence: float,
            endpoint_id: UUID | None,
            limit: int,
            cursor: str | None,
        ) -> FindingPage:
            offset = decode_cursor(cursor)
            with Session(engine) as s:
                rules: dict[UUID, Rule] = {r.id: r for r in s.exec(select(Rule))}
                stmt = select(Finding).where(Finding.confidence >= min_confidence)
                if status is not None:
                    stmt = stmt.where(Finding.status == status)
                if endpoint_id is not None:
                    stmt = stmt.where(Finding.endpoint_id == endpoint_id)
                rows = [
                    f for f in s.exec(stmt)
                    if min_severity is None or SEVERITY_RANK[f.severity] >= SEVERITY_RANK[min_severity]
                ]  # fmt: skip
                rows.sort(
                    key=lambda f: (
                        -SEVERITY_RANK[f.severity],
                        -f.confidence,
                        f.file_path or "",
                        f.line_start or 0,
                        str(f.id),
                    )
                )
                page = rows[offset : offset + limit]
                nxt = encode_cursor(offset + limit) if offset + limit < len(rows) else None
                return FindingPage(
                    items=[to_finding_response(f, rules[f.rule_id]) for f in page], next_cursor=nxt
                )

        def get_finding(self, finding_id: UUID) -> FindingResponse:
            with Session(engine) as s:
                f, rule = load_finding(s, finding_id)
                return to_finding_response(f, rule)

        def suppress(self, finding_id: UUID, reason: str) -> FindingResponse:
            with Session(engine) as s, s.begin():
                f, rule = load_finding(s, finding_id)
                f.status = transition_finding(f.status, "suppress", {"reason": reason})
                f.suppressed_reason = mask_reason(reason)
                return to_finding_response(f, rule)

    return _Findings()


def mask_reason(reason: str) -> str:
    from kavach.domain.secrets import mask_sensitive

    return mask_sensitive(reason.strip())


def create_endpoint_service(*, engine: Engine):  # type: ignore[no-untyped-def]
    class _Endpoints:
        def list_endpoints(self, *, limit: int, cursor: str | None) -> EndpointPage:
            offset = decode_cursor(cursor)
            with Session(engine) as s:
                rows = list(
                    s.exec(
                        select(Endpoint)
                        .order_by(col(Endpoint.path), col(Endpoint.method))
                        .offset(offset)
                        .limit(limit + 1)
                    )
                )
                items = [
                    EndpointResponse(
                        id=e.id, method=e.method, path=e.path, framework=e.framework, file_path=e.file_path,
                        line=e.line, handler_name=e.handler_name, auth_scheme=e.auth_scheme, is_active=e.is_active,
                    )
                    for e in rows[:limit]
                ]  # fmt: skip
                return EndpointPage(
                    items=items, next_cursor=encode_cursor(offset + limit) if len(rows) > limit else None
                )

    return _Endpoints()


def _policy_response(session: Session, project_id: UUID, now_clock: Clock) -> PolicyResponse:
    pol, _ = stored_override(session, project_id)
    doc = effective_policy(session, project_id, now_clock())
    return PolicyResponse(
        source=pol.source if pol else PolicySource.DEFAULT,
        file_hash=pol.file_hash if pol else None,
        version=pol.version if pol else doc.version,
        loaded_at=pol.loaded_at if pol else db_time(now_clock()),
        rules=[
            PolicyRuleModel(
                name=r.name, match_method=r.match_method, match_path=r.match_path, requirement=r.requirement,
                effect=r.effect, params=r.params, reason=r.reason,
                expires_at=_to_dt(r.expires_at),
            )
            for r in doc.rules
        ],
    )  # fmt: skip


def _to_dt(iso: str | None):  # type: ignore[no-untyped-def]
    from datetime import datetime

    return datetime.fromisoformat(iso) if iso else None


def create_policy_service(*, engine: Engine, settings: Settings, clock: Clock = utcnow):  # type: ignore[no-untyped-def]
    class _Policy:
        def get_policy(self) -> PolicyResponse:
            with Session(engine) as s, s.begin():
                project = ensure_project(s, resolve_root(settings, None), clock())
                return _policy_response(s, project.id, clock)

        def update_policy(self, yaml_text: str) -> PolicyResponse:
            doc = parse_policy_yaml(yaml_text)  # raises INVALID_POLICY before anything is written
            now = db_time(clock())
            with Session(engine) as s, s.begin():
                project = ensure_project(s, resolve_root(settings, None), clock())
                pol = s.exec(select(Policy).where(Policy.project_id == project.id)).first()
                if pol is None:
                    pol = Policy(project_id=project.id, source=PolicySource.FILE, loaded_at=now)
                    s.add(pol)
                    s.flush()
                else:
                    pol.version += 1
                for old in s.exec(select(PolicyRule).where(PolicyRule.policy_id == pol.id)):
                    s.delete(old)
                s.flush()
                for r in doc.rules:
                    s.add(
                        PolicyRule(
                            policy_id=pol.id, name=r.name, match_method=r.match_method, match_path=r.match_path,
                            requirement=r.requirement, effect=r.effect, params=r.params, reason=r.reason,
                            expires_at=_to_dt(r.expires_at),
                        )
                    )  # fmt: skip
                pol.source, pol.file_hash, pol.loaded_at = PolicySource.FILE, sha(yaml_text), now
                s.flush()
                return _policy_response(s, project.id, clock)

        def validate_policy(self, yaml_text: str) -> PolicyValidateResponse:
            issues = validate_policy_yaml(yaml_text)
            return PolicyValidateResponse(
                valid=not issues, issues=[PolicyIssue(path=i["path"], message=i["message"]) for i in issues]
            )

    return _Policy()


__all__ = [
    "AppError",
    "create_endpoint_service",
    "create_finding_service",
    "create_policy_service",
    "create_status_service",
    "ensure_rules",
]
