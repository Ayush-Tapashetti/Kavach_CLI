"""Helpers shared by the services: clock, project resolution, rule seeding, cursors, response mapping."""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Callable
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path

from sqlmodel import Session, col, select

from kavach.config import Settings
from kavach.domain.enums import PolicySource, Severity
from kavach.domain.policy import merge_policy, parse_policy_yaml
from kavach.domain.rules.catalog import BY_KEY, RULES
from kavach.domain.values import PolicyDoc, PolicyRuleDef
from kavach.errors import AppError
from kavach.schemas.findings import FindingResponse, RuleInfo
from kavach.storage.models import Finding, Policy, PolicyRule, Project, Rule

Clock = Callable[[], datetime]

SKIP_DIRS = frozenset(
    {
        "node_modules", ".git", ".kavach", ".venv", "venv", "__pycache__", "dist", "build",
        ".next", ".mypy_cache", ".pytest_cache", ".ruff_cache", "coverage", "site-packages",
    }
)  # fmt: skip
SEVERITY_RANK = {s: i for i, s in enumerate(Severity)}
DEFAULT_POLICY_PATH = Path(__file__).resolve().parents[1] / "policies" / "default.policy.yaml"


def utcnow() -> datetime:
    return datetime.now(UTC)


def db_time(dt: datetime) -> datetime:
    """The datetime columns require timezone-aware values: normalise everything to aware UTC."""
    return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


@lru_cache
def default_policy_text() -> str:
    return DEFAULT_POLICY_PATH.read_text(encoding="utf-8")


def resolve_root(settings: Settings, requested: str | None) -> Path:
    try:
        root = Path(requested or settings.project_root).expanduser().resolve()
        is_dir = root.is_dir()
    except (
        OSError,
        ValueError,
        RuntimeError,
    ) as err:  # over-long names, NUL bytes, unknown ~user, symlink loops
        raise AppError("PROJECT_NOT_FOUND") from err
    if not is_dir:
        raise AppError("PROJECT_NOT_FOUND", details={"root": str(root)[:200]})
    return root


def ensure_project(session: Session, root: Path, now: datetime) -> Project:
    found = session.exec(select(Project).where(Project.root_path == str(root))).first()
    if found:
        return found
    project = Project(
        root_path=str(root), name=root.name or str(root), languages=["typescript", "python"],
        created_at=db_time(now), updated_at=db_time(now),
    )  # fmt: skip
    session.add(project)
    session.flush()
    return project


def ensure_rules(session: Session) -> dict[str, Rule]:
    """Seed the Rule table from the catalog (idempotent) and return key -> row."""
    rows = {r.key: r for r in session.exec(select(Rule))}
    for d in RULES:
        if d.key not in rows:
            row = Rule(
                key=d.key, owasp_category=d.owasp_category, title=d.title, description=d.description,
                kind=d.kind, default_severity=d.default_severity, languages=[x.value for x in d.languages],
                fixable=d.fixable, enabled_by_default=d.enabled_by_default,
            )  # fmt: skip
            session.add(row)
            rows[d.key] = row
    session.flush()
    return rows


def to_finding_response(f: Finding, rule: Rule) -> FindingResponse:
    d = BY_KEY.get(rule.key)
    return FindingResponse(
        id=f.id,
        rule=RuleInfo(
            key=rule.key, owasp_category=rule.owasp_category, title=rule.title,
            default_severity=rule.default_severity,
        ),
        endpoint_id=f.endpoint_id, source=f.source, severity=f.severity, confidence=f.confidence,
        status=f.status, file_path=f.file_path, line_start=f.line_start, line_end=f.line_end,
        message=f.message, evidence_masked=f.evidence_masked, suppressed_reason=f.suppressed_reason,
        fixable=bool(d and d.fixable), first_seen_at=f.first_seen_at, last_seen_at=f.last_seen_at,
        resolved_at=f.resolved_at,
    )  # fmt: skip


def load_finding(session: Session, finding_id: object) -> tuple[Finding, Rule]:
    f = session.get(Finding, finding_id)
    if f is None:
        raise AppError("FINDING_NOT_FOUND")
    rule = session.get(Rule, f.rule_id)
    if rule is None:  # FK is RESTRICT, so this cannot happen unless the database was edited by hand
        raise AppError("FINDING_NOT_FOUND")
    return f, rule


# ------------------------------------------------------------------ policy
def stored_override(session: Session, project_id: object) -> tuple[Policy | None, PolicyDoc | None]:
    pol = session.exec(select(Policy).where(Policy.project_id == project_id)).first()
    if pol is None or pol.source is PolicySource.DEFAULT:
        return pol, None
    rows = session.exec(
        select(PolicyRule).where(PolicyRule.policy_id == pol.id).order_by(col(PolicyRule.name))
    )
    rules = tuple(
        PolicyRuleDef(
            name=r.name, match_method=r.match_method, match_path=r.match_path, requirement=r.requirement,
            effect=r.effect, params=r.params, reason=r.reason,
            expires_at=r.expires_at.date().isoformat() if r.expires_at else None,
        )
        for r in rows
    )  # fmt: skip
    return pol, PolicyDoc(version=pol.version, rules=rules)


def effective_policy(session: Session, project_id: object, now: datetime) -> PolicyDoc:
    _, override = stored_override(session, project_id)
    return merge_policy(parse_policy_yaml(default_policy_text()), override, now)


# ------------------------------------------------------------------ pagination
def encode_cursor(offset: int) -> str:
    return base64.urlsafe_b64encode(f"o:{offset}".encode()).decode()


def decode_cursor(cursor: str | None) -> int:
    if not cursor:  # absent or empty means the first page
        return 0
    try:
        raw = base64.urlsafe_b64decode(cursor.encode()).decode()
        offset = int(raw.removeprefix("o:")) if raw.startswith("o:") else -1
    except (ValueError, UnicodeDecodeError) as err:
        raise AppError("VALIDATION_FAILED", details={"cursor": "invalid"}) from err
    if offset < 0:
        raise AppError("VALIDATION_FAILED", details={"cursor": "invalid"})
    return offset
