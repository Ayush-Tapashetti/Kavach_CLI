"""Finding identity, reconciliation and the finding state machine. Pure."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from kavach.domain.enums import FindingStatus
from kavach.domain.values import RawFinding
from kavach.errors import AppError


def fingerprint_finding(f: RawFinding, occurrence: int = 0) -> str:
    """Stable across line shifts: uses rule, file, endpoint and normalised code context, not line numbers."""
    ctx = re.sub(r"\s+", " ", f.context).strip()
    raw = "\x1f".join([f.rule_key, f.file_path or "", f.endpoint_key or "", ctx, str(occurrence)])
    return hashlib.sha256(raw.encode()).hexdigest()[:24]


def assign_fingerprints(findings: Sequence[RawFinding]) -> list[tuple[str, RawFinding]]:
    """Fingerprint a batch, numbering identical (rule, file, endpoint, context) repeats."""
    seen: dict[tuple[str, str, str, str], int] = {}
    out: list[tuple[str, RawFinding]] = []
    for f in findings:
        key = (f.rule_key, f.file_path or "", f.endpoint_key or "", re.sub(r"\s+", " ", f.context).strip())
        n = seen.get(key, 0)
        seen[key] = n + 1
        out.append((fingerprint_finding(f, n), f))
    return out


@dataclass(frozen=True)
class ExistingFinding:
    fingerprint: str
    status: FindingStatus
    file_path: str | None
    ref: Any = None  # caller's handle (e.g. the row id)


@dataclass(frozen=True)
class ScanScope:
    files: frozenset[str]  # files (re)scanned in this run, including deleted ones
    full: bool = False  # a full scan covers every file-backed finding


@dataclass
class FindingDiff:
    new: list[tuple[str, RawFinding]] = field(default_factory=list)
    persisting: list[str] = field(default_factory=list)
    resolve: list[ExistingFinding] = field(default_factory=list)  # open/fix_applied but gone
    reopen: list[ExistingFinding] = field(default_factory=list)  # resolved/fix_applied but present again


def reconcile_findings(
    existing: Sequence[ExistingFinding],
    current: Sequence[tuple[str, RawFinding]],
    scope: ScanScope,
    now: datetime,
) -> FindingDiff:
    """Compare stored findings with a fresh scan, touching only findings inside the scanned scope."""
    cur = {fp: f for fp, f in current}
    by_fp = {e.fingerprint: e for e in existing}
    diff = FindingDiff()
    for fp, f in current:
        e = by_fp.get(fp)
        if e is None:
            diff.new.append((fp, f))
            continue
        diff.persisting.append(fp)
        if e.status in (FindingStatus.RESOLVED, FindingStatus.FIX_APPLIED):
            diff.reopen.append(e)
    for e in existing:
        in_scope = e.file_path is not None and (scope.full or e.file_path in scope.files)
        if (
            in_scope
            and e.fingerprint not in cur
            and e.status in (FindingStatus.OPEN, FindingStatus.FIX_APPLIED)
        ):
            diff.resolve.append(e)
    return diff


# --------------------------------------------------------------------------- state machine
_TABLE: dict[tuple[FindingStatus, str], tuple[FindingStatus, str]] = {
    (FindingStatus.OPEN, "apply_fix"): (FindingStatus.FIX_APPLIED, "fix_applied"),
    (FindingStatus.OPEN, "rescan_absent"): (FindingStatus.RESOLVED, ""),
    (FindingStatus.OPEN, "suppress"): (FindingStatus.SUPPRESSED, "reason"),
    (FindingStatus.FIX_APPLIED, "rescan_absent"): (FindingStatus.RESOLVED, ""),
    (FindingStatus.FIX_APPLIED, "rescan_present"): (FindingStatus.OPEN, ""),
    (FindingStatus.SUPPRESSED, "unsuppress"): (FindingStatus.OPEN, ""),
    (FindingStatus.RESOLVED, "rescan_present"): (FindingStatus.OPEN, ""),
}


def transition_finding(
    state: FindingStatus, event: str, ctx: Mapping[str, Any] | None = None
) -> FindingStatus:
    ctx = ctx or {}
    target = _TABLE.get((state, event))
    if target is None:
        raise AppError("ILLEGAL_TRANSITION", details={"from": state.value, "event": event})
    to, guard = target
    if guard == "fix_applied" and not ctx.get("fix_applied"):
        raise AppError("GUARD_FAILED", details={"guard": "an applied fix is required"})
    if guard == "reason" and not str(ctx.get("reason") or "").strip():
        raise AppError("GUARD_FAILED", details={"guard": "a suppression reason is required"})
    return to
