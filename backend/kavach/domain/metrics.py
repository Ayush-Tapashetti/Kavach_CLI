"""Differentiator logic: zero-egress verdict, resource budgets and detection metrics. Pure."""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from dataclasses import dataclass

from kavach.domain.rules.catalog import BY_KEY
from kavach.domain.values import RawFinding


# ------------------------------------------------------------------ DIFF-001 zero egress
@dataclass(frozen=True)
class EgressAttempt:
    host: str
    port: int | None = None


@dataclass(frozen=True)
class EgressVerdict:
    ok: bool
    violations: tuple[EgressAttempt, ...]


def _is_local(host: str, allowlist: Sequence[str]) -> bool:
    if host in {"localhost", "", "::1"} or host.startswith("/") or host in allowlist:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def evaluate_egress_log(attempts: Sequence[EgressAttempt], allowlist: Sequence[str] = ()) -> EgressVerdict:
    bad = tuple(a for a in attempts if not _is_local(a.host, allowlist))
    return EgressVerdict(ok=not bad, violations=bad)


# ------------------------------------------------------------------ DIFF-002 budgets
@dataclass(frozen=True)
class BenchMeasurements:
    p95_scan_ms: float
    idle_rss_mb: float
    peak_rss_mb: float
    idle_cpu_pct: float


@dataclass(frozen=True)
class Budgets:
    incremental_scan_p95_ms: float = 300
    idle_rss_mb: float = 150
    peak_rss_mb: float = 300
    idle_cpu_pct: float = 2


@dataclass(frozen=True)
class BudgetCheck:
    name: str
    limit: float
    value: float
    ok: bool


@dataclass(frozen=True)
class BudgetReport:
    passed: bool
    checks: tuple[BudgetCheck, ...]


def check_budgets(m: BenchMeasurements, b: Budgets) -> BudgetReport:
    rows = (
        ("incremental_scan_p95_ms", b.incremental_scan_p95_ms, m.p95_scan_ms),
        ("idle_rss_mb", b.idle_rss_mb, m.idle_rss_mb),
        ("peak_rss_mb", b.peak_rss_mb, m.peak_rss_mb),
        ("idle_cpu_pct", b.idle_cpu_pct, m.idle_cpu_pct),
    )
    checks = tuple(BudgetCheck(n, lim, round(v, 2), v <= lim) for n, lim, v in rows)
    return BudgetReport(passed=all(c.ok for c in checks), checks=checks)


# ------------------------------------------------------------------ DIFF-003 detection metrics
@dataclass(frozen=True)
class LabeledFinding:
    file: str
    rule_key: str
    line: int


@dataclass(frozen=True)
class CategoryMetrics:
    tp: int
    fp: int
    fn: int

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 1.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 1.0


def compute_detection_metrics(
    expected: Sequence[LabeledFinding], actual: Sequence[RawFinding], line_tolerance: int = 2
) -> dict[str, CategoryMetrics]:
    """Match findings to labels by (file, rule) within a small line tolerance; group by OWASP category."""
    remaining = list(expected)
    counts: dict[str, list[int]] = {}

    def bucket(rule_key: str) -> list[int]:
        rule = BY_KEY.get(rule_key)
        return counts.setdefault(rule.owasp_category if rule else "other", [0, 0, 0])

    for f in actual:
        match = next(
            (
                e
                for e in remaining
                if e.file == f.file_path
                and e.rule_key == f.rule_key
                and abs(e.line - (f.line_start or 0)) <= line_tolerance
            ),
            None,
        )
        if match:
            remaining.remove(match)
            bucket(f.rule_key)[0] += 1
        else:
            bucket(f.rule_key)[1] += 1
    for e in remaining:
        bucket(e.rule_key)[2] += 1
    result = {cat: CategoryMetrics(*v) for cat, v in sorted(counts.items())}
    result["TOTAL"] = CategoryMetrics(*(sum(v[i] for v in counts.values()) for i in range(3)))
    return result
