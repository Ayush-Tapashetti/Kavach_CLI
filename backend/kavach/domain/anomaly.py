"""Self-learning payload baselines and anomaly scoring. Pure; O(1) per sample (Welford running statistics)."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from kavach.domain.enums import BaselineState
from kavach.domain.payload import PatternHit, PayloadShape, SchemaViolation
from kavach.errors import AppError

MAX_TRACKED_KEYS = 500
MIN_STAT_SAMPLES = 5


@dataclass(frozen=True)
class BaselineData:
    sample_count: int = 0
    key_stats: Mapping[str, Mapping[str, Any]] = field(
        default_factory=dict
    )  # key -> {"n": int, "types": {t: n}}
    size_mean: float = 0.0
    size_m2: float = 0.0
    entropy_mean: float = 0.0
    entropy_m2: float = 0.0


@dataclass(frozen=True)
class StatScore:
    unseen_keys: tuple[str, ...] = ()
    missing_keys: tuple[str, ...] = ()
    type_changes: tuple[str, ...] = ()
    size_z: float = 0.0
    entropy_z: float = 0.0
    score: float = 0.0


@dataclass(frozen=True)
class Thresholds:
    stat: float = 0.4
    model: float = 0.65
    injection: float = 0.9


@dataclass(frozen=True)
class AnomalyVerdict:
    is_anomalous: bool
    score: float
    rule_keys: tuple[str, ...]
    reasons: tuple[str, ...]
    detector: str  # 'model' | 'fallback'


def _welford(n: int, mean: float, m2: float, x: float) -> tuple[float, float]:
    delta = x - mean
    mean += delta / n
    return mean, m2 + delta * (x - mean)


def update_baseline(
    b: BaselineData, shape: PayloadShape, size_bytes: float, entropy_bits: float
) -> BaselineData:
    n = b.sample_count + 1
    size_mean, size_m2 = _welford(n, b.size_mean, b.size_m2, size_bytes)
    ent_mean, ent_m2 = _welford(n, b.entropy_mean, b.entropy_m2, entropy_bits)
    stats: dict[str, dict[str, Any]] = {
        k: {"n": v["n"], "types": dict(v["types"])} for k, v in b.key_stats.items()
    }
    for key, typ in shape.keys.items():
        if key not in stats:
            if len(stats) >= MAX_TRACKED_KEYS:
                continue
            stats[key] = {"n": 0, "types": {}}
        stats[key]["n"] += 1
        stats[key]["types"][typ] = stats[key]["types"].get(typ, 0) + 1
    return BaselineData(n, stats, size_mean, size_m2, ent_mean, ent_m2)


def _z(x: float, mean: float, m2: float, n: int) -> float:
    std = math.sqrt(m2 / (n - 1)) if n > 1 else 0.0
    std = max(std, 0.1 * abs(mean), 1.0)  # floor: constant traffic must not give infinite z-scores
    return abs(x - mean) / std


def score_anomaly_stat(
    b: BaselineData, shape: PayloadShape, size_bytes: float, entropy_bits: float
) -> StatScore:
    if b.sample_count < MIN_STAT_SAMPLES:
        raise AppError("BASELINE_NOT_READY")
    unseen = tuple(sorted(k for k in shape.keys if k not in b.key_stats))
    missing = tuple(
        sorted(k for k, v in b.key_stats.items() if v["n"] / b.sample_count >= 0.98 and k not in shape.keys)
    )
    changes: list[str] = []
    for k, t in shape.keys.items():
        seen = b.key_stats.get(k)
        if seen and t not in seen["types"] and not (t == "null" or "null" in seen["types"]):
            changes.append(k)
    sz, ez = (
        _z(size_bytes, b.size_mean, b.size_m2, b.sample_count),
        _z(entropy_bits, b.entropy_mean, b.entropy_m2, b.sample_count),
    )
    outlier = max(0.0, min(1.0, (max(sz, ez) - 3.0) / 5.0))
    score = min(1.0, 0.5 * bool(unseen) + 0.45 * bool(changes) + 0.15 * bool(missing) + 0.4 * outlier)
    return StatScore(unseen, missing, tuple(sorted(changes)), round(sz, 2), round(ez, 2), round(score, 3))


def stat_from_schema(violations: Sequence[SchemaViolation]) -> StatScore:
    """Fallback when no baseline is ready: express schema violations as a StatScore."""
    unseen = tuple(sorted(v.key for v in violations if v.kind == "unexpected_key"))
    changes = tuple(sorted(v.key for v in violations if v.kind == "type_mismatch"))
    return StatScore(
        unseen_keys=unseen, type_changes=changes, score=min(1.0, 0.5 * bool(unseen) + 0.5 * bool(changes))
    )


def combine_anomaly_signals(
    stat: StatScore | None, model_score: float | None, patterns: Sequence[PatternHit], thresholds: Thresholds
) -> AnomalyVerdict:
    reasons: list[str] = []
    rules: list[str] = []
    score = 0.0
    detector = "model" if model_score is not None else "fallback"
    if patterns:
        rules.append("KV-AN-INJECTION")
        score = max(score, thresholds.injection)
        reasons += [f"{p.kind} pattern in '{p.key}'" for p in patterns[:5]]
    shape_flag = False
    if stat is not None:
        if stat.unseen_keys:
            reasons.append("unexpected keys: " + ", ".join(stat.unseen_keys[:5]))
        if stat.type_changes:
            reasons.append("type changed for: " + ", ".join(stat.type_changes[:5]))
        if stat.missing_keys:
            reasons.append("usually-present keys missing: " + ", ".join(stat.missing_keys[:5]))
        if max(stat.size_z, stat.entropy_z) >= 4.0:
            reasons.append("payload size or entropy is far outside the baseline")
        shape_flag = stat.score >= thresholds.stat
        score = max(score, stat.score)
    if model_score is not None and model_score >= thresholds.model:
        shape_flag = True
        reasons.append("isolation forest scored the request as an outlier")
        score = max(score, model_score)
    if shape_flag:
        rules.append("KV-AN-SHAPE")
    return AnomalyVerdict(bool(rules), round(score, 3), tuple(rules), tuple(reasons), detector)


_BASELINE_TABLE: dict[tuple[BaselineState, str], BaselineState] = {
    (BaselineState.LEARNING, "sample_added"): BaselineState.READY,
    (BaselineState.READY, "schema_changed"): BaselineState.STALE,
    (BaselineState.STALE, "reset"): BaselineState.LEARNING,
}


def transition_baseline(
    state: BaselineState, event: str, ctx: Mapping[str, Any] | None = None
) -> BaselineState:
    ctx = ctx or {}
    to = _BASELINE_TABLE.get((state, event))
    if to is None:
        raise AppError("ILLEGAL_TRANSITION", details={"from": state.value, "event": event})
    if event == "sample_added" and int(ctx.get("sample_count", 0)) < int(ctx.get("min_samples", 50)):
        raise AppError("GUARD_FAILED", details={"guard": "not enough samples yet"})
    if event == "reset" and int(ctx.get("sample_count", 0)) != 0:
        raise AppError("GUARD_FAILED", details={"guard": "sample_count must be reset to 0"})
    return to
