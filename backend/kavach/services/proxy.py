"""Proxy service: learn per-endpoint payload baselines from live traffic and flag anomalies.

Only payload *shapes* (key paths, types, sizes) are stored, never values. Anomalous requests never update
the baseline, so an attacker cannot teach it that an attack is normal.
"""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Callable
from datetime import timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import Engine
from sqlmodel import Session, col, select

from kavach.config import Settings
from kavach.domain.anomaly import (
    BaselineData,
    StatScore,
    Thresholds,
    combine_anomaly_signals,
    score_anomaly_stat,
    stat_from_schema,
    transition_baseline,
    update_baseline,
)
from kavach.domain.enums import BaselineState, FindingSource, FindingStatus, Severity
from kavach.domain.findings import fingerprint_finding
from kavach.domain.payload import collect_strings, detect_injection_patterns, infer_shape, schema_diff
from kavach.domain.secrets import mask_sensitive, shannon_entropy
from kavach.domain.values import RawFinding
from kavach.errors import AppError
from kavach.log import get_logger
from kavach.schemas.proxy import (
    BaselineKeyStat,
    BaselineResponse,
    ProxyStartRequest,
    ProxyStatusResponse,
)
from kavach.schemas.watch import WatchEvent
from kavach.services.common import Clock, db_time, ensure_rules, resolve_root, utcnow
from kavach.services.ports import AnomalyModel, ProxyRunner
from kavach.storage.models import Endpoint, Finding, PayloadBaseline, TrafficSample

log = get_logger("proxy")
_SEVERITY = {"KV-AN-INJECTION": Severity.HIGH, "KV-AN-SHAPE": Severity.MEDIUM}


def _pattern(path: str) -> re.Pattern[str]:
    return re.compile("^" + re.sub(r"\\\{[^}]+\\\}", "[^/]+", re.escape(path)) + "/?$")


def _features(n_keys: int, depth: int, size: float, entropy: float) -> list[float]:
    return [float(n_keys), float(depth), size, entropy]


def create_proxy_service(  # type: ignore[no-untyped-def]
    *,
    engine: Engine,
    settings: Settings,
    runner: ProxyRunner,
    model: AnomalyModel | None = None,
    clock: Clock = utcnow,
    thresholds: Thresholds | None = None,
    publish: Callable[[WatchEvent], None] | None = None,
):
    th = thresholds or Thresholds()
    use_model = model is not None and not settings.force_fallback
    state: dict[str, Any] = {"running": False, "port": None, "upstream": None, "seen": 0, "anomalies": 0}
    lock = asyncio.Lock()

    def _find_endpoint(s: Session, method: str, path: str) -> Endpoint | None:
        for ep in s.exec(
            select(Endpoint).where(Endpoint.method == method.upper(), col(Endpoint.is_active).is_(True))
        ):
            if ep.path == path or _pattern(ep.path).match(path):
                return ep
        return None

    def _purge(s: Session) -> None:
        cutoff = db_time(clock()) - timedelta(hours=settings.sample_retention_hours)
        for old in s.exec(select(TrafficSample).where(TrafficSample.observed_at < cutoff)):
            s.delete(old)

    def _train(s: Session, ep: Endpoint, base: PayloadBaseline) -> None:
        if not use_model or model is None:
            return
        rows = s.exec(
            select(TrafficSample).where(
                TrafficSample.endpoint_id == ep.id, col(TrafficSample.is_anomalous).is_(False)
            )
        )
        feats = [
            _features(
                len(r.shape.get("keys", {})),
                int(r.shape.get("depth", 0)),
                float(r.body_size_bytes),
                r.entropy_bits,
            )
            for r in rows
        ]
        if len(feats) >= 20:
            base.model_blob = model.fit(feats)

    def _observe(ex: dict[str, Any]) -> None:
        events: list[WatchEvent] = []
        _observe_tx(ex, events)
        for ev in events:
            if publish is not None:
                publish(ev)

    def _observe_tx(ex: dict[str, Any], events: list[WatchEvent]) -> None:
        with Session(engine) as s, s.begin():
            ep = _find_endpoint(s, str(ex.get("method", "")), str(ex.get("path", "")))
            body = ex.get("body")
            if ep is None or body is None:
                return
            try:
                shape = infer_shape(body)
            except AppError:
                return  # oversized payloads are skipped, not stored
            now = db_time(clock())
            size = float(ex.get("size") or len(json.dumps(body)))
            entropy = shannon_entropy(json.dumps(body, sort_keys=True))
            base = s.exec(select(PayloadBaseline).where(PayloadBaseline.endpoint_id == ep.id)).first()
            if base is None:
                base = PayloadBaseline(endpoint_id=ep.id, updated_at=now)
                s.add(base)
                s.flush()
            data = BaselineData(
                base.sample_count,
                base.key_stats,
                base.size_mean,
                base.size_m2,
                base.entropy_mean,
                base.entropy_m2,
            )
            patterns = detect_injection_patterns(list(shape.keys), collect_strings(body))
            stat: StatScore | None
            model_score: float | None = None
            if data.sample_count >= 5:  # MIN_STAT_SAMPLES
                stat = score_anomaly_stat(data, shape, size, entropy)
                if use_model and model is not None and base.model_blob:
                    model_score = model.score(
                        base.model_blob, _features(shape.n_keys, shape.depth, size, entropy)
                    )
            elif ep.request_schema:
                stat = stat_from_schema(schema_diff(shape, ep.request_schema))  # strict diff while learning
            else:
                stat = None
            verdict = combine_anomaly_signals(stat, model_score, patterns, th)
            s.add(
                TrafficSample(
                    endpoint_id=ep.id, shape={"keys": shape.keys, "depth": shape.depth}, body_size_bytes=int(size),
                    entropy_bits=entropy, status_code=ex.get("status_code"), anomaly_score=verdict.score,
                    is_anomalous=verdict.is_anomalous, observed_at=now,
                )
            )  # fmt: skip
            state["seen"] += 1
            if verdict.is_anomalous:
                state["anomalies"] += 1
                rules = ensure_rules(s)
                for key in verdict.rule_keys:
                    raw = RawFinding(
                        key, _SEVERITY[key], min(0.95, max(0.5, verdict.score)), FindingSource.ANOMALY, None, None,
                        None, f"Anomalous request payload on {ep.method} {ep.path}",
                        "; ".join(verdict.reasons), f"{ep.method} {ep.path}", f"{key}|{'|'.join(verdict.reasons)}",
                    )  # fmt: skip
                    fp = fingerprint_finding(raw)
                    events.append(
                        WatchEvent(
                            type="finding_new",
                            data={
                                "severity": raw.severity.value, "rule": {"key": key}, "file_path": None,
                                "line_start": None, "endpoint": raw.endpoint_key, "message": raw.message,
                                "reasons": list(verdict.reasons),
                            },
                        )
                    )  # fmt: skip
                    row = s.exec(
                        select(Finding).where(
                            Finding.project_id == ep_project(s, ep), Finding.fingerprint == fp
                        )
                    ).first()
                    if row is None:
                        s.add(
                            Finding(
                                project_id=ep_project(s, ep), rule_id=rules[key].id, endpoint_id=ep.id, fingerprint=fp,
                                source=FindingSource.ANOMALY, severity=raw.severity, confidence=raw.confidence,
                                status=FindingStatus.OPEN, message=mask_sensitive(raw.message),
                                evidence_masked=mask_sensitive(raw.evidence or ""), first_seen_at=now, last_seen_at=now,
                            )
                        )  # fmt: skip
                    else:
                        row.last_seen_at = now
            else:  # only normal traffic teaches the baseline
                upd = update_baseline(data, shape, size, entropy)
                base.sample_count, base.key_stats = (
                    upd.sample_count,
                    {k: dict(v) for k, v in upd.key_stats.items()},
                )
                base.size_mean, base.size_m2 = upd.size_mean, upd.size_m2
                base.entropy_mean, base.entropy_m2 = upd.entropy_mean, upd.entropy_m2
                if base.state is BaselineState.LEARNING and upd.sample_count >= settings.min_samples:
                    base.state = transition_baseline(
                        base.state, "sample_added",
                        {"sample_count": upd.sample_count, "min_samples": settings.min_samples},
                    )  # fmt: skip
                    s.flush()
                    _train(s, ep, base)
                base.updated_at = now
            _purge(s)

    def ep_project(s: Session, ep: Endpoint) -> UUID:
        return ep.project_id

    async def on_exchange(ex: dict[str, Any]) -> None:
        async with lock:
            await asyncio.to_thread(_observe, ex)

    def status() -> ProxyStatusResponse:
        return ProxyStatusResponse(
            running=bool(state["running"]), listen_port=state["port"], upstream_url=state["upstream"],
            requests_seen=state["seen"], anomalies=state["anomalies"],
        )  # fmt: skip

    class _Proxy:
        async def start(self, req: ProxyStartRequest) -> ProxyStatusResponse:
            if state["running"]:
                raise AppError("PROXY_ALREADY_RUNNING")
            port = req.listen_port or settings.proxy_port
            upstream = req.upstream_url or settings.upstream_url
            if not upstream.startswith(("http://", "https://")):
                raise AppError("VALIDATION_FAILED", details={"upstream_url": "must be http(s)"})
            resolve_root(settings, None)
            await runner.start(listen_port=port, upstream_url=upstream, on_exchange=on_exchange)
            state.update(running=True, port=port, upstream=upstream, seen=0, anomalies=0)
            return status()

        async def stop(self) -> ProxyStatusResponse:
            if not state["running"]:
                raise AppError("PROXY_NOT_RUNNING")
            await runner.stop()
            state["running"] = False
            return status()

        def get_baseline(self, endpoint_id: UUID) -> BaselineResponse:
            with Session(engine) as s:
                if s.get(Endpoint, endpoint_id) is None:
                    raise AppError("ENDPOINT_NOT_FOUND")
                b = s.exec(select(PayloadBaseline).where(PayloadBaseline.endpoint_id == endpoint_id)).first()
                if b is None:
                    raise AppError("BASELINE_NOT_FOUND")
                keys = [
                    BaselineKeyStat(name=k, types=dict(v["types"]), seen_ratio=min(1.0, v["n"] / max(1, b.sample_count)))
                    for k, v in sorted(b.key_stats.items())
                ]  # fmt: skip
                return BaselineResponse(
                    endpoint_id=endpoint_id, state=b.state, sample_count=b.sample_count,
                    detector="model" if (b.model_blob and use_model) else "fallback", keys=keys, updated_at=b.updated_at,
                )  # fmt: skip

        def observe_sync(self, exchange: dict[str, Any]) -> None:
            """In-process entry point used by tests and the eval/bench commands."""
            _observe(exchange)

    return _Proxy()


__all__ = ["create_proxy_service", "col"]
