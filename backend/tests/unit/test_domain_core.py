"""Secrets, findings identity/reconcile/state machine, fixes, payloads, anomalies and metrics."""

from __future__ import annotations

import random
import statistics
from datetime import UTC, datetime

import pytest
from helpers import FIXTURE_FILES, expected_labels, load_fixture, rule_counts, scan_source
from hypothesis import given
from hypothesis import strategies as st
from kavach.domain.anomaly import (
    BaselineData,
    Thresholds,
    combine_anomaly_signals,
    score_anomaly_stat,
    stat_from_schema,
    transition_baseline,
    update_baseline,
)
from kavach.domain.enums import BaselineState, FindingStatus, FixStatus, Severity
from kavach.domain.findings import (
    ExistingFinding,
    ScanScope,
    assign_fingerprints,
    fingerprint_finding,
    reconcile_findings,
    transition_finding,
)
from kavach.domain.fixes import (
    FIXABLE_KEYS,
    FixTarget,
    apply_patch,
    build_template_patch,
    file_hash,
    transition_fix,
)
from kavach.domain.metrics import (
    BenchMeasurements,
    Budgets,
    EgressAttempt,
    LabeledFinding,
    check_budgets,
    compute_detection_metrics,
    evaluate_egress_log,
)
from kavach.domain.payload import collect_strings, detect_injection_patterns, infer_shape, schema_diff
from kavach.domain.rules.catalog import BY_KEY, RULES
from kavach.domain.secrets import detect_secrets, mask_sensitive, shannon_entropy
from kavach.domain.values import RawFinding, SourceFile
from kavach.errors import AppError

NOW = datetime(2026, 1, 1, tzinfo=UTC)


# ------------------------------------------------------------------ secrets
def test_secret_detection_reports_location_not_value() -> None:
    hits = detect_secrets('const a = 1;\nconst API_KEY = "sk_live_abcdefghijklmnop1234";\n# password = "x"\n')
    assert [(h.line, h.kind) for h in hits] == [(2, "stripe_key")]
    assert not hasattr(hits[0], "value")


@pytest.mark.parametrize(
    "line",
    ['password = "changeme"', "token = process.env.TOKEN", 'secret = "your_secret_here"', 'name = "bob"'],
)
def test_placeholders_and_env_lookups_are_not_secrets(line: str) -> None:
    assert detect_secrets(line) == []


def test_masking_hides_secrets_emails_cards_and_bearers() -> None:
    out = mask_sensitive('pass="Sup3rS3cretValue" a@b.com 4111 1111 1111 1111 Bearer abcdefghijklmnopqrstuv')
    assert (
        "Sup3rS3cretValue" not in out
        and "a@b.com" not in out
        and "4111" not in out
        and "abcdefghijkl" not in out
    )


@given(st.text(max_size=300))
def test_masking_is_idempotent(text: str) -> None:
    once = mask_sensitive(text)
    assert mask_sensitive(once) == once


def test_entropy_orders_random_above_repetitive() -> None:
    assert shannon_entropy("aaaaaaaa") < shannon_entropy("a8Fk29Zq") and shannon_entropy("") == 0


# ------------------------------------------------------------------ findings
def _raw(
    rule: str = "KV-API8-SECRET", file: str = "a.ts", line: int = 3, ctx: str = "x = 1", ep: str | None = None
) -> RawFinding:
    from kavach.domain.enums import FindingSource

    return RawFinding(rule, Severity.HIGH, 0.9, FindingSource.STATIC, file, line, line, "m", ctx, ep, ctx)


def test_fingerprint_survives_line_shifts_but_not_code_changes() -> None:
    assert fingerprint_finding(_raw(line=3)) == fingerprint_finding(_raw(line=30))
    assert fingerprint_finding(_raw(ctx="x = 1")) != fingerprint_finding(_raw(ctx="x = 2"))


def test_identical_repeats_get_distinct_fingerprints() -> None:
    fps = [fp for fp, _ in assign_fingerprints([_raw(line=1), _raw(line=2)])]
    assert len(set(fps)) == 2


def test_reconcile_only_touches_the_scanned_scope() -> None:
    a, b = _raw(file="a.ts", ctx="a"), _raw(file="b.ts", ctx="b")
    (fa, fb) = (fingerprint_finding(a), fingerprint_finding(b))
    existing = [
        ExistingFinding(fa, FindingStatus.OPEN, "a.ts"),
        ExistingFinding(fb, FindingStatus.OPEN, "b.ts"),
    ]
    diff = reconcile_findings(existing, [], ScanScope(frozenset({"a.ts"})), NOW)
    assert [e.fingerprint for e in diff.resolve] == [fa]  # b.ts was not scanned, so it is left alone


def test_reconcile_reports_new_persisting_and_regressions() -> None:
    f = _raw()
    fp = fingerprint_finding(f)
    diff = reconcile_findings(
        [ExistingFinding(fp, FindingStatus.RESOLVED, "a.ts")], [(fp, f)], ScanScope(frozenset({"a.ts"})), NOW
    )
    assert diff.persisting == [fp] and [e.fingerprint for e in diff.reopen] == [fp] and diff.new == []


def test_anomaly_findings_without_a_file_are_never_auto_resolved() -> None:
    e = ExistingFinding("fp", FindingStatus.OPEN, None)
    assert reconcile_findings([e], [], ScanScope(frozenset(), full=True), NOW).resolve == []


ALL_FINDING_EVENTS = ["apply_fix", "rescan_absent", "rescan_present", "suppress", "unsuppress", "bogus"]


@pytest.mark.parametrize("state", list(FindingStatus))
@pytest.mark.parametrize("event", ALL_FINDING_EVENTS)
def test_finding_state_machine_is_total(state: FindingStatus, event: str) -> None:
    ctx = {"fix_applied": True, "reason": "ok reason"}
    try:
        result = transition_finding(state, event, ctx)
    except AppError as err:
        assert err.code == "ILLEGAL_TRANSITION"
    else:
        assert isinstance(result, FindingStatus)


def test_finding_guards() -> None:
    with pytest.raises(AppError) as e1:
        transition_finding(FindingStatus.OPEN, "suppress", {})
    assert e1.value.code == "GUARD_FAILED"
    with pytest.raises(AppError) as e2:
        transition_finding(FindingStatus.OPEN, "apply_fix", {})
    assert e2.value.code == "GUARD_FAILED"
    assert transition_finding(FindingStatus.SUPPRESSED, "unsuppress") is FindingStatus.OPEN
    with pytest.raises(AppError):
        transition_finding(FindingStatus.SUPPRESSED, "rescan_absent")


# ------------------------------------------------------------------ fixes (FEAT-004 acceptance)
@pytest.mark.parametrize("name", ["express_vulnerable", "fastapi_vulnerable"])
def test_each_template_patch_clears_its_finding_without_creating_new_ones(name: str) -> None:
    src = load_fixture(name)
    findings = [f for f in scan_source(src) if f.rule_key in FIXABLE_KEYS]
    assert findings
    for f in findings:
        before = rule_counts(scan_source(src))
        patch = build_template_patch(FixTarget(f.rule_key, src.path, f.line_start or 0, f.endpoint_key), src)
        patched = SourceFile(src.path, src.language, apply_patch(src, patch.diff_text, patch.base_file_hash))
        after = rule_counts(scan_source(patched))
        assert after[f.rule_key] == before[f.rule_key] - 1, (f.rule_key, f.line_start)
        # Requiring auth legitimately exposes the next layer (authz / object-level checks) on that endpoint.
        allowed = {"KV-API1-BOLA", "KV-ZT-AUTHZ"} if f.rule_key == "KV-ZT-AUTHN" else set()
        assert all(after[k] <= before[k] for k in after if k not in allowed), (
            f.rule_key,
            dict(after - before),
        )


def test_every_fixable_rule_in_the_catalog_has_a_template_and_vice_versa() -> None:
    assert FIXABLE_KEYS == {r.key for r in RULES if r.fixable}


def test_unfixable_rules_raise_a_named_error() -> None:
    src = load_fixture("express_vulnerable")
    with pytest.raises(AppError) as exc:
        build_template_patch(FixTarget("KV-API1-BOLA", src.path, 1), src)
    assert exc.value.code == "NO_TEMPLATE_FOR_RULE"


def test_patch_refuses_a_changed_file_and_a_conflicting_context() -> None:
    src = load_fixture("fastapi_vulnerable")
    f = next(x for x in scan_source(src) if x.rule_key == "KV-API8-TLS-VERIFY")
    patch = build_template_patch(FixTarget(f.rule_key, src.path, f.line_start or 0), src)
    changed = SourceFile(src.path, src.language, src.text + "\n# edit")
    with pytest.raises(AppError) as stale:
        apply_patch(changed, patch.diff_text, patch.base_file_hash)
    assert stale.value.code == "STALE_BASE"
    drifted = SourceFile(src.path, src.language, src.text.replace("verify=False", "verify = False"))
    with pytest.raises(AppError) as conflict:
        apply_patch(drifted, patch.diff_text)
    assert conflict.value.code == "PATCH_CONFLICT"
    assert patch.base_file_hash == file_hash(src.text)


def test_fix_state_machine() -> None:
    assert transition_fix(FixStatus.PROPOSED, "apply", {"base_matches": True}) is FixStatus.APPLIED
    assert transition_fix(FixStatus.PROPOSED, "file_changed", {"base_matches": False}) is FixStatus.STALE
    with pytest.raises(AppError) as g:
        transition_fix(FixStatus.PROPOSED, "apply", {"base_matches": False})
    assert g.value.code == "GUARD_FAILED"
    for end in (FixStatus.APPLIED, FixStatus.REJECTED, FixStatus.STALE):
        with pytest.raises(AppError) as i:
            transition_fix(end, "apply", {"base_matches": True})
        assert i.value.code == "ILLEGAL_TRANSITION"


# ------------------------------------------------------------------ payloads and anomalies (FEAT-005 acceptance)
def test_shape_holds_keys_and_types_never_values() -> None:
    shape = infer_shape({"name": "Alice", "card": "4111111111111111", "tags": [{"k": 1}]})
    assert "Alice" not in repr(shape) and "4111" not in repr(shape)
    assert shape.keys == {"name": "str", "card": "str", "tags": "list", "tags[].k": "int"}


def test_payload_with_too_many_keys_is_rejected() -> None:
    with pytest.raises(AppError) as exc:
        infer_shape({f"k{i}": i for i in range(600)})
    assert exc.value.code == "PAYLOAD_TOO_LARGE"


def test_schema_diff_flags_unexpected_keys_and_wrong_types() -> None:
    schema = {"fields": {"name": "str", "age": "int"}}
    v = schema_diff(infer_shape({"name": "a", "age": "x", "is_admin": True}), schema)
    assert {(x.kind, x.key) for x in v} == {("type_mismatch", "age"), ("unexpected_key", "is_admin")}
    assert schema_diff(infer_shape({"anything": 1}), {"fields": None, "free_form": True}) == []


@pytest.mark.parametrize(
    ("payload", "kind"),
    [
        ({"q": "' OR '1'='1"}, "sqli"),
        ({"q": "1; DROP TABLE users"}, "sqli"),
        ({"f": "../../etc/passwd"}, "path_traversal"),
        ({"c": "a; cat /etc/shadow"}, "command"),
        ({"c": "<script>alert(1)</script>"}, "xss"),
        ({"user": {"$ne": None}}, "nosql"),
    ],
)
def test_injection_patterns_are_detected(payload: dict[str, object], kind: str) -> None:
    shape = infer_shape(payload)
    assert kind in {h.kind for h in detect_injection_patterns(list(shape.keys), collect_strings(payload))}


def _train(n: int = 50) -> BaselineData:
    rnd = random.Random(7)
    b = BaselineData()
    for i in range(n):
        body = {"name": f"user{i}", "age": 20 + i % 30, "email": f"u{i}@x.com"}
        b = update_baseline(b, infer_shape(body), 60 + rnd.randint(0, 6), 3.2 + rnd.random() * 0.2)
    return b


def test_baseline_flags_anomalies_and_stays_quiet_on_normal_traffic() -> None:
    b = _train(50)
    rnd = random.Random(11)
    th = Thresholds()
    for i in range(20):  # 20 more normal requests raise no flags
        body = {"name": f"new{i}", "age": 25, "email": "n@x.com"}
        stat = score_anomaly_stat(b, infer_shape(body), 60 + rnd.randint(0, 6), 3.25)
        assert not combine_anomaly_signals(stat, None, [], th).is_anomalous
    bad = {"name": "a", "age": "30", "email": "e", "is_admin": True}
    stat = score_anomaly_stat(b, infer_shape(bad), 66, 3.3)
    v = combine_anomaly_signals(stat, None, [], th)
    assert v.is_anomalous and v.rule_keys == ("KV-AN-SHAPE",) and v.detector == "fallback"
    inj = {"name": "' OR '1'='1", "age": 3, "email": "e"}
    shape = infer_shape(inj)
    hits = detect_injection_patterns(list(shape.keys), collect_strings(inj))
    assert (
        "KV-AN-INJECTION"
        in combine_anomaly_signals(score_anomaly_stat(b, shape, 64, 3.3), None, hits, th).rule_keys
    )


def test_model_score_alone_can_flag_and_switches_the_detector_label() -> None:
    v = combine_anomaly_signals(None, 0.9, [], Thresholds())
    assert v.is_anomalous and v.detector == "model" and "KV-AN-SHAPE" in v.rule_keys


def test_scoring_requires_a_baseline() -> None:
    with pytest.raises(AppError) as exc:
        score_anomaly_stat(BaselineData(), infer_shape({"a": 1}), 10, 1)
    assert exc.value.code == "BASELINE_NOT_READY"


def test_schema_fallback_score() -> None:
    s = stat_from_schema(schema_diff(infer_shape({"x": 1}), {"fields": {"a": "int"}}))
    assert combine_anomaly_signals(s, None, [], Thresholds()).is_anomalous


@given(st.lists(st.floats(min_value=0, max_value=1e5, allow_nan=False), min_size=2, max_size=60))
def test_running_statistics_match_the_batch_result(xs: list[float]) -> None:
    b = BaselineData()
    shape = infer_shape({})
    for x in xs:
        b = update_baseline(b, shape, x, x)
    assert b.size_mean == pytest.approx(statistics.fmean(xs), rel=1e-6, abs=1e-6)
    assert b.size_m2 / (len(xs) - 1) == pytest.approx(statistics.variance(xs), rel=1e-5, abs=1e-5)


def test_baseline_state_machine() -> None:
    assert (
        transition_baseline(BaselineState.LEARNING, "sample_added", {"sample_count": 50, "min_samples": 50})
        is BaselineState.READY
    )
    with pytest.raises(AppError):
        transition_baseline(BaselineState.LEARNING, "sample_added", {"sample_count": 10, "min_samples": 50})
    assert transition_baseline(BaselineState.READY, "schema_changed") is BaselineState.STALE
    assert transition_baseline(BaselineState.STALE, "reset", {"sample_count": 0}) is BaselineState.LEARNING
    with pytest.raises(AppError):
        transition_baseline(BaselineState.READY, "reset", {"sample_count": 0})


# ------------------------------------------------------------------ differentiator logic
def test_egress_verdict() -> None:
    assert evaluate_egress_log(
        [EgressAttempt("127.0.0.1", 7878), EgressAttempt("localhost"), EgressAttempt("::1")]
    ).ok
    bad = evaluate_egress_log([EgressAttempt("93.184.216.34", 443), EgressAttempt("example.com", 443)])
    assert not bad.ok and len(bad.violations) == 2
    assert evaluate_egress_log([EgressAttempt("registry.local")], allowlist=["registry.local"]).ok


def test_budget_report() -> None:
    ok = check_budgets(BenchMeasurements(120, 90, 180, 0.5), Budgets())
    assert ok.passed
    bad = check_budgets(BenchMeasurements(450, 90, 180, 0.5), Budgets())
    assert not bad.passed and [c.name for c in bad.checks if not c.ok] == ["incremental_scan_p95_ms"]


def test_detection_metrics_are_perfect_on_the_fixtures_and_count_errors() -> None:
    src = load_fixture("express_vulnerable")
    labels = [LabeledFinding(src.path, k, line) for k, line in sorted(expected_labels(src))]
    m = compute_detection_metrics(labels, scan_source(src))
    assert (
        m["TOTAL"].precision == 1.0
        and m["TOTAL"].recall == 1.0
        and set(FIXTURE_FILES) >= {"express_vulnerable"}
    )
    degraded = compute_detection_metrics(labels, scan_source(src)[1:])
    assert degraded["TOTAL"].recall < 1.0 and degraded["TOTAL"].fn == 1
    assert compute_detection_metrics([], scan_source(src))["TOTAL"].precision == 0.0


def test_rule_catalog_is_consistent() -> None:
    assert len({r.key for r in RULES}) == len(RULES) == len(BY_KEY)
    assert all(r.key.startswith("KV-") and r.owasp_category.endswith(":2023") for r in RULES)
