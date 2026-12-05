# 07 Verification

Python variant of Step 7. Sub-gates 07a-07g run via `node scripts/run-verification.mjs`; reports are in `reports/`.
No frontend (07f = package build plus resource budgets) and `seo.mode` is `none` (07h not applicable). Containers are
disabled for this tool, so Step 8 is skipped. All suites run with non-loopback network access blocked (`conftest.py`).

## P0 traceability

| Requirement | Acceptance check | Proven by | Status |
|---|---|---|---|
| FEAT-001 Static OWASP analyzer | Every seeded vuln reported with the right rule and line; hardened apps report zero | `unit/test_domain_detection.py::test_every_seeded_vulnerability_*`, `::test_hardened_apps_report_nothing`; `kavach eval` (31/31 labelled findings, precision 1.00, recall 1.00) | pass |
| FEAT-002 Zero-trust policy engine | Unauthenticated POST flagged; an allow rule with a reason clears it; expired rule restored | `test_domain_detection.py::test_policy_allow_rule_with_reason_clears_the_finding`, `::test_expired_allow_rule_*`, `test_services.py::test_policy_roundtrip_changes_findings`, `test_routes.py::test_policy_get_put_validate` | pass |
| FEAT-003 Live watch daemon | Finding appears and clears within 300 ms p95; idle CPU under 2% | `integration/test_watch_latency.py` with the real watcher (p95 about 113 ms appear / 114 ms clear), `kavach bench` (idle CPU 0.3%) | pass |
| FEAT-004 Inline fixes | Each templated rule's patch clears its finding on rescan with no new findings, offline | `test_domain_core.py::test_each_template_patch_clears_its_finding_*`, `test_services.py::test_fix_flow_*`, `test_cli.py::test_fix_previews_then_applies_*` | pass |
| FEAT-005 Proxy + payload anomaly | After 50 normal requests anomalies are flagged; 20 more normal requests raise none | `test_domain_core.py::test_baseline_flags_anomalies_*`, `test_services.py::test_baseline_learns_then_flags_*`, `test_integrations.py` (proxy over a real socket) | pass |
| DIFF-001 Zero-egress proof | Workload under audit hook makes no off-box connection; detector proven by a canary | `kavach verify-privacy` (0 attempts, canary caught), `test_cli.py::test_verify_privacy_*`, `conftest.py` network guard on every test | pass |
| DIFF-002 Resource governor + benchmark | p95 scan, idle CPU, RSS within budget | `kavach bench`: p95 about 81 ms (limit 300), idle RSS about 96 MB (150), peak about 96 MB (300), idle CPU about 0.3% (2) | pass |
| DIFF-003 Detection eval harness | Per-category precision/recall over a labelled corpus | `kavach eval` over `eval/corpus` (4 hand-written apps) plus synthetic traffic (40 attacks detected, 0/400 false positives) | pass (small corpus, see risks) |

## Cross-cutting checks

| Check | Proven by | Status |
|---|---|---|
| Types | 07a: `mypy --strict` on the package, mypy on tests | pass |
| Lint and format | 07b: ruff check, ruff format --check | pass |
| Zero-network tests | 07c: 181 tests, non-loopback sockets blocked | pass |
| Schema = migration = models | 07d: `unit/test_schema.py` | pass |
| Contract: spec valid, every operation served, error codes equal registry, error envelope on every 4xx/5xx | 07e: `integration/test_contract.py` | pass |
| Contract fuzzing | 07e: Schemathesis, 738 generated cases, 0 failures (`scripts/verify-contract.py`) | pass |
| Package builds with migrations and default policy | 07f | pass |
| Secrets and PII masked before persistence, responses and logs | `integration/test_security.py` (also scans the SQLite and WAL bytes) | pass |
| No stack traces or paths in errors; validation errors never echo input | `test_security.py`, `test_routes.py` | pass |
| Fallback: forced fallback or a failing model still gives an answer | `test_security.py::test_force_fallback_*`, `::test_anomaly_detection_still_answers_*`, `test_integrations.py` | pass |
| Local control token required on every `/v1` route; `/health` and `/ready` open | `test_routes.py::test_every_v1_route_needs_the_local_token_*` | pass |
| SEO audit (07h) | not applicable: `seo.mode` is `none` | n/a |

## Defects found by this step (all fixed, with regression tests)

1. Watch stream never announced a finding that came back after being resolved (reopened findings emitted no event).
2. Binary or malformed request bodies returned 500 instead of 422 (`UnicodeDecodeError`, FastAPI's 400).
3. 405 responses lacked the `Allow` header, then listed only one method; it is now derived from the documented paths.
4. Over-long or NUL-containing `project_root` and `paths` returned 500; they now return 404/422.
5. An empty `cursor` was rejected; it now means the first page.
6. Request bodies were coerced (`"full": 0` accepted as false); requests are now strict.
7. The contract omitted 404 (startScan, startWatch, startProxy), 503 (startProxy) and 409 (getFixSuggestion). Amended and recorded in `build.state.json`.
8. The anomaly detector missed type-confusion attacks (75% detection on the first eval); the weight was raised, giving 100% with 0 false positives.

## Not verified / remaining risks

- The eval corpus is small and hand-written by the same author as the rules (4 apps, 31 labels): the 1.00 scores prove the pipeline, not real-world accuracy. Next step: add third-party or messier apps.
- Anomaly detection numbers use synthetic traffic and the statistical detector; the isolation forest is tested for ordering and determinism only.
- Express routers mounted across files are resolved heuristically (flagged with lower confidence); Python decorators beyond FastAPI are not covered.
- Windows and macOS were not run (Linux only); file-watcher behaviour differs by OS.
- `kavach bench` budgets were measured on this sandbox, not on a 4 GB laptop.
