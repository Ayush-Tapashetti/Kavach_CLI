# Kavach

A local, privacy-first, real-time API security scanner for **TypeScript/Express** and **Python/FastAPI**. It flags OWASP API Top 10 and zero-trust problems as you save files, suggests the fix, and **never sends your code anywhere**. (Kavach is a working name.)

- **Runs entirely on your machine.** No telemetry, no cloud, no LLM. `kavach verify-privacy` runs a real workload and audits every network attempt to prove it.
- **Light.** Idle RSS about 96 MB, incremental scan p95 about 81 ms (budgets: 150 MB, 300 ms). `kavach bench` measures it on your machine.
- **Measured, not claimed.** `kavach eval` scores the detectors on labelled apps: 31/31 static findings (precision and recall 1.00), 40/40 payload anomalies detected with 0/400 false positives. The corpus is small and written by the rule author, so treat the numbers as a regression guard, not a benchmark.

## Install

Python 3.12+, Linux (macOS/Windows untested).

```bash
pipx install .            # or: pip install -e ".[dev]" for development
```

## Use

```bash
kavach scan .                         # scan once, print open findings
kavach scan . --fail-on high          # exit 1 if a finding is high or worse (for CI)
kavach scan . --all --json            # include low-confidence findings, machine-readable
kavach fix <finding_id> .             # show the template fix (add --apply to write it)
kavach watch .                        # re-scan only the files you save
kavach proxy --upstream http://127.0.0.1:3000   # learn normal payload shapes, flag anomalies
kavach serve                          # control API on 127.0.0.1:7878 (token in .kavach/token)
```

Findings under confidence 0.5 are hidden unless you pass `--all`.

## What it checks

16 rules (14 static, 2 for live traffic): broken object-level authorization, JWT without verification or with a hard-coded secret, mass assignment, sensitive data in responses, no rate limit on auth routes, SSRF, disabled TLS verification, debug mode exposed, hard-coded secrets, missing authentication or authorization, wildcard CORS, plain-text HTTP to non-local hosts, plus anomalous and injection-style payloads from the proxy; with a deny-by-default zero-trust policy. Override the defaults per project in `kavach.policy.yaml` (see `backend/kavach/policies/default.policy.yaml`). Express route chains (`.route('/x').get(h).post(h)`) are handled; cross-file router mounts are best-effort.

## Privacy and zero trust

- Only payload **shapes** (key paths, types, sizes) are stored, never values; anomalous requests never update the baseline.
- The proxy refuses non-loopback upstreams and binds 127.0.0.1.
- Kavach is zero-trust about itself: the control API listens on loopback only and every `/v1` route needs the `X-Kavach-Token` header (file mode 0600, constant-time compare).

## Develop

```bash
python -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"
node scripts/run-verification.mjs && node scripts/gate-07.mjs   # all checks: types, lint, 181 tests with network blocked, contract fuzzing, eval, zero-egress, bench
```

Layering is Router, Service, Domain (pure, enforced by `scripts/check_purity.sh`) plus Storage (SQLite, numbered SQL migrations). CI (`.github/workflows/ci.yml`) runs the same commands. Releases: see `CHANGELOG.md`. Something broke after an upgrade: `docs/runbooks/rollback.md`.

## Known limits

Linux only; benchmarks measured in a sandbox rather than on a 4 GB laptop; the isolation forest is tested for ordering and determinism only (the statistical detector carries the anomaly eval); no downgrade migrations.
