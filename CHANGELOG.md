# Changelog

Format: [Keep a Changelog](https://keepachangelog.com), versions follow [SemVer](https://semver.org), commits follow Conventional Commits (`feat:`, `fix:`, `chore:`).
Release steps: move `Unreleased` entries under a new dated heading, bump `version` in `pyproject.toml` **and** `backend/kavach/__init__.py`, tag `vX.Y.Z`. The release workflow refuses a tag that does not match both.

## [Unreleased]

### Added
- CI workflow (`.github/workflows/ci.yml`) running every gate, plus a tag-triggered release workflow.
- Rollback runbook (`docs/runbooks/rollback.md`) and README.

### Known gaps
- No downgrade migrations; an older Kavach opening a newer database does not refuse (see runbook).
- Benchmarks were measured in a sandbox, not on a 4 GB laptop. Linux only.

## [0.1.0] - 2026-12-03

### Added
- `kavach scan | watch | fix | proxy | serve` for TypeScript/Express and Python/FastAPI projects, 16 rules (OWASP API Top 10 and zero-trust), YAML policy with deny-by-default.
- Local inspection proxy with payload-shape anomaly detection (running stats plus a numpy isolation forest); only shapes are stored, never values.
- Control API on 127.0.0.1, every `/v1` route behind `X-Kavach-Token`.
- `kavach verify-privacy` (zero-egress proof), `kavach bench` (resource budgets), `kavach eval` (detection scores).

### Measured
- Idle RSS about 96 MB (budget 150), incremental scan p95 about 81 ms (budget 300), watch latency p95 about 113 ms.
- Static eval 31/31 (precision and recall 1.00); anomaly eval 40/40 detected, 0/400 false positives (small, author-written corpus).
