<div align="center">

# Kavach

**Local, privacy-first, real-time API security scanner for TypeScript/Express and Python/FastAPI.**

Finds OWASP API Top 10 and zero-trust issues as you save files, suggests the fix, and never sends a byte of your code off your machine.

![version](https://img.shields.io/badge/version-0.1.0-blue)
![python](https://img.shields.io/badge/python-3.12%2B-blue)
![tests](https://img.shields.io/badge/tests-181%20passing-brightgreen)
![mypy](https://img.shields.io/badge/mypy-strict-informational)
![egress](https://img.shields.io/badge/network%20egress-zero%20(verified)-success)
![license](https://img.shields.io/badge/license-add%20yours-lightgrey)

</div>

> *Kavach* (कवच) means "armour". The name is a working name.

---

## Why Kavach

API security tools usually mean uploading your source to a cloud service, or waiting for a slow CI scan. Kavach does neither.

| | |
|---|---|
| **Zero egress** | Runs 100% locally: no telemetry, no cloud, no LLM. `kavach verify-privacy` runs a real workload and audits every network attempt to prove it. |
| **Real time** | `kavach watch` re-scans only the files you save. Incremental scan p95 about 81 ms. |
| **Light** | Idle RSS about 96 MB (budget 150 MB). Built for a 4 GB machine. `kavach bench` measures it on yours. |
| **Measured** | A built-in eval harness (`kavach eval`) scores detection precision, recall and false positives. |
| **Traffic aware** | A local proxy learns normal payload *shapes* and flags anomalies. Values are never stored. |
| **Deterministic** | Rules and statistics only. Same input, same output. |

## Features

- **16 detection rules** (14 static, 2 for live traffic), listed [below](#what-it-checks).
- **Inline fixes**: `kavach fix <id>` shows a template patch; `--apply` writes it to disk.
- **Zero-trust policy as YAML**: deny-by-default, overridable per project in `kavach.policy.yaml`.
- **Balanced noise**: findings below confidence 0.5 are hidden unless you pass `--all`.
- **Control API** on `127.0.0.1` with a live event stream, protected by a local token.
- **Terminal UI** built with `rich` and `typer`. No frontend, no browser.
- **Express and FastAPI aware**: Express route chains (`.route('/x').get(h).post(h)`) are handled.

## Install

Requires Python 3.12+ and Linux (macOS and Windows are untested).

```bash
pipx install .                      # install the CLI
# or, for development:
git clone https://github.com/<you>/kavach.git && cd kavach
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

Try it on the bundled demo app:

```bash
kavach scan eval/corpus/fastapi_vulnerable
```

## Usage

```bash
kavach scan .                          # scan once, print open findings
kavach scan . --fail-on high           # exit 1 on a high or critical finding (for CI)
kavach scan . --all --json             # include low confidence, machine-readable
kavach fix <finding_id> .              # preview a fix; add --apply to write it
kavach watch .                         # re-scan only the files you save
kavach proxy --upstream http://127.0.0.1:3000   # learn payload shapes, flag anomalies
kavach serve                           # control API on 127.0.0.1:7878 (token in .kavach/token)
kavach verify-privacy eval/corpus      # prove zero network egress
kavach bench                           # measure the resource budget
kavach eval                            # score detectors on the labelled apps
```

`<finding_id>` accepts a unique prefix. Findings under confidence 0.5 are hidden unless you pass `--all`.

## What it checks

| Kind | Rules |
|---|---|
| **Static (OWASP API Top 10, 2023)** | Broken object-level authorization (API1) · JWT accepted without signature verification, JWT signed with a hard-coded secret (API2) · mass assignment, sensitive property in a response (API3) · no rate limit on auth routes (API4) · SSRF (API7) · disabled TLS verification, debug mode or stack traces exposed, hard-coded secrets (API8) |
| **Zero-trust policy** | Endpoint without authentication · write endpoint without authorization · wildcard CORS · plain-text HTTP to non-local hosts |
| **Live traffic (proxy)** | Anomalous payload structure · injection-style payloads |

### Zero-trust policy

The built-in policy is deny-by-default: every endpoint must authenticate, writes must also authorize, CORS must not be a wildcard, and outbound calls must use TLS. Liveness probes (`/health`, `/ready`, `/docs`, ...) and credential-issuing routes (`/login`, `/token`, `/register`, ...) are allowed without authentication. Override per project in `kavach.policy.yaml`; the defaults are in [`backend/kavach/policies/default.policy.yaml`](backend/kavach/policies/default.policy.yaml).

## Privacy and zero trust

- **Shapes, never values.** Only payload key paths, types and sizes are stored. Anomalous requests never update the baseline.
- **Loopback only.** The proxy refuses non-loopback upstreams and binds 127.0.0.1. The control API refuses a non-loopback host in its configuration.
- **Zero-trust about itself.** Every `/v1` route requires the `X-Kavach-Token` header. The token lives in `.kavach/token` (mode 0600) and is compared in constant time.
- **Proven, not promised.** `kavach verify-privacy` audits every network attempt during a real workload, and the test suite runs with non-loopback sockets blocked.

## Control API

`kavach serve` starts a FastAPI app on `127.0.0.1:7878`. `/health` and `/ready` are open; everything under `/v1` needs the token.

| Area | Endpoints |
|---|---|
| System | `GET /v1/status` |
| Scanning | `POST /v1/scan` |
| Findings | `GET /v1/findings`, `GET /v1/findings/{id}`, `POST .../suppress`, `GET .../fix`, `POST .../fix/apply` |
| Endpoints | `GET /v1/endpoints` |
| Policy | `GET`/`PUT /v1/policy`, `POST /v1/policy/validate` |
| Watch | `POST /v1/watch/start`, `POST /v1/watch/stop`, `GET /v1/watch/events` (live event stream) |
| Proxy | `POST /v1/proxy/start`, `POST /v1/proxy/stop`, `GET /v1/baselines/{endpoint_id}` |

The full contract is in [`backend/openapi.yaml`](backend/openapi.yaml) (and `openapi.json`). It is regenerated from the code and checked in CI.

## Architecture

```
CLI (typer + rich) ─┐
Control API (FastAPI, loopback + token) ─┤
                                         ▼
                Routers ─► Services (transactional) ─► Domain (pure)
                                  │                      rules · policy · fixes
                                  ▼                      payload shape · anomaly
                 Storage (SQLite WAL, numbered SQL migrations)
Integrations behind ports: file watcher · tree-sitter parser · local proxy · isolation forest
```

- **Domain is pure** (no I/O, enforced by `scripts/check_purity.sh`), so rules are exhaustively testable.
- **Integrations have live and mock implementations**, switched by `KAVACH_INTEGRATION_MODE`.
- **Scans are transactional**: a failure rolls back and marks the run failed.
- **Migrations are forward-only** numbered SQL files, tracked in `PRAGMA user_version`.

## Measured results

| Check | Result | Budget |
|---|---|---|
| Idle RSS | ~96 MB | 150 MB |
| Incremental scan p95 | ~81 ms | 300 ms |
| Watch latency p95 | ~113 ms | 300 ms |
| Static detection (31 labelled findings) | precision 1.00, recall 1.00 | |
| Payload anomalies | 40/40 detected, 0/400 false positives | |
| Contract fuzzing (Schemathesis) | 738 generated cases, 0 failures | |

These were measured in a sandbox, on a small corpus written by the rule author. Treat them as a regression guard, not an independent benchmark.

## Configuration

Environment variables (prefix `KAVACH_`) or a `.env` file. Every variable is optional; see [`.env.example`](.env.example) for the full list.

| Variable | Default | Purpose |
|---|---|---|
| `KAVACH_PORT` | `7878` | Control API port (always loopback) |
| `KAVACH_DB_PATH` | `.kavach/kavach.db` | SQLite store (inside the scanned project) |
| `KAVACH_PROXY_PORT` | `7879` | Inspection proxy port |
| `KAVACH_UPSTREAM_URL` | `http://127.0.0.1:3000` | API the proxy forwards to (loopback only) |
| `KAVACH_MAX_FILE_BYTES` | `1048576` | Files larger than this are skipped |
| `KAVACH_MAX_BODY_BYTES` | `1048576` | Larger bodies are forwarded but not inspected |
| `KAVACH_MIN_SAMPLES` | `50` | Requests needed before an endpoint baseline is ready |
| `KAVACH_SAMPLE_RETENTION_HOURS` | `24` | How long traffic shape samples are kept |
| `KAVACH_FORCE_FALLBACK` | `false` | Disable the ML detector, keep the deterministic checks |
| `KAVACH_INTEGRATION_MODE` | `live` | `mock` swaps the watcher and proxy for in-memory fakes |

## Development

```bash
python -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"
node scripts/run-verification.mjs && node scripts/gate-07.mjs
```

This runs, in order: mypy strict, ruff (lint and format check), 181 tests with the network blocked, schema/migration checks, OpenAPI contract fuzzing, a package build check, the resource benchmark, the eval harness, the zero-egress proof and the watch-latency budget.

**CI** (`.github/workflows/ci.yml`) runs the same commands on pull requests and pushes to `main`, plus:

- a check that generated files (`errors.json`, `openapi.yaml`, `openapi.json`, migrations) are current,
- the domain purity check,
- the planning and delivery gates,
- a second test run on Python 3.13.

**Releases** are tag-driven (`vX.Y.Z`). The release workflow refuses a tag that does not match `version` in both `pyproject.toml` and `backend/kavach/__init__.py`, then attaches the wheel and sdist to a GitHub release. Publishing to PyPI is a manual, opt-in step. See [`CHANGELOG.md`](CHANGELOG.md).

Project layout:

```
backend/kavach/     domain · services · routers · schemas · integrations · storage · cli
backend/tests/      unit, integration and contract tests, plus fixture apps
eval/corpus/        four labelled demo apps (vulnerable and hardened, Express and FastAPI)
scripts/            gates, verification runner, purity check, contract fuzzing
docs/pipeline/      problem, scope, architecture and verification documents
docs/runbooks/      rollback runbook
```

Commits follow [Conventional Commits](https://www.conventionalcommits.org) (`feat:`, `fix:`, `chore:`).

## Operations

Something broke after an upgrade? See [`docs/runbooks/rollback.md`](docs/runbooks/rollback.md): reverting the installed version, backing up and restoring the SQLite database, rotating the control token, and the `KAVACH_FORCE_FALLBACK` / `KAVACH_INTEGRATION_MODE=mock` switches for isolating detector or integration problems.

Current build state and unverified items are tracked in [`STATUS.md`](STATUS.md).

## Known limits

- Linux only (macOS and Windows untested).
- Benchmarks were measured in a sandbox, not on a 4 GB laptop.
- CI has not yet run on a real GitHub runner; the same commands pass locally.
- The isolation forest is tested for ordering and determinism only; the statistical detector carries the anomaly eval.
- Cross-file Express router mounts are heuristic.
- No downgrade migrations, and an older Kavach opening a newer database does not refuse (see the runbook).

## License

No `LICENSE` file is included yet. Add one (MIT or Apache-2.0 are common choices) and update the badge.
