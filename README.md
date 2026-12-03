<div align="center">

#  Kavach

**Local, privacy-first, real-time API security scanner for TypeScript/Express and Python/FastAPI.**

Finds OWASP API Top 10 and zero-trust issues as you save files, suggests the fix, and never sends a byte of your code off your machine.

![python](https://img.shields.io/badge/python-3.12%2B-blue)
![tests](https://img.shields.io/badge/tests-181%20passing-brightgreen)
![mypy](https://img.shields.io/badge/mypy-strict-informational)
![egress](https://img.shields.io/badge/network%20egress-zero%20(verified)-success)
![license](https://img.shields.io/badge/license-add%20yours-lightgrey)

</div>

> *Kavach* (कवच) means "armour". The name is a placeholder.

---

## Why Kavach

API security tools usually mean uploading your source to a cloud service, or waiting for a slow CI scan. Kavach does neither:

| | |
|---|---|
|  **Zero egress** | Runs 100% locally. `kavach verify-privacy` runs a real workload and audits every network attempt to prove it. |
|  **Real time** | `kavach watch` re-scans only the files you save. Incremental scan p95 ≈ 81 ms. |
|  **Light** | Idle RSS ≈ 96 MB (budget 150 MB), idle CPU 0.3%. Built for a 4 GB machine. |
|  **Measured** | A built-in eval harness scores detection precision, recall and false-positive rate. |
|  **Traffic aware** | A local proxy learns normal payload *shapes* and flags anomalies. Values are never stored. |
|  **No LLM** | Deterministic rules and statistics. Same input, same output. |

## Features

- **16 detection rules** (14 static, 2 for live traffic): broken object-level authorization, JWT accepted without verification or signed with a hard-coded secret, mass assignment, sensitive data in responses, no rate limit on auth routes, SSRF, disabled TLS verification, debug mode exposed, hard-coded secrets, missing authentication or authorization, wildcard CORS, plain-text HTTP to non-local hosts, anomalous payload structure, injection-style payloads.
- **Inline fixes**: `kavach fix <id>` shows a template patch; `--apply` writes it atomically (with a stale-file check).
- **Zero-trust policy as YAML**: deny-by-default, overridable per project in `kavach.policy.yaml`.
- **Balanced noise**: findings below confidence 0.5 are hidden unless you pass `--all`.
- **Control API** on `127.0.0.1` with live SSE events, protected by a local token.
- **Terminal UI** built with `rich` and `typer`. No frontend, no browser.

## Quick start

```bash
git clone https://github.com/<you>/kavach.git && cd kavach
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

kavach scan eval/corpus/fastapi_vulnerable      # try it on the bundled demo app
kavach watch /path/to/your/project              # live mode
```

Arch Linux step-by-step: see [`SETUP-ARCH.md`](SETUP-ARCH.md).

## Usage

```bash
kavach scan .                          # scan once, print open findings
kavach scan . --fail-on high           # exit 1 on high or critical (use in CI)
kavach scan . --all --json             # include low confidence, machine-readable
kavach fix <finding_id> .              # preview a fix; add --apply to write it
kavach watch .                         # re-scan on save
kavach proxy --upstream http://127.0.0.1:3000   # inspect live traffic shapes
kavach serve                           # control API on 127.0.0.1:7878
kavach verify-privacy eval/corpus      # prove zero network egress
kavach bench                           # measure the resource budget
kavach eval                            # score detectors on labelled apps
```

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
- **Integrations have mock and live factories**, switched by `KAVACH_INTEGRATION_MODE`.
- **Scans are transactional**: a failure rolls back and marks the run failed.

## Measured results

| Check | Result | Budget |
|---|---|---|
| Idle RSS | ~96 MB | 150 MB |
| Peak RSS | ~96 MB | 300 MB |
| Idle CPU | 0.3% | 2% |
| Incremental scan p95 | ~81 ms | 300 ms |
| Watch latency p95 | ~113 ms | 300 ms |
| Static detection (31 labelled findings) | precision 1.00, recall 1.00 | ≥ 0.90 |
| Payload anomalies | 40/40 detected, 0/400 false positives | |

These were measured in a sandbox, on a small corpus written by the rule author. Treat them as a regression guard, not an independent benchmark.

## Configuration

Environment variables or `.env` (see [`.env.example`](.env.example)):

| Variable | Default | Purpose |
|---|---|---|
| `KAVACH_PORT` | `7878` | Control API port (always 127.0.0.1) |
| `KAVACH_PROXY_PORT` | `7879` | Inspection proxy port |
| `KAVACH_UPSTREAM_URL` | `http://127.0.0.1:3000` | API the proxy forwards to (loopback only) |
| `KAVACH_DB_PATH` | `.kavach/kavach.db` | SQLite store |
| `KAVACH_FORCE_FALLBACK` | `false` | Disable the ML detector, keep deterministic checks |
| `KAVACH_INTEGRATION_MODE` | `live` | `mock` swaps watcher and proxy for in-memory fakes |

## Development

```bash
node scripts/run-verification.mjs && node scripts/gate-07.mjs
```

Runs mypy strict, ruff, 181 tests with the network blocked, OpenAPI contract fuzzing (Schemathesis), the eval harness, the zero-egress proof and the resource benchmark. CI runs the same commands (`.github/workflows/ci.yml`).

Project layout:

```
backend/kavach/   domain · services · routers · integrations · storage · cli
backend/tests/    unit and integration tests
eval/corpus/      four labelled demo apps (vulnerable and hardened, Express and FastAPI)
scripts/          gates, verification runner, purity check
docs/             pipeline artifacts, rollback runbook
```

## Known limits

Linux only (macOS and Windows untested) · benchmarks not yet run on a 4 GB laptop · the isolation forest is tested for ordering and determinism only · cross-file Express router mounts are heuristic · no downgrade migrations (see [`docs/runbooks/rollback.md`](docs/runbooks/rollback.md)).

## Roadmap

- Local-LLM fix drafting (opt-in, still no egress)
- Larger, independently written eval corpus
- More frameworks (Fastify, Django REST)
- Version guard for older builds opening newer databases

## Contributing

Use [Conventional Commits](https://www.conventionalcommits.org). Run the verification command above before opening a pull request. See [`COMMITS.md`](COMMITS.md) for commit conventions and counting commits.

## License

Add a `LICENSE` file (MIT or Apache-2.0 are common choices) and update the badge.
