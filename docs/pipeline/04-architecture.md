# 04 Architecture (FROZEN once confirmed)

Kavach is a native Python CLI plus a loopback-only background daemon. No web frontend, no containers for the tool itself, no cloud calls, no LLM in v1.

## Stack
| Dimension | Choice | Why (requirement or signal it serves) |
|---|---|---|
| Backend language | Python 3.12+ | Best fit for parsing and ML; you chose it for the 300 ms and 150 MB limits with lazy imports |
| Web framework | FastAPI 0.165 + uvicorn | Loopback control API with OpenAPI output (Step 5D) and SSE for `GET /watch/events` (realtime_required) |
| Source parsing | tree-sitter (python + typescript grammars) | Incremental, error-tolerant parsing keeps per-file scans well under 300 ms and handles half-typed code while the developer is mid-edit |
| File watching | watchfiles (Rust notify) | Event-driven, near-zero idle CPU (idle limit under 2%) |
| ML | numpy only: Welford running stats plus a small isolation forest | No scikit-learn or torch; fits a 4 GB machine and the 300 MB peak; model is optional and lazy-loaded |
| LLM | none in v1 (P2) | 4 GB RAM target machine; fixes come from deterministic templates |
| ORM / DB | SQLModel on SQLite (WAL), file at `.kavach/kavach.db` | Single local user (multi_user false), zero setup, no server process; data stays on disk in the project |
| Migrations | numbered `.sql` files with `PRAGMA user_version` | Avoids pulling Alembic into the idle memory footprint |
| CLI and terminal UI | Typer + rich | The deployment is cli; rich gives live finding tables and diffs |
| Proxy | httpx AsyncClient reverse proxy in the daemon | FEAT-005 intercepts local API traffic with no extra process |
| Policy format | YAML (PyYAML safe_load) with built-in defaults | Chosen policy format: `kavach.policy.yaml` over `default.policy.yaml` |
| Frontend | none | Terminal UI only, dashboard stays P1 |
| Tests / lint / types | pytest, hypothesis, mypy --strict, ruff | Pure-function core suits property tests (fingerprint stability, patch round-trip) |

## Dials
- interactivity: `conservative` (every feature is tagged `low`; there is no graphical UI)
- realtime: `sse` (one-way finding stream from daemon to CLI); no websocket
- auth.mode: `none` (FEAT-AUTH cut). A random per-session token in `.kavach/token` (file mode 0600) gates the control API against other local processes
- frontend.state: not applicable
- seo.mode: `none`
- model_backed: true (anomaly detector only), with strict schema diff as the fallback
- containers: disabled for the tool

## Rendering & SEO
Not applicable: no web pages. `ALLOW_INDEXING=false` is kept in `.env.example` only for pipeline consistency.

## Layering
`CLI / Router -> Service -> Domain (pure) + Storage`, arrows never backwards.
- `domain/` is pure: no I/O, no clock, no randomness (passed in). It holds every function in `domain.json`.
- `services/` are transactional and implement the 5D service ports; they call `domain/`, `storage/` and `integrations/`.
- `integrations/` hold the watcher, tree-sitter loader, httpx proxy and isolation forest, each with a mock and a deterministic fallback.
- `routers/` are thin handlers that never touch the ORM.
- `errors.py` owns `AppError` and the response envelope, with codes from `backend/errors.json`.
- The CLI is a thin HTTP client of the daemon, except `scan`, `bench`, `eval` and `verify-privacy`, which can run in-process without starting a daemon.

## Data flow & trust boundaries
```mermaid
flowchart LR
  subgraph Dev["Developer machine (everything below stays here)"]
    Editor["Editor saves files"] --> Watcher["watchfiles"]
    CLI["kavach CLI (rich)"] -- "HTTP 127.0.0.1 + token" --> API["FastAPI control API /v1"]
    Watcher --> Scan["ScanService"]
    API --> Scan
    Scan --> Parser["tree-sitter"]
    Parser --> Dom["domain/ pure rules + policy"]
    Dom --> Mask["maskSensitive"]
    Mask --> DB[("SQLite .kavach/kavach.db")]
    App["Dev's local API under test"] <--> Proxy["httpx proxy :7879"]
    Client["Local client / Postman / frontend"] --> Proxy
    Proxy --> Shape["inferShape (keys, types, sizes only)"]
    Shape --> Anom["anomaly: stats + isolation forest"]
    Anom --> Mask
    DB --> API
    API -- "SSE /v1/watch/events" --> CLI
  end
  Cloud["Internet / cloud LLM"] -. "blocked: no code path" .-> Dev
```
Trust boundaries:
1. Developer machine boundary: nothing crosses it. There is no outbound HTTP client except the loopback proxy to the configured upstream.
2. Control API boundary: bound to 127.0.0.1 only, and requires the per-session token.
3. Proxy boundary: traffic from clients is untrusted input; bodies are size-capped and parsed defensively.
4. Scanned source is untrusted input: tree-sitter only parses; Kavach never executes or imports scanned code.

## Security & masking
- Masking pipeline: `maskSensitive` runs in the service layer before anything is persisted, logged or rendered. Raw payload values are never stored (`TrafficSample.shape` holds keys, types and sizes only).
- Secrets live in env only; Kavach holds none of its own except the local control token.
- CORS: disabled (no browser client). Rate limiting: not applicable to loopback, but the proxy caps inspected body size and concurrent inspections.
- `kavach verify-privacy` uses `sys.addaudithook` to record any non-loopback `socket.connect` and fails on a violation (DIFF-001).
- Resource governor: single scan worker, parse cache keyed by file hash, lazy imports (numpy loaded only when the proxy starts), RSS watchdog against `KAVACH_PEAK_RSS_MB` (DIFF-002).

## Containers (decisions only)
Disabled for the tool: `containers.enabled=false`. Reasons: installs with `pipx install kavach`, and Docker Desktop alone would consume much of a 4 GB machine. Containers may appear only in CI to run the vulnerable fixture apps (Step 9). Step 8 is skipped. The daemon is still configured only through environment variables, with no hard-coded host or port, so containerizing later is cheap.

## Folder structure
See `docs/pipeline/repo.structure.txt`.

## Environment variables
See `.env.example`.

## Pinned dependencies (looked up on PyPI, 2026-12-02)
Runtime: fastapi==0.165.0, uvicorn==0.55.0, pydantic==2.14.4, pydantic-settings==2.16.3, sqlmodel==0.0.50, sqlalchemy==2.1.9, tree-sitter==0.27.0, tree-sitter-python==0.25.0, tree-sitter-typescript==0.23.2, watchfiles==1.3.0, numpy==2.5.5, typer==0.29.3, rich==15.0.0, httpx==0.29.0, pyyaml==6.0.4, psutil==7.2.2.
Dev: pytest==9.2.0, pytest-asyncio==1.5.0, hypothesis==6.170.27, mypy==2.4.1, ruff==0.17.6.
Base image: none (native). Gate scripts need Node, plain ESM.
Open check for Step 5A: confirm tree-sitter-typescript 0.23.2 loads with tree-sitter 0.27.0 in the smoke test (grammar and binding ABI); if not, pin the newest compatible pair.
Memory note: SQLModel+SQLAlchemy+pydantic costs resident memory; the `kavach bench` idle check will decide if storage must drop to plain `sqlite3` (that would reopen this step).

## Run commands
- Install (dev): `pip install -e ".[dev]"`
- Watch: `kavach watch` (starts the daemon on 127.0.0.1:7878)
- Proxy: `kavach proxy --upstream http://127.0.0.1:3000`
- One-off scan: `kavach scan` / apply fixes: `kavach fix`
- Differentiators: `kavach verify-privacy`, `kavach bench`, `kavach eval`
- Checks: `pytest`, `mypy --strict backend/kavach`, `ruff check backend`

## Decisions log
- Python 3.12 core: TypeScript and Rust rejected because the ML pieces are easier in Python and Rust is too slow to build; you chose Python.
- No LLM in v1: Ollama and in-process llama.cpp rejected because 4 GB RAM cannot host a model beside the IDE; deferred to P2 (you decided this). This amended Steps 1 to 3.
- HTTP on 127.0.0.1 for the control API: unix sockets rejected because Windows support and testing are harder.
- No frontend: dashboard rejected for v1 to protect the budget; stays P1. Steps 4B, 6A, 6B and 6C are skipped.
- API prefix `/v1` with `strip_prefix=false`: no reverse proxy sits in front, so the prefix is real (versioned) rather than stripped.
- numpy-only ML: scikit-learn rejected for import size and RSS.
- SQLModel over raw sqlite3: kept for pipeline consistency with domain.json; to be re-checked by the idle RSS benchmark.
- Containers off: Docker rejected for the tool on 4 GB machines.
- Local control token even though auth.mode is none: other local processes should not drive the daemon (zero-trust applied to ourselves).
- Env/SEO block kept inert so the shared gate passes without special cases.
