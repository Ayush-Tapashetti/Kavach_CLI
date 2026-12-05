# Rollback runbook

Kavach is a local tool, not a hosted service: "deploying" means a developer installing a version, and "rolling back" means installing the previous one. The only state is `.kavach/` inside each scanned project (SQLite database `kavach.db` plus the control `token`). Image tags do not apply (no containers, see `stack.json`); the equivalent of an image is a pinned wheel.

## 1. Decide: roll back or fix forward

Roll back when a release:
- crashes on start, or `kavach scan` exits non-zero on a project it handled before,
- starts connecting to a non-loopback host (`kavach verify-privacy` fails) - treat as an incident, roll back first,
- breaches the budgets (`kavach bench` fails: idle RSS over 150 MB, scan p95 over 300 ms),
- corrupts or loses findings, suppressions or policy overrides.

Fix forward when the bug is cosmetic, a single rule's wording, or a false positive that a policy override or `--all` hides.

## 2. Revert the installed version

```bash
# pipx install (recommended)
pipx install --force "kavach==<previous version>"
# or pip
pip install "kavach==<previous version>"
# or from a release asset
pip install ./kavach-<previous version>-py3-none-any.whl
```

Confirm, in this order:
```bash
kavach --help                      # starts
kavach scan eval/corpus/fastapi_vulnerable   # finds issues, no traceback
kavach verify-privacy eval/corpus  # zero egress still proven
curl -s http://127.0.0.1:7878/health   # only if `kavach serve` is running; /ready checks the database
```
Then stop any running `kavach watch`/`serve`/`proxy` and start them again, so no process keeps the bad version in memory.

## 3. Database

Migrations are numbered SQL files applied in order and recorded in `PRAGMA user_version`. They are **forward-only**; there are no down-migrations. Today only `0001_init.sql` exists, so nothing is irreversible yet. From the first migration `0002` on, record here which migrations are not safely reversible.

**Known gap:** an older Kavach opening a database written by a newer one does not refuse; it skips migrations it already thinks are applied and runs against a schema it does not know. Before downgrading across a migration, check the version:

```bash
python - <<'PY'
import sqlite3; print(sqlite3.connect(".kavach/kavach.db").execute("PRAGMA user_version").fetchone()[0])
PY
```
If it is higher than the target release's newest migration in `backend/kavach/storage/migrations/`, restore a backup or reset (below) instead of downgrading in place.

**Back up before every upgrade that adds a migration** (copy is WAL-safe because it uses SQLite's backup API):
```bash
python - <<'PY'
import sqlite3
src = sqlite3.connect(".kavach/kavach.db"); dst = sqlite3.connect(".kavach/kavach.db.bak")
src.backup(dst); dst.close(); src.close()
PY
python -c "import sqlite3;print(sqlite3.connect('.kavach/kavach.db.bak').execute('PRAGMA integrity_check').fetchone())"   # expect ('ok',)
```

**Restore** (stop all Kavach processes first; expected downtime is the time it takes to copy a small file):
```bash
mv .kavach/kavach.db .kavach/kavach.db.bad
rm -f .kavach/kavach.db-wal .kavach/kavach.db-shm
cp .kavach/kavach.db.bak .kavach/kavach.db
```

**Reset instead of restore.** Findings and endpoints are re-derived by `kavach scan`, so deleting `kavach.db` is safe for them. You lose: suppressions, stored policy overrides, learned proxy baselines (they relearn after `KAVACH_MIN_SAMPLES` requests). `kavach.policy.yaml` in the project is a file and is unaffected.

## 4. Config and secrets

- Configuration is `KAVACH_*` environment variables or `.env` (see `.env.example`). Revert by restoring the previous values and restarting; nothing is cached.
- The control token is `.kavach/token` (mode 0600). To rotate it, delete the file and restart `kavach serve`; clients read the new one. Never paste the token, or the contents of `.env`, into tickets or chat.

## 5. Detector or integration problems (the "fallback" switches)

- `KAVACH_FORCE_FALLBACK=true` disables the isolation-forest/ML detector and keeps the deterministic schema-diff detector, so proxy anomaly detection and every static rule keep working.
- `KAVACH_INTEGRATION_MODE=mock` swaps the file watcher and proxy for in-memory fakes. Use it to check whether a problem is in the real watcher/proxy or in the core; `kavach scan` (one-shot) does not need either.

## 6. Crawl incidents

Not applicable: Kavach has no website (`seo.mode = none`).

## 7. After

Write a short postmortem (what broke, how it was detected, why CI missed it) and add a regression test or a gate check for the cause, in the same pull request as the fix. Add a line to `CHANGELOG.md` under Fixed.
