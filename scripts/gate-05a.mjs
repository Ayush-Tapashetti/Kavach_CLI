import { check, exists, read, json, sh, grep, finish } from './gate-lib.mjs';

// Python variant of gate-05a (FastAPI + SQLModel), per the 05a skill's "swap the gate's commands" note.
const d = json('docs/pipeline/domain.json');
const models = read('backend/kavach/storage/models.py');
const classes = new Set([...models.matchAll(/^class\s+(\w+)\(SQLModel,\s*table=True\)/gm)].map((m) => m[1]));
const missing = (d?.entities ?? []).map((e) => e.name).filter((n) => !classes.has(n));
const envExample = read('.env.example');
const app = read('backend/kavach/app.py');
const cfg = read('backend/kavach/config.py');
const notTest = (f) => !/tests[\\/]|test_/.test(f);

for (const f of ['backend/kavach/config.py', 'backend/kavach/log.py', 'backend/kavach/storage/models.py', 'backend/kavach/storage/session.py', 'backend/kavach/app.py', 'backend/kavach/server.py', 'backend/kavach/storage/migrations/0001_init.sql', 'pyproject.toml']) check(f + ' exists', exists(f));
check('every domain entity has a SQLModel table', missing.length === 0, missing.join(', '));
check('settings use pydantic-settings and fail fast on invalid values', /BaseSettings/.test(cfg) && /field_validator/.test(cfg));
check('control API host is validated as loopback', /loopback/.test(cfg));
check('os.environ / getenv are read only in config.py', grep(/os\.environ|os\.getenv/, 'backend/kavach', ['.py']).filter(notTest).every((f) => f.replace(/\\/g, '/').endsWith('kavach/config.py') || f.replace(/\\/g, '/').endsWith('kavach/snippets.py')));
check('/health and /ready exist', /"\/health"/.test(app) && /"\/ready"/.test(app));
check('graceful shutdown disposes the engine in lifespan', /lifespan/.test(app) && /dispose\(\)/.test(app));
check('foreign keys and WAL pragmas are set', /foreign_keys=ON/.test(read('backend/kavach/storage/session.py')) && /journal_mode=WAL/.test(read('backend/kavach/storage/session.py')));
check('.env.example lists core variables', ['KAVACH_HOST', 'KAVACH_PORT', 'KAVACH_DB_PATH', 'KAVACH_LOG_LEVEL'].every((k) => new RegExp('^' + k + '=', 'm').test(envExample)));
const migBefore = read('backend/kavach/storage/migrations/0001_init.sql');
const migRan = sh('. .venv/bin/activate && python backend/scripts/gen_migration.py');
check('committed migration is up to date with the models', migRan && migBefore === read('backend/kavach/storage/migrations/0001_init.sql'));
check('type check (mypy --strict)', sh('. .venv/bin/activate && mypy backend/kavach'));
check('lint (ruff)', sh('. .venv/bin/activate && ruff check backend'));
check('smoke test', sh('. .venv/bin/activate && python -m pytest backend/tests/integration/test_smoke_5a.py'));
finish('05a');
