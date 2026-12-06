import { check, exists, read, json, stack, sh, finish } from './gate-lib.mjs';

// Python variant of gate-05a5.
const s = stack();
const reg = json('backend/errors.json');
const handler = read('backend/kavach/error_handlers.py');
const base = ['VALIDATION_FAILED', 'NOT_FOUND', 'CONFLICT', 'INTERNAL', 'SERVICE_UNAVAILABLE', 'NOT_IMPLEMENTED'];
check('errors.json parses', reg !== null);
check('base error codes present', base.every((c) => reg?.[c]));
check('codes are SCREAMING_SNAKE with a 4xx/5xx status and a message', Object.entries(reg ?? {}).every(([k, v]) => /^[A-Z][A-Z0-9_]+$/.test(k) && Number.isInteger(v.status) && v.status >= 400 && v.status < 600 && v.message));
check('AppError and handler exist', exists('backend/kavach/errors.py') && handler.length > 0);
check('AppError module is pure (no framework imports)', !/fastapi|starlette/.test(read('backend/kavach/errors.py')));
check('handler never returns stack traces or exception text', !/traceback|format_exc|\.__traceback__|str\(exc\)/.test(handler));
const before = read('backend/kavach/errors_registry.py');
const regen = sh('. .venv/bin/activate && python backend/scripts/gen_errors.py');
check('typed registry is up to date', regen && before === read('backend/kavach/errors_registry.py'));
const authOn = s?.auth?.mode && s.auth.mode !== 'none';
check('auth files exist if and only if auth is on', authOn === (exists('backend/kavach/auth') || exists('backend/kavach/auth.py')));
check('no auth error codes when auth is off', authOn || !reg?.UNAUTHENTICATED);
check('type check (mypy --strict)', sh('. .venv/bin/activate && mypy backend/kavach'));
check('lint (ruff)', sh('. .venv/bin/activate && ruff check backend'));
check('error tests pass', sh('. .venv/bin/activate && python -m pytest backend/tests/unit/test_errors.py'));
finish('05a5');
