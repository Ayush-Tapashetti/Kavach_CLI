import { check, exists, read, stack, sh, grep, finish } from './gate-lib.mjs';

// Python variant of gate-05d-handlers.
const s = stack();
const notTest = (f) => !/tests[\\/]/.test(f);
const routes = (re) => grep(re, 'backend/kavach/routers', ['.py']).filter(notTest);
const idx = read('backend/kavach/routers/__init__.py');
const app = read('backend/kavach/app.py');
const spec = () => read('backend/openapi.json');

check('no NOT_IMPLEMENTED skeletons remain', routes(/NOT_IMPLEMENTED/).length === 0);
check('routers never import the ORM, db session, or integration adapters', routes(/^\s*(from|import)\s+(sqlmodel|sqlalchemy|kavach\.storage|kavach\.integrations)/m).length === 0);
check('routers are registered under the api prefix with the token dependency', /include_router\(module\.router, prefix=API_PREFIX, dependencies=\[Depends\(require_token\)\]\)/.test(idx));
check('composition root wires services once, in the app lifespan', /build_services\(/.test(app) && /app\.state\.services/.test(app));
check('control API binds loopback only (config validator)', /host must be a loopback address/.test(read('backend/kavach/config.py')));
check('status endpoint exists', routes(/"\/status"/).length > 0);
check('local token compare is constant-time and /health,/ready are exempt', /compare_digest/.test(read('backend/kavach/control_token.py')) && !/require_token/.test(app));
check('no securityScheme added (auth.mode is none in stack.json)', s?.auth?.mode === 'none' && !/securitySchemes/.test(spec()));
const before = spec();
const regen = sh('. .venv/bin/activate && python backend/scripts/gen_openapi.py');
check('spec still matches the code', regen && before === spec());
check('type check (mypy --strict)', sh('. .venv/bin/activate && mypy backend/kavach'));
check('lint (ruff)', sh('. .venv/bin/activate && ruff check backend'));
check('route tests pass (success, 422, domain error per endpoint)', sh('. .venv/bin/activate && python -m pytest backend/tests/integration/test_routes.py backend/tests/integration/test_smoke_5a.py -q'));
finish('05d-handlers');
