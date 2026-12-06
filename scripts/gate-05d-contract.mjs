import { check, skip, exists, read, json, stack, sh, finish } from './gate-lib.mjs';

// Python variant of gate-05d-contract (FastAPI + pydantic; OpenAPI generated from the app).
const s = stack();
const f = json('docs/pipeline/features.json');
const errs = json('backend/errors.json');
const spec = json('backend/openapi.json');
const feats = (f?.features ?? []).filter((x) => x.kind !== 'infrastructure' || x.id === 'FEAT-AUTH');
const prefix = s?.backend?.strip_prefix === false ? s.backend.api_prefix : '';
const norm = (p) => p.replace(/:([A-Za-z_]\w*)/g, '{$1}');
const verbs = ['get', 'post', 'put', 'patch', 'delete'];
const ops = Object.entries(spec?.paths ?? {}).flatMap(([p, item]) => Object.entries(item).filter(([m]) => verbs.includes(m)).map(([m, op]) => ({ p, m, op })));
const missing = feats.flatMap((x) => (x.touches_route ?? []).filter((r) => { const [m, p] = r.split(' '); return !spec?.paths?.[prefix + norm(p)]?.[m.toLowerCase()]; }).map((r) => x.id + ' ' + r));
const authOn = s?.auth?.mode && s.auth.mode !== 'none';
const codes = (spec?.components?.schemas?.ErrorCode?.enum ?? []).slice().sort().join('|');

check('openapi.yaml and openapi.json exist', exists('backend/openapi.yaml') && spec !== null);
check('spec validates (openapi-spec-validator)', sh('. .venv/bin/activate && openapi-spec-validator backend/openapi.json'));
check('every feature route is in the spec', missing.length === 0, missing.join(', '));
check('every operation has an operationId and a tag', ops.length > 0 && ops.every((o) => o.op.operationId && o.op.tags?.length));
check('operationIds are unique', new Set(ops.map((o) => o.op.operationId)).size === ops.length);
check('status and health operations exist', ['getStatus', 'getHealth', 'getReady'].every((id) => ops.some((o) => o.op.operationId === id)));
check('ErrorCode enum equals errors.json', codes === Object.keys(errs ?? {}).sort().join('|'));
check('error responses reference the envelope', ops.every((o) => Object.entries(o.op.responses ?? {}).filter(([c]) => Number(c) >= 400).every(([, r]) => JSON.stringify(r).includes('ErrorEnvelope'))));
check('no FastAPI default validation schemas leak', !spec?.components?.schemas?.HTTPValidationError);
check('security scheme present if and only if auth is on', authOn === Boolean(Object.keys(spec?.components?.securitySchemes ?? {}).length));
check('servers url matches the (real) api prefix', spec?.servers?.[0]?.url === (prefix ? '/' : s?.backend?.api_prefix));
check('service ports exist', exists('backend/kavach/services/ports.py'));
// Phase-aware: skeletons are expected only until 05d-handlers has run.
const handlersDone = json('docs/pipeline/build.state.json')?.stages?.['05d-handlers']?.gate === 'pass';
if (handlersDone) skip('skeleton handlers', 'superseded: 05d-handlers has replaced the skeletons');
else check('no handler is wired yet except skeletons (NOT_IMPLEMENTED present)', /NOT_IMPLEMENTED/.test(read('backend/kavach/routers/status.py')));
const before = [read('backend/openapi.yaml'), read('backend/openapi.json')];
const regen = sh('. .venv/bin/activate && python backend/scripts/gen_openapi.py');
check('spec is up to date with the app', regen && before[0] === read('backend/openapi.yaml') && before[1] === read('backend/openapi.json'));
check('type check (mypy --strict)', sh('. .venv/bin/activate && mypy backend/kavach'));
check('lint (ruff)', sh('. .venv/bin/activate && ruff check backend'));
finish('05d-contract');
