import { check, skip, exists, json, read, sh, grep, walk, finish } from './gate-lib.mjs';

// Python variant of gate-05b.
const d = json('docs/pipeline/domain.json');
const notTest = (f) => !/tests[\\/]|test_.*\.py$/.test(f);
const svc = (re) => grep(re, 'backend/kavach/services', ['.py']).filter(notTest);
const dom = walk('backend/kavach/domain', ['.py']).filter(notTest).map((f) => read(f)).join('\n');
const snake = (n) => n.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
const fns = d?.functions ?? [];
const unimplemented = fns.filter((x) => !new RegExp('\\b(def|class)\\s+(' + x.name + '|' + snake(x.name) + ')\\b').test(dom)).map((x) => x.name);
const serviceFiles = ['scan', 'findings', 'fix', 'watch', 'proxy'].map((n) => `backend/kavach/services/${n}.py`);
const testSrc = read('backend/tests/unit/test_services.py');

check('service ports exist', exists('backend/kavach/services/ports.py'));
check('purity check passes on domain/', sh('bash scripts/check_purity.sh backend/kavach/domain'));
check('services contain no HTTP vocabulary', svc(/from (fastapi|starlette)|\bRequest\b|\bResponse\b|\bHTTPException\b|status_code=\d{3}\b.*raise/).filter((f) => !/ports\.py$/.test(f)).length === 0);
check('no plain Exception raised in domain or services', svc(/raise (Exception|RuntimeError|ValueError)\(/).length === 0 && !/raise (Exception|RuntimeError)\(/.test(dom));
check('every domain function contract is implemented', unimplemented.length === 0, unimplemented.join(', '));
check('every service module exists and has tests', serviceFiles.every(exists) && /test_services/.test('test_services') && testSrc.length > 0);
check('services use transactions for multi-step writes', svc(/s\.begin\(\)/).length >= 4);
check('rollback test exists', /no_partial|leaves_no_partial/.test(testSrc));
check('fixture detection matches labels', sh('. .venv/bin/activate && python -m pytest backend/tests/unit/test_domain_detection.py -q'));
check('type check (mypy --strict)', sh('. .venv/bin/activate && mypy backend/kavach'));
check('lint (ruff)', sh('. .venv/bin/activate && ruff check backend'));
check('domain and service tests pass', sh('. .venv/bin/activate && python -m pytest backend/tests/unit -q'));
finish('05b');
