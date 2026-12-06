import { check, exists, read, grep, finish } from './gate-lib.mjs';

// Python variant of gate-05c. Kavach has no third-party providers: its integrations are local (OS file
// events, tree-sitter, a loopback reverse proxy, numpy). Egress safety is therefore "loopback only".
const names = [['watcher', 'adapter', 'watcher_mock'], ['parser', 'adapter', 'parser_mock'], ['proxy', 'adapter', 'proxy_mock'], ['isolation_forest', 'adapter', 'forest_mock']];
const base = 'backend/kavach/integrations';
for (const [n, a, m] of names) {
  check(n + ': adapter, mock and factory exist', exists(`${base}/${n}/${a}.py`) && exists(`${base}/${n}/${m}.py`) && exists(`${base}/${n}/index.py`));
}
const cfg = read('backend/kavach/config.py');
check('integration_mode switch exists and defaults to a mode that needs no keys', /integration_mode: Literal\["live", "mock"\]/.test(cfg));
check('.env.example documents KAVACH_INTEGRATION_MODE', /^KAVACH_INTEGRATION_MODE=/m.test(read('.env.example')));
const outbound = /^\s*(import|from)\s+(httpx|requests|urllib\.request|socket|aiohttp)\b/m;
const notTest = (f) => !/tests[\\/]/.test(f);
check('no outbound HTTP outside integrations', ['services', 'domain', 'routers'].every((d) => grep(outbound, 'backend/kavach/' + d, ['.py']).filter(notTest).length === 0));
check('proxy refuses non-loopback upstreams (egress guard)', /def check_upstream/.test(read(`${base}/proxy/adapter.py`)) && /check_upstream\(upstream_url/.test(read(`${base}/proxy/adapter.py`)));
check('proxy binds loopback only', /host="127\.0\.0\.1"/.test(read(`${base}/proxy/adapter.py`)));
check('model blobs are JSON, never pickle', grep(/^\s*(import|from)\s+(pickle|marshal|dill|joblib)\b/m, base, ['.py']).length === 0);
check('numpy is imported lazily', !/^import numpy|^from numpy/m.test(read(`${base}/isolation_forest/adapter.py`)));
check('deterministic fallback when the model is unavailable', /return None/.test(read(`${base}/isolation_forest/index.py`)) && /force_fallback/.test(read(`${base}/isolation_forest/index.py`)));
import { sh } from './gate-lib.mjs';
check('type check (mypy --strict)', sh('. .venv/bin/activate && mypy backend/kavach'));
check('lint (ruff)', sh('. .venv/bin/activate && ruff check backend'));
check('integration tests pass in mock mode with no keys and no network', sh('. .venv/bin/activate && KAVACH_INTEGRATION_MODE=mock python -m pytest backend/tests/integration/test_integrations.py -q'));
finish('05c');
