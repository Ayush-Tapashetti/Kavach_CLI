import { spawnSync } from 'node:child_process';
import { mkdirSync, writeFileSync, readFileSync, existsSync } from 'node:fs';

// Python variant of the Step 7 runner (no frontend, no containers, no SEO: see stack.json).
const stack = existsSync('docs/pipeline/stack.json') ? JSON.parse(readFileSync('docs/pipeline/stack.json', 'utf8')) : {};
const seoOn = stack.seo?.mode && stack.seo.mode !== 'none';
const V = '. .venv/bin/activate && ';
const T = V + 'python -m pytest -q ';
// [name, command, cwd, optional tool that must exist]
const plan = {
  '07a': [['backend types (mypy --strict)', V + 'mypy backend/kavach', '.'], ['tests type-check', V + 'mypy backend/tests/unit backend/tests/integration backend/tests/helpers.py --ignore-missing-imports --follow-imports=silent', '.']],
  '07b': [['ruff lint', V + 'ruff check backend', '.'], ['ruff format check', V + 'ruff format --check backend', '.']],
  '07c': [['unit + integration tests (network blocked)', T + 'backend/tests', '.']],
  '07d': [['schema: migration == models, fresh db', T + 'backend/tests/unit/test_schema.py', '.']],
  '07e': [['contract: spec valid, served, error codes', T + 'backend/tests/integration/test_contract.py', '.'], ['schemathesis fuzz (738 generated cases)', V + 'python scripts/verify-contract.py', '.', 'schemathesis']],
  '07f': [['package builds with migrations and default policy', V + 'rm -rf /tmp/kv-wheel && pip wheel . --no-deps --no-build-isolation -q -w /tmp/kv-wheel && python -c "import zipfile,glob;n=zipfile.ZipFile(glob.glob(\'/tmp/kv-wheel/*.whl\')[0]).namelist();assert any(x.endswith(\'0001_init.sql\') for x in n) and any(x.endswith(\'default.policy.yaml\') for x in n),n"', '.'], ['resource budgets (kavach bench)', V + 'kavach bench', '.']],
  '07g': [['detection eval (kavach eval)', V + 'kavach eval', '.'], ['zero egress (kavach verify-privacy)', V + 'kavach verify-privacy eval/corpus', '.'], ['fallback, masking, no leaks, no stack traces', T + 'backend/tests/integration/test_security.py', '.'], ['watch latency budget (FEAT-003)', T + 'backend/tests/integration/test_watch_latency.py', '.']],
  ...(seoOn ? { '07h': [['seo audit', 'node scripts/audit-seo.mjs', '.']] } : {}),
};

mkdirSync('reports', { recursive: true });
for (const [id, steps] of Object.entries(plan)) {
  const results = steps.map(([name, cmd, cwd, tool]) => {
    if (tool && spawnSync('sh', ['-c', V + 'command -v ' + tool]).status !== 0) return { name, status: 'not_verified', reason: tool + ' not installed' };
    const r = spawnSync(cmd, { shell: '/bin/bash', cwd, stdio: 'inherit' });
    return { name, status: r.status === 0 ? 'pass' : 'fail' };
  });
  const status = results.some((r) => r.status === 'fail') ? 'fail' : results.some((r) => r.status === 'not_verified') ? 'not_verified' : 'pass';
  const reason = results.filter((r) => r.reason).map((r) => r.reason).join('; ');
  writeFileSync('reports/verification-' + id + '.json', JSON.stringify({ stage: id, status, reason, results }, null, 2));
  console.log(`\n=== ${id}: ${status}${reason ? ' (' + reason + ')' : ''}`);
}
