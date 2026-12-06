import { check, skip, json, read, stack, finish } from './gate-lib.mjs';

const s = stack();
const ids = ['07a', '07b', '07c', '07d', '07e', '07f', '07g', ...(s?.seo?.mode && s.seo.mode !== 'none' ? ['07h'] : [])];
for (const id of ids) {
  const r = json('reports/verification-' + id + '.json');
  if (!r) { check(id + ' report exists', false); continue; }
  if (r.status === 'pass') check(id + ' passed', true);
  else if (r.status === 'not_verified') skip(id + ' not verified', r.reason);
  else check(id + ' passed', false);
}
const m = read('docs/pipeline/07-verification.md');
check('traceability matrix exists', m.length > 200);
check('matrix has no TODO rows', !/\|\s*TODO\s*\|/i.test(m));
finish('07');
