import { check, skip, exists, read, stack, finish } from './gate-lib.mjs';

// Python variant of the Step 9 gate: no docker job, no SEO checklist when those are off.
const s = stack();
const ci = read('.github/workflows/ci.yml');
const rel = read('.github/workflows/release.yml');
check('ci workflow exists', ci.length > 0);
check('ci runs the verification gates', /run-verification\.mjs/.test(ci) && /gate-07\.mjs/.test(ci));
check('ci runs docker verification', s?.containers?.enabled === false || /verify-docker\.sh/.test(ci));
check('ci never enables indexing', !/ALLOW_INDEXING:\s*['"]?true/.test(ci));
check('ci checks generated files are current', /gen_openapi\.py/.test(ci) && /git diff --exit-code/.test(ci));
check('ci actions are pinned to a major version', [...ci.matchAll(/uses:\s*(\S+)/g)].every((m) => /@v\d+/.test(m[1])));
check('release workflow checks tag against package version', /GITHUB_REF_NAME/.test(rel) && /pyproject\.toml/.test(rel));
const cl = read('CHANGELOG.md');
check('changelog exists with Unreleased and a dated release', /Unreleased/.test(cl) && /\[\d+\.\d+\.\d+\] - \d{4}-\d{2}-\d{2}/.test(cl));
const ver = (read('pyproject.toml').match(/^version = "(.+)"/m) ?? [])[1];
check('changelog has the current package version', Boolean(ver) && cl.includes('[' + ver + ']'));
check('package version matches __version__', Boolean(ver) && read('backend/kavach/__init__.py').includes('__version__ = "' + ver + '"'));
const rb = read('docs/runbooks/rollback.md');
check('rollback runbook covers version revert, database and fallback', /pipx|pip install/i.test(rb) && /migration|database/i.test(rb) && /fallback/i.test(rb));
check('rollback runbook has backup and restore commands', /\.backup\(/.test(rb) && /restore/i.test(rb));
check('readme exists', read('README.md').length > 500);
if (s?.seo && s.seo.mode !== 'none') {
  const c = read('docs/launch/seo-launch-checklist.md');
  check('launch checklist covers Search Console and backlinks', /Search Console/i.test(c) && /backlink/i.test(c));
  check('rollback covers crawl incidents', /noindex|ALLOW_INDEXING/.test(rb));
} else {
  skip('launch checklist', 'seo.mode is none; Search Console and backlink items (findability 19 and 20) not applicable');
}
skip('ci has run green on a real runner', 'no git remote or GitHub Actions run from this sandbox; first push will be the first run');
finish('09');
