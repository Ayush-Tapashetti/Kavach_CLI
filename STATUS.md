# Kavach build status

Pipeline: **complete** (all applicable stages built; gates pass). Stages marked awaiting-confirmation are waiting for the owner's sign-off to freeze.

| Stage | Gate | State |
|---|---|---|
| 01 | pass | frozen |
| 02 | pass | frozen |
| 03 | pass | frozen |
| 04 | pass | frozen |
| 04b | skipped | skipped |
| 06a | skipped | skipped |
| 06b | skipped | skipped |
| 06c | skipped | skipped |
| 08 | skipped | skipped |
| 05a | pass | frozen |
| 05a5 | pass | frozen |
| 05d-contract | pass | frozen |
| 05b | pass | awaiting-confirmation |
| 05c | pass | awaiting-confirmation |
| 05d-handlers | pass | awaiting-confirmation |
| 07 | pass | awaiting-confirmation |
| 09 | pass | awaiting-confirmation |

Skipped by design: 04b, 06a, 06b, 06c (no frontend), 08 (no containers), 07h and the SEO launch checklist (no website).

## Not verified
- CI has not run on a real GitHub runner yet (no remote from the build sandbox). First push is the first run; the same commands pass locally.
- Benchmarks were measured in a sandbox, not on a 4 GB laptop; Linux only.
- Eval corpus is small and written by the rule author; isolation forest is tested for ordering and determinism only.
- Cross-file Express router mounts are heuristic.
- No downgrade migrations; an older Kavach does not refuse a newer database (see docs/runbooks/rollback.md).
- Findability items 19 (Search Console) and 20 (backlinks): not applicable, no website.
