# 03 Domain & Schema

ID strategy: UUID for every entity. Timestamps are UTC. No money fields exist. Storage engine is decided in Step 4 (a local embedded database is expected).

Privacy rule baked into the model: `TrafficSample.shape` stores only keys, types and sizes, never raw payload values. `Finding.evidence_masked` is always passed through `maskSensitive` before it is stored.

## Entities

### Project (FEAT-001, FEAT-003)
| Field | Type | Null | Notes |
|---|---|---|---|
| id | uuid | no | PK |
| root_path | text | no | unique |
| name | text | no | |
| languages | json | no | subset of typescript, python |
| created_at / updated_at | timestamp | no | |
Indexes: unique(root_path) (query: find the project for the directory where the CLI was started)

### Endpoint (FEAT-001, FEAT-005)
| Field | Type | Null | Notes |
|---|---|---|---|
| id | uuid | no | PK |
| project_id | uuid | no | FK Project, cascade |
| method, path | text | no | |
| framework | enum(express, fastapi) | no | |
| file_path, line | text, int | no | source location |
| handler_name | text | yes | |
| auth_scheme | enum(none, jwt, api_key, oauth2, session, unknown) | no | |
| request_schema, response_schema | json | yes | extracted or inferred |
| is_active | bool | no | false when the route disappears from code |
| created_at / updated_at | timestamp | no | |
Indexes: unique(project_id, method, path) (upsert after re-extraction; match proxied requests); (project_id, file_path) (re-extract one changed file incrementally)

### Rule (FEAT-001)
| Field | Type | Null | Notes |
|---|---|---|---|
| id | uuid | no | PK |
| key | text | no | unique, e.g. KV-API1-BOLA |
| owasp_category | text | no | OWASP API Top 10 (2023) id |
| title, description | text | no | |
| kind | enum(static, policy, anomaly) | no | |
| default_severity | enum(info..critical) | no | |
| languages | json | no | |
| fixable | bool | no | template patch exists |
| enabled_by_default | bool | no | |
Indexes: unique(key) (resolve a rule when a finding is produced)

### Policy (FEAT-002)
| Field | Type | Null | Notes |
|---|---|---|---|
| id | uuid | no | PK |
| project_id | uuid | no | FK Project, cascade, unique |
| source | enum(default, file) | no | built-in defaults or kavach.policy.yaml |
| file_hash | text | yes | detect policy file edits |
| version | int | no | |
| loaded_at | timestamp | no | |
Indexes: unique(project_id) (load the active policy on every scan)

### PolicyRule (FEAT-002)
| Field | Type | Null | Notes |
|---|---|---|---|
| id | uuid | no | PK |
| policy_id | uuid | no | FK Policy, cascade |
| name | text | no | |
| match_method | text | yes | null means any method |
| match_path | text | no | glob or pattern |
| requirement | enum(authn, authz, tls, cors, scope) | no | |
| effect | enum(require, allow, deny) | no | allow overrides need a reason |
| params | json | yes | |
| reason | text | yes | required when effect is allow |
| expires_at | timestamp | yes | allow overrides can expire |
Indexes: (policy_id, requirement) (fetch rules of one requirement when evaluating an endpoint)

### ScanRun (FEAT-003)
| Field | Type | Null | Notes |
|---|---|---|---|
| id | uuid | no | PK |
| project_id | uuid | no | FK Project, cascade |
| trigger | enum(manual, watch, proxy) | no | |
| status | enum(running, completed, failed) | no | |
| files_scanned, new_findings, resolved_findings | int | no | |
| duration_ms | int | yes | feeds the latency benchmark |
| started_at / finished_at | timestamp | no / yes | |
Indexes: (project_id, started_at) (latest runs; benchmark data)

### Finding (FEAT-001, FEAT-002, FEAT-003, FEAT-004, FEAT-005)
| Field | Type | Null | Notes |
|---|---|---|---|
| id | uuid | no | PK |
| project_id | uuid | no | FK Project, cascade |
| rule_id | uuid | no | FK Rule, restrict |
| endpoint_id | uuid | yes | FK Endpoint, set null |
| scan_run_id | uuid | yes | FK ScanRun (first seen), set null |
| fingerprint | text | no | stable hash of rule, location context and endpoint |
| source | enum(static, policy, anomaly) | no | |
| severity | enum(info..critical) | no | |
| confidence | float | no | 0 to 1 |
| status | enum(open, fix_applied, resolved, suppressed) | no | state machine below |
| file_path, line_start, line_end | text, int, int | yes | null for runtime anomalies |
| message | text | no | |
| evidence_masked | text | yes | always masked |
| suppressed_reason | text | yes | required when suppressed |
| first_seen_at, last_seen_at, resolved_at | timestamp | no, no, yes | |
Indexes: unique(project_id, fingerprint) (reconcile scans without duplicates); (project_id, status, severity) (list open findings by severity); (endpoint_id) (findings per endpoint)

### FixSuggestion (FEAT-004)
| Field | Type | Null | Notes |
|---|---|---|---|
| id | uuid | no | PK |
| finding_id | uuid | no | FK Finding, cascade |
| origin | enum(template, local_llm) | no | v1 only produces template; local_llm is reserved for the P2 feature |
| diff_text | text | no | unified diff |
| explanation | text | no | |
| base_file_hash | text | no | patch is only valid against this file version |
| status | enum(proposed, applied, rejected, stale) | no | |
| created_at / applied_at | timestamp | no / yes | |
Indexes: (finding_id, status) (fetch the current proposed fix)

### TrafficSample (FEAT-005)
| Field | Type | Null | Notes |
|---|---|---|---|
| id | uuid | no | PK |
| endpoint_id | uuid | no | FK Endpoint, cascade |
| shape | json | no | keys, types, sizes only; never raw values |
| body_size_bytes | int | no | |
| entropy_bits | float | no | |
| status_code | int | yes | |
| anomaly_score | float | yes | |
| is_anomalous | bool | no | |
| observed_at | timestamp | no | |
Indexes: (endpoint_id, observed_at) (recent samples for baseline updates; retention pruning)

### PayloadBaseline (FEAT-005)
| Field | Type | Null | Notes |
|---|---|---|---|
| id | uuid | no | PK |
| endpoint_id | uuid | no | FK Endpoint, cascade, unique |
| state | enum(learning, ready, stale) | no | |
| sample_count | int | no | |
| key_stats | json | no | per-key type frequencies |
| size_mean, size_m2 | float | no | running mean and variance accumulator (Welford) |
| entropy_mean, entropy_m2 | float | no | same |
| model_blob | bytes | yes | serialized isolation forest, optional |
| updated_at | timestamp | no | |
Indexes: unique(endpoint_id) (load the baseline for every proxied request)

## ER diagram
```mermaid
erDiagram
  Project ||--o{ Endpoint : has
  Project ||--o| Policy : has
  Project ||--o{ ScanRun : runs
  Project ||--o{ Finding : owns
  Policy ||--o{ PolicyRule : contains
  Rule ||--o{ Finding : produces
  Endpoint |o--o{ Finding : affects
  ScanRun |o--o{ Finding : first_seen_in
  Finding ||--o{ FixSuggestion : has
  Endpoint ||--o{ TrafficSample : observes
  Endpoint ||--o| PayloadBaseline : learns
```

## State machines

### Finding
| From | Event | To | Guard |
|---|---|---|---|
| open | apply_fix | fix_applied | an applied FixSuggestion exists |
| open | rescan_absent | resolved | fingerprint missing from latest scan of the file |
| open | suppress | suppressed | suppressed_reason non-empty |
| fix_applied | rescan_absent | resolved | fingerprint missing from latest scan |
| fix_applied | rescan_present | open | fix did not work |
| suppressed | unsuppress | open | user request or expiry |
| resolved | rescan_present | open | regression |
Illegal: suppressed to resolved or fix_applied directly; resolved to suppressed or fix_applied directly.
```mermaid
stateDiagram-v2
  [*] --> open
  open --> fix_applied: apply_fix
  open --> resolved: rescan_absent
  open --> suppressed: suppress
  fix_applied --> resolved: rescan_absent
  fix_applied --> open: rescan_present
  suppressed --> open: unsuppress
  resolved --> open: rescan_present
```

### FixSuggestion
| From | Event | To | Guard |
|---|---|---|---|
| proposed | apply | applied | clean patch and file hash equals base_file_hash |
| proposed | reject | rejected | none |
| proposed | file_changed | stale | file hash differs from base_file_hash |
Illegal: any transition out of applied, rejected or stale (a new suggestion is created instead).
```mermaid
stateDiagram-v2
  [*] --> proposed
  proposed --> applied: apply
  proposed --> rejected: reject
  proposed --> stale: file_changed
```

### PayloadBaseline
| From | Event | To | Guard |
|---|---|---|---|
| learning | sample_added | ready | sample_count >= min_samples (default 50) |
| ready | schema_changed | stale | request schema changed in latest scan |
| stale | reset | learning | sample_count reset to 0 |
```mermaid
stateDiagram-v2
  [*] --> learning
  learning --> ready: sample_added
  ready --> stale: schema_changed
  stale --> learning: reset
```

### ScanRun
| From | Event | To | Guard |
|---|---|---|---|
| running | finish | completed | all targeted files analysed |
| running | error | failed | unrecoverable analyser error |
```mermaid
stateDiagram-v2
  [*] --> running
  running --> completed: finish
  running --> failed: error
```

## Domain function contracts
All functions are pure: no file, network, DB or clock access; time and randomness are passed in. Errors are named domain errors.

FEAT-001
- `extractEndpoints(file, language) -> EndpointDescriptor[]`: AST-based route, payload model and auth-wiring extraction for Express (TS) and FastAPI (Python). Errors: UnsupportedLanguage, ParseFailure. Partial files must still yield what parses.
- `evaluateStaticRules(endpoints, source, rules) -> RawFinding[]`: OWASP API Top 10 checks (BOLA hints, broken auth and JWT misuse, mass assignment, excessive data exposure, misconfiguration). Invariant: same input always gives the same findings in the same order.
- `detectSecrets(text, entropyThreshold) -> SecretHit[]`: regex plus entropy. Never returns the secret value, only location and kind.
- `scoreSeverity(rule, context) -> Severity`: default severity adjusted by exposure (public route, state-changing method, no auth).
- `maskSensitive(text) -> string`: masks secrets, tokens, emails and card-like numbers; idempotent.

FEAT-002
- `mergePolicy(defaults, overrides, now) -> PolicyDoc`: built-in deny-by-default plus kavach.policy.yaml overrides. Allow overrides must carry a reason; expired ones are dropped. Errors: InvalidPolicy, ExpiredOverride.
- `evaluatePolicy(endpoints, policy) -> RawFinding[]`: authn and authz required on every route, no wildcard CORS, TLS only, no unauthenticated state change, least-privilege scopes.

FEAT-003
- `fingerprintFinding(finding) -> string`: stable across line shifts (uses rule, endpoint and normalized context, not raw line number).
- `reconcileFindings(existing, current, scope, now) -> FindingDiff`: returns new, persisting and resolved sets limited to the scanned scope; never touches findings outside it.
- `transitionFinding(state, event, ctx) -> FindingState`: implements the table above. Errors: IllegalTransition, GuardFailed.

FEAT-004
- `buildTemplatePatch(finding, source) -> UnifiedDiff`: rule-keyed templates. Errors: NoTemplateForRule, PatchNotApplicable.
- `applyPatch(source, diff) -> SourceFile`: applies only against the matching base. Errors: PatchConflict, StaleBase.
- `transitionFix(state, event, ctx) -> FixState`: implements the table above.
- Local LLM drafting is P2 and out of v1; when added it will be an adapter with `buildTemplatePatch` as its fallback.

FEAT-005
- `inferShape(payload) -> PayloadShape`: keys, types, nesting, sizes; no values retained. Error: PayloadTooLarge.
- `schemaDiff(shape, schema) -> SchemaViolation[]`: strict fallback when no baseline is ready.
- `detectInjectionPatterns(shape, strings) -> PatternHit[]`: SQL, NoSQL, command and path-traversal patterns.
- `updateBaseline(baseline, shape, sizeBytes, entropyBits) -> PayloadBaseline`: Welford running statistics, O(1) per sample.
- `scoreAnomalyStat(baseline, shape, sizeBytes, entropyBits) -> StatScore`: z-scores plus unseen-key and type-change flags. Error: BaselineNotReady.
- `combineAnomalySignals(stat, model, patterns, thresholds) -> AnomalyVerdict`: merges statistical, optional isolation-forest score (nullable) and pattern hits. Works with `model = null`.
- `transitionBaseline(state, event, ctx) -> BaselineState`.

Differentiators
- `evaluateEgressLog(attempts, allowlist) -> EgressVerdict` (DIFF-001): fails on any non-loopback connection attempt.
- `checkBudgets(measured, budgets) -> BudgetReport` (DIFF-002): compares p95 scan latency, idle CPU and RSS to the hard limits.
- `computeDetectionMetrics(expected, actual) -> MetricsByCategory` (DIFF-003): per-OWASP-category precision and recall.

## Traceability
| Feature / differentiator | Entities | Functions |
|---|---|---|
| FEAT-001 | Project, Endpoint, Rule, Finding | extractEndpoints, evaluateStaticRules, detectSecrets, scoreSeverity, maskSensitive, fingerprintFinding |
| FEAT-002 | Policy, PolicyRule, Endpoint, Finding | mergePolicy, evaluatePolicy |
| FEAT-003 | Project, ScanRun, Finding | reconcileFindings, fingerprintFinding, transitionFinding |
| FEAT-004 | Finding, FixSuggestion | buildTemplatePatch, applyPatch, transitionFix, transitionFinding |
| FEAT-005 | Endpoint, TrafficSample, PayloadBaseline, Finding | inferShape, schemaDiff, detectInjectionPatterns, updateBaseline, scoreAnomalyStat, combineAnomalySignals, transitionBaseline, maskSensitive |
| DIFF-001 Zero-egress proof | none (runtime check) | evaluateEgressLog, maskSensitive |
| DIFF-002 Resource governor + benchmark | ScanRun (latency data) | checkBudgets |
| DIFF-003 Detection eval harness | Finding, Rule (labels compared to output) | computeDetectionMetrics |
