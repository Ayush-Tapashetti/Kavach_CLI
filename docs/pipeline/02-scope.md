# 02 Scope

## P0 (max 5 product features)
| ID | Feature | Persona | Acceptance check | Interactivity |
|---|---|---|---|---|
| FEAT-001 | Static OWASP API analyzer (TS Express, Python FastAPI) | p1 | Fixture app with 10 seeded vulns: each reported with correct rule id and line; hardened version reports zero | low |
| FEAT-002 | Zero-trust policy engine (deny-by-default, YAML overrides) | p2 | Unauthenticated POST route flagged; a justified allow rule in kavach.policy.yaml clears it on next scan | low |
| FEAT-003 | Live watch daemon with incremental scans | p1 | Insecure route saved -> finding within 300 ms p95; fix saved -> cleared within 300 ms; idle CPU under 2% | low |
| FEAT-004 | Inline fix suggestions (deterministic templates) | p1 | Each templated patch clears its finding on rescan without new ones, fully offline | low |
| FEAT-005 | Local proxy with payload anomaly detection (self-learning baseline) | p1 | After 50 normal requests, an unexpected field, wrong type or injection-style string is flagged; 20 more normal requests raise no flags | low |

Auth and JWT/API-key checks are rules inside FEAT-001, not a separate feature.

## P1 (deferred)
- SARIF and JSON report export for CI and editors
- Pre-commit hook and `kavach ci` mode with exit codes
- Outbound third-party API call inspector (TLS verify, keys in URLs, over-sharing)
- Local web dashboard for browsing findings and diffs
- Editor integration through an LSP wrapper around the daemon
- Inline suppression comments with expiry
- OpenAPI spec import to tighten the schema-diff fallback

## Infrastructure (conditional)
- FEAT-AUTH: cut because the tool is single-user and local, no identity needed
- FEAT-SEO: cut because a developer CLI is not meant to be found through search

## P2 (future)
- Local LLM fix drafting for novel cases (deferred: 4 GB RAM target machines)

## Differentiators
| ID | Name | Why it matters here | How it is demonstrated |
|---|---|---|---|
| DIFF-001 | Zero-egress proof | The privacy limit becomes verifiable, not just claimed | `kavach verify-privacy` runs a scan under a network-deny sandbox and fails on any outbound attempt; also a CI test |
| DIFF-002 | Resource governor + benchmark | Hard limits on idle footprint and scan latency must hold on a dev laptop | `kavach bench` reports p95 latency, idle CPU and RSS against budgets and fails if exceeded |
| DIFF-003 | Detection eval harness | Pattern recognition claims need measured precision and recall | `kavach eval` runs a corpus of vulnerable TS and Python apps and prints per-OWASP-category precision and recall |

The self-learning payload baseline is the mechanism inside FEAT-005 rather than a separate differentiator.

## Cut list
- FEAT-AUTH: no identity needed (single-user local tool)
- FEAT-SEO: not meant to be found through search
- Cloud sync / team dashboard: violates the no-data-leaves-the-machine limit
- Active exploitation / fuzzing: out of scope; Kavach is a defensive, passive analyzer
- Languages beyond TypeScript and Python: v1 is Express and FastAPI only
- Cloud LLM assistance: hard privacy limit
- Local LLM in v1: P2, 4 GB RAM target machines

## Traceability
| Feature | Entities | Routes (local daemon control API, provisional) |
|---|---|---|
| FEAT-001 | Project, Endpoint, Rule, Finding | POST /scan, GET /findings, GET /endpoints |
| FEAT-002 | Policy, PolicyRule, Endpoint, Finding | GET /policy, PUT /policy, POST /policy/validate |
| FEAT-003 | Project, ScanRun, Finding | POST /watch/start, POST /watch/stop, GET /watch/events |
| FEAT-004 | Finding, FixSuggestion | GET /findings/:finding_id/fix, POST /findings/:finding_id/fix/apply |
| FEAT-005 | Endpoint, TrafficSample, PayloadBaseline, Finding | POST /proxy/start, POST /proxy/stop, GET /baselines/:endpoint_id |

Routes are the localhost control API the CLI talks to; Step 4 decides the transport (HTTP on loopback vs unix socket).
