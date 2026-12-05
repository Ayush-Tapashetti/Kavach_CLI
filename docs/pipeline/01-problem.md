# 01 Problem & Guardrails

Working name: **Kavach** (placeholder, rename freely).

## Problem
A developer building TypeScript (Express) or Python (FastAPI) microservices needs API security feedback while code is being written, because security testing happens after deployment and bakes vulnerabilities into the architecture, so Kavach watches the local repo and local API traffic, flags OWASP API Top 10 and zero-trust violations instantly, and produces ready-to-apply inline fixes without any code leaving the machine.

## Core journey
1. Developer runs `kavach watch` in the repo (and optionally `kavach proxy` in front of the local API) to start the local daemon.
2. On every file save or local request, Kavach flags insecure endpoints, auth gaps and anomalous payloads in the terminal with severity, rule id and file:line.
3. Developer runs `kavach fix` (or accepts a suggestion) to apply a generated patch, and the finding clears on the next scan.

## Personas & deployment
- p1: Student/junior full-stack developer, intermediate skill, building microservices and wiring third-party APIs, wants security feedback in the middle of coding, not at the end.
- p2: Hackathon or team lead, intermediate to advanced, reviewing a teammate's service before merge, wants a quick local pass with a report.
- Deployment: cli (local daemon, no hosted component)

## Deterministic vs model
| Capability | Owner (code / model) | Fallback if model fails |
|---|---|---|
| Route and endpoint extraction (TS and Python AST) | code | none needed |
| OWASP API Top 10 rule matching (BOLA hints, broken auth, mass assignment, excessive exposure, misconfig) | code | none needed |
| Zero-trust policy checks (deny-by-default, authn and authz on every route, no wildcard CORS, TLS only) | code | none needed |
| Secret and token detection (regex plus entropy) | code | none needed |
| Severity scoring and de-duplication | code | none needed |
| PII/secret masking in logs, traces and reports | code | none needed |
| Anomalous payload detection (shape, type, size, entropy vs learned baseline) | model (tiny local ML: running statistics plus a small numpy isolation forest) | strict schema diff against OpenAPI or inferred schema |
| Fix suggestions and plain-language explanations | code (templates and static rule text) | not needed |

## Hard limits
- [hard] No source code, payload, trace or telemetry leaves the machine at runtime. No cloud LLM, ever. Model weights are fetched once through an explicit opt-in install step.
- [hard] Idle footprint under 2% CPU and under 150 MB RAM.
- [hard] Incremental scan of a changed file returns findings in under 300 ms on a typical laptop (p95).
- [hard] No LLM in v1: target machines may have only 4 GB RAM. All fixes come from deterministic templates. Local LLM fix drafting is deferred to P2.
- [hard] Peak RSS under 300 MB during scans and baseline training, so the tool coexists with an IDE and the dev server.
- [hard] v1 analyses TypeScript (Express) and Python (FastAPI) only.
- [soft] Install in one command (pip or npm) with no Docker required.
- [soft] False-positive rate low enough that developers keep it running (rules carry a confidence level and can be suppressed inline).

## Signals
| Signal | Value | Why |
|---|---|---|
| heavy_interactivity | false | Terminal output and diffs, no canvas or board |
| realtime_required | true | File-watch and live traffic findings stream as they happen |
| offline_first | true | Must run fully local with no network |
| visual_polish | standard | CLI clarity matters more than visual flair |
| multi_user | false | One developer's machine, one local store |
| needs_identity | false | No accounts, no roles |
| seo_required | false | Developer tool, nothing to rank on search |
| containers_allowed | true | Allowed for demo target apps and CI, but the tool itself runs natively |

## Assumptions
- A small local web UI for browsing findings is a possible stretch, not part of v1.
- Implementation is Python 3.12 (decided in Step 4).
- Local LLM fix drafting is deferred to P2 because of 4 GB RAM target machines.
- "Real time" means on file save and on each proxied request, not per keystroke.
- Proprietary code is analysed in memory and only masked summaries are persisted locally.
