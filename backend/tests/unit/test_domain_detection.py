"""FEAT-001 / FEAT-002 acceptance: seeded vulnerabilities are found, hardened apps are clean."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from helpers import default_policy, expected_labels, load_fixture, py, scan_source, ts
from kavach.domain.extract import extract_endpoints
from kavach.domain.policy import merge_policy, parse_policy_yaml
from kavach.errors import AppError


@pytest.mark.parametrize("name", ["express_vulnerable", "fastapi_vulnerable"])
def test_every_seeded_vulnerability_is_reported_with_the_right_rule_and_line(name: str) -> None:
    src = load_fixture(name)
    got = {(f.rule_key, f.line_start) for f in scan_source(src)}
    expected = expected_labels(src)
    assert len(expected) >= 10
    assert got == expected, {"missing": sorted(expected - got), "extra": sorted(got - expected)}


@pytest.mark.parametrize("name", ["express_hardened", "fastapi_hardened"])
def test_hardened_apps_report_nothing(name: str) -> None:
    assert scan_source(load_fixture(name)) == []


def test_evidence_never_contains_a_secret_value() -> None:
    src = load_fixture("express_vulnerable")
    blob = " ".join(f.evidence or "" for f in scan_source(src))
    assert "sk_live_abcdefghijklmnop1234" not in blob and "prod-db-password" not in blob


def test_findings_are_deterministic() -> None:
    src = load_fixture("fastapi_vulnerable")
    assert scan_source(src) == scan_source(src)


def test_unauthenticated_write_is_critical_and_reads_are_high() -> None:
    f = scan_source(
        ts(
            "const app = express();\napp.post('/x', (req, res) => res.end());\napp.get('/y', (req, res) => res.end());"
        )
    )
    sev = {x.endpoint_key: x.severity.value for x in f if x.rule_key == "KV-ZT-AUTHN"}
    assert sev == {"POST /x": "critical", "GET /y": "high"}


def test_probes_and_login_routes_are_not_flagged_by_default() -> None:
    f = scan_source(
        ts(
            "const app = express();\napp.get('/health', (q, r) => r.end());\napp.get('/api/login', (q, r) => r.end());"
        )
    )
    assert [x for x in f if x.rule_key == "KV-ZT-AUTHN"] == []


def test_policy_allow_rule_with_reason_clears_the_finding() -> None:
    src = ts("const app = express();\napp.post('/webhook', (req, res) => res.end());")
    assert any(f.rule_key == "KV-ZT-AUTHN" for f in scan_source(src))
    override = parse_policy_yaml(
        "version: 1\nrules:\n  - name: webhook-public\n    requirement: authn\n    effect: allow\n"
        "    match_path: /webhook\n    reason: signed by the provider, verified upstream\n"
    )
    policy = merge_policy(default_policy(), override, datetime(2026, 6, 1, tzinfo=UTC))
    assert not any(f.rule_key == "KV-ZT-AUTHN" for f in scan_source(src, policy))


def test_expired_allow_rule_is_dropped_so_the_finding_returns() -> None:
    src = ts("const app = express();\napp.post('/webhook', (req, res) => res.end());")
    override = parse_policy_yaml(
        "version: 1\nrules:\n  - name: temp\n    requirement: authn\n    effect: allow\n    match_path: /webhook\n"
        "    reason: temporary exemption\n    expires: 2026-02-01\n"
    )
    policy = merge_policy(default_policy(), override, datetime(2026, 6, 1, tzinfo=UTC))
    assert any(f.rule_key == "KV-ZT-AUTHN" for f in scan_source(src, policy))


@pytest.mark.parametrize(
    ("yaml_text", "fragment"),
    [
        ("version: 2\nrules: []", "version"),
        (
            "version: 1\nrules:\n  - name: a\n    requirement: authn\n    effect: allow\n    match_path: /x\n",
            "reason",
        ),
        (
            "version: 1\nrules:\n  - name: a\n    requirement: authn\n    effect: deny\n    match_path: /x\n",
            "deny",
        ),
        (
            "version: 1\nrules:\n  - name: a\n    requirement: nope\n    effect: require\n    match_path: /x\n",
            "requirement",
        ),
        ("not: [valid", "YAML"),
    ],
)
def test_invalid_policies_are_rejected_with_issues(yaml_text: str, fragment: str) -> None:
    with pytest.raises(AppError) as exc:
        parse_policy_yaml(yaml_text)
    assert exc.value.code == "INVALID_POLICY" and fragment in str(exc.value.details)


def test_express_router_prefix_and_inherited_auth() -> None:
    src = ts(
        "const app = express(); const router = express.Router();\napp.use('/api', requireAuth, router);\n"
        "router.get('/users/:id', (req, res) => res.end());\n"
    )
    (e,) = extract_endpoints(src)
    assert e.key == "GET /api/users/{id}" and e.has_authn and not e.mount_unresolved


def test_router_mounted_elsewhere_is_marked_unresolved_and_flagged_low_confidence() -> None:
    src = ts(
        "const router = express.Router();\nrouter.post('/items', (req, res) => res.end());\nexport default router;\n"
    )
    (e,) = extract_endpoints(src)
    assert e.mount_unresolved
    (f,) = [x for x in scan_source(src) if x.rule_key == "KV-ZT-AUTHN"]
    assert f.confidence < 0.5


def test_http_clients_are_not_mistaken_for_routes() -> None:
    assert extract_endpoints(ts("axios.post('/login', data);\ncache.get('/x', fallback);")) == []


def test_express_route_chain() -> None:
    src = ts("const app = express();\napp.route('/a').get(h1).post(requireAuth, h2);\n")
    assert sorted((e.method, e.has_authn) for e in extract_endpoints(src)) == [("GET", False), ("POST", True)]


def test_fastapi_prefix_dependencies_and_models() -> None:
    src = py(
        "from fastapi import APIRouter, Depends, FastAPI\nfrom pydantic import BaseModel\napp = FastAPI()\n"
        "router = APIRouter(prefix='/items', dependencies=[Depends(get_current_user)])\n"
        "class In(BaseModel):\n    name: str\n@router.post('/')\ndef make(body: In, db=Depends(get_db)): ...\n"
        "app.include_router(router, prefix='/v2')\n"
    )
    (e,) = extract_endpoints(src)
    assert e.key == "POST /v2/items" and e.has_authn and e.body_params == ("body",)
    assert e.request_schema == {"fields": {"name": "str"}, "model": "In"}


def test_database_session_dependency_is_not_mistaken_for_authentication() -> None:
    src = py("app = FastAPI()\n@app.get('/x')\ndef f(session=Depends(get_session)): ...\n")
    (e,) = extract_endpoints(src)
    assert not e.has_authn


def test_comments_do_not_change_results() -> None:
    plain = ts("const app = express();\napp.post('/x', (req, res) => res.end());\n")
    noisy = ts("const app = express();\napp.post('/x', (req, res) => res.end()); // auth rate limit role\n")
    assert {f.rule_key for f in scan_source(plain)} == {f.rule_key for f in scan_source(noisy)}
