"""5D-handlers: every endpoint has a success, a validation failure (422 envelope) and a domain error."""

from __future__ import annotations

import shutil
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from helpers import FIXTURES
from kavach.app import create_app
from kavach.config import Settings
from kavach.control_token import HEADER


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    root = tmp_path / "proj"
    shutil.copytree(FIXTURES / "express_vulnerable", root / "api")
    cfg = Settings(
        db_path=str(tmp_path / "data" / "k.db"),
        project_root=str(root),
        log_level="error",
        integration_mode="mock",
    )
    with TestClient(create_app(cfg)) as c:
        c.headers[HEADER] = c.app.state.token  # type: ignore[attr-defined]
        yield c


def _err(r: Any, status: int, code: str) -> None:
    assert r.status_code == status, r.text
    body = r.json()["error"]
    assert (
        body["code"] == code
        and body["request_id"]
        and set(body) == {"code", "message", "details", "request_id"}
    )


def _scan(c: TestClient) -> dict[str, Any]:
    r = c.post("/v1/scan", json={})
    assert r.status_code == 200, r.text
    return r.json()  # type: ignore[no-any-return]


# ------------------------------------------------------------------ token (zero-trust on ourselves)
def test_every_v1_route_needs_the_local_token_but_probes_do_not(client: TestClient) -> None:
    anon = TestClient(client.app)
    for method, path in [
        ("get", "/v1/status"),
        ("post", "/v1/scan"),
        ("get", "/v1/findings"),
        ("get", "/v1/policy"),
    ]:
        _err(getattr(anon, method)(path), 401, "LOCAL_TOKEN_INVALID")
    _err(anon.get("/v1/status", headers={HEADER: "wrong"}), 401, "LOCAL_TOKEN_INVALID")
    assert anon.get("/health").status_code == 200 and anon.get("/ready").status_code == 200


def test_token_file_is_private_and_stable(client: TestClient, tmp_path: Path) -> None:
    path = tmp_path / "data" / "token"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600 and path.read_text().strip() == client.headers[HEADER]
    from kavach.control_token import load_or_create_token

    assert load_or_create_token(str(tmp_path / "data" / "k.db")) == client.headers[HEADER]


# ------------------------------------------------------------------ status / scan / findings
def test_status(client: TestClient) -> None:
    r = client.get("/v1/status")
    assert r.status_code == 200 and r.json() == {"mode": "live", "db": True, "version": "0.1.0"}


def test_scan_success_and_validation(client: TestClient) -> None:
    body = _scan(client)
    assert body["run"]["status"] == "completed" and body["open_total"] >= 15
    _err(client.post("/v1/scan", json={"unknown": 1}), 422, "VALIDATION_FAILED")
    _err(client.post("/v1/scan", json={"project_root": "/nonexistent/zzz"}), 404, "PROJECT_NOT_FOUND")


def test_validation_errors_never_echo_input(client: TestClient) -> None:
    r = client.post("/v1/scan", json={"paths": "sk_live_abcdefghijklmnop1234"})
    assert r.status_code == 422 and "sk_live" not in r.text


def test_findings_list_get_suppress(client: TestClient) -> None:
    _scan(client)
    page = client.get("/v1/findings", params={"limit": 3}).json()
    assert len(page["items"]) == 3 and page["next_cursor"]
    fid = page["items"][0]["id"]
    assert client.get(f"/v1/findings/{fid}").json()["id"] == fid
    _err(client.get("/v1/findings", params={"limit": 0}), 422, "VALIDATION_FAILED")
    _err(client.get("/v1/findings", params={"cursor": "junk"}), 422, "VALIDATION_FAILED")
    _err(client.get("/v1/findings/not-a-uuid"), 422, "VALIDATION_FAILED")
    _err(client.get(f"/v1/findings/{uuid4()}"), 404, "FINDING_NOT_FOUND")
    ok = client.post(f"/v1/findings/{fid}/suppress", json={"reason": "accepted risk"})
    assert ok.status_code == 200 and ok.json()["status"] == "suppressed"
    _err(client.post(f"/v1/findings/{fid}/suppress", json={"reason": "again"}), 409, "ILLEGAL_TRANSITION")
    _err(client.post(f"/v1/findings/{fid}/suppress", json={"reason": "x"}), 422, "VALIDATION_FAILED")


def test_default_confidence_hides_low_confidence_findings(client: TestClient) -> None:
    _scan(client)
    default = client.get("/v1/findings", params={"limit": 100}).json()["items"]
    everything = client.get("/v1/findings", params={"limit": 100, "min_confidence": 0}).json()["items"]
    assert all(f["confidence"] >= 0.5 for f in default) and len(everything) >= len(default)


def test_fix_get_and_apply(client: TestClient, tmp_path: Path) -> None:
    _scan(client)
    items = client.get("/v1/findings", params={"limit": 100}).json()["items"]
    fixable = next(f for f in items if f["fixable"])
    unfixable = next(f for f in items if not f["fixable"])
    fix = client.get(f"/v1/findings/{fixable['id']}/fix")
    assert fix.status_code == 200 and fix.json()["status"] == "proposed" and fix.json()["diff_text"]
    _err(client.get(f"/v1/findings/{unfixable['id']}/fix"), 422, "NO_TEMPLATE_FOR_RULE")
    _err(client.get(f"/v1/findings/{uuid4()}/fix"), 404, "FINDING_NOT_FOUND")
    applied = client.post(f"/v1/findings/{fixable['id']}/fix/apply")
    assert applied.status_code == 200 and applied.json()["fix"]["status"] == "applied"
    after = client.get(f"/v1/findings/{fixable['id']}").json()
    assert after["status"] in {"resolved", "fix_applied"}
    _err(client.post(f"/v1/findings/{uuid4()}/fix/apply"), 404, "FINDING_NOT_FOUND")


# ------------------------------------------------------------------ endpoints / policy
def test_endpoints(client: TestClient) -> None:
    _scan(client)
    page = client.get("/v1/endpoints", params={"limit": 2}).json()
    assert len(page["items"]) == 2 and page["next_cursor"]
    _err(client.get("/v1/endpoints", params={"limit": 101}), 422, "VALIDATION_FAILED")
    _err(client.get("/v1/endpoints", params={"cursor": "!"}), 422, "VALIDATION_FAILED")


def test_policy_get_put_validate(client: TestClient) -> None:
    got = client.get("/v1/policy").json()
    assert got["source"] == "default" and got["rules"]
    good = "version: 1\nrules:\n  - name: hook\n    requirement: authn\n    effect: allow\n    match_path: /hook\n    reason: signed upstream\n"
    assert client.post("/v1/policy/validate", json={"yaml": good}).json() == {"valid": True, "issues": []}
    bad = client.post("/v1/policy/validate", json={"yaml": "version: 3"}).json()
    assert bad["valid"] is False and bad["issues"]
    put = client.put("/v1/policy", json={"yaml": good})
    assert put.status_code == 200 and put.json()["source"] == "file"
    _err(client.put("/v1/policy", json={"yaml": "version: 3"}), 422, "INVALID_POLICY")
    _err(client.put("/v1/policy", json={}), 422, "VALIDATION_FAILED")


# ------------------------------------------------------------------ watch / proxy / baselines
def test_watch_lifecycle(client: TestClient) -> None:
    _err(client.post("/v1/watch/stop"), 409, "WATCH_NOT_RUNNING")
    _err(client.post("/v1/watch/start", json={"project_root": "/nonexistent/zzz"}), 404, "PROJECT_NOT_FOUND")
    _err(client.post("/v1/watch/start", json={"bogus": 1}), 422, "VALIDATION_FAILED")
    started = client.post("/v1/watch/start", json={})
    assert started.status_code == 200 and started.json()["running"] is True
    _err(client.post("/v1/watch/start", json={}), 409, "WATCH_ALREADY_RUNNING")
    assert client.post("/v1/watch/stop").json()["running"] is False


def test_watch_events_is_an_sse_stream() -> None:
    from kavach.routers.watch import stream_watch_events
    from kavach.schemas.watch import WatchEvent

    class FakeWatch:
        def events(self) -> Any:
            async def gen() -> Any:
                yield WatchEvent(type="heartbeat", data={})

            return gen()

    class FakeSvc:
        watch = FakeWatch()

    import asyncio

    resp = stream_watch_events(svc=FakeSvc())  # type: ignore[arg-type]
    assert resp.media_type == "text/event-stream"

    async def first() -> str:
        return str(await anext(resp.body_iterator))  # type: ignore[attr-defined]

    assert asyncio.run(first()) == "event: heartbeat\ndata: {}\n\n"


def test_proxy_lifecycle_and_baseline(client: TestClient) -> None:
    _err(client.post("/v1/proxy/stop"), 409, "PROXY_NOT_RUNNING")
    _err(client.post("/v1/proxy/start", json={"listen_port": 70000}), 422, "VALIDATION_FAILED")
    _err(client.post("/v1/proxy/start", json={"upstream_url": "ftp://x"}), 422, "VALIDATION_FAILED")
    started = client.post("/v1/proxy/start", json={"listen_port": 9999})
    assert started.status_code == 200 and started.json()["running"] is True
    _err(client.post("/v1/proxy/start", json={}), 409, "PROXY_ALREADY_RUNNING")
    assert client.post("/v1/proxy/stop").json()["running"] is False
    _err(client.get(f"/v1/baselines/{uuid4()}"), 404, "ENDPOINT_NOT_FOUND")
    _err(client.get("/v1/baselines/xyz"), 422, "VALIDATION_FAILED")
    _scan(client)
    ep = client.get("/v1/endpoints").json()["items"][0]["id"]
    _err(client.get(f"/v1/baselines/{ep}"), 404, "BASELINE_NOT_FOUND")


def test_unknown_route_and_method_use_the_envelope(client: TestClient) -> None:
    _err(client.get("/v1/nope"), 404, "NOT_FOUND")
    _err(client.delete("/v1/status"), 405, "METHOD_NOT_ALLOWED")


# ------------------------------------------------------------------ regressions found by Schemathesis (Step 7)
def test_binary_or_malformed_bodies_are_422_not_500(client: TestClient) -> None:
    for path in ("/v1/scan", "/v1/policy/validate", "/v1/watch/start", "/v1/proxy/start"):
        r = client.post(path, content=b"\x00\x00\xff\xfe", headers={"content-type": "application/json"})
        _err(r, 422, "VALIDATION_FAILED")
    _err(
        client.post("/v1/scan", content=b"{not json", headers={"content-type": "application/json"}),
        422,
        "VALIDATION_FAILED",
    )


def test_empty_cursor_means_first_page(client: TestClient) -> None:
    assert client.get("/v1/findings", params={"cursor": ""}).status_code == 200
    assert client.get("/v1/endpoints", params={"cursor": ""}).status_code == 200


def test_overlong_and_nul_paths_are_clean_errors(client: TestClient) -> None:
    _err(client.post("/v1/scan", json={"paths": ["a" * 5000]}), 422, "VALIDATION_FAILED")
    _err(client.post("/v1/scan", json={"project_root": "0" * 3000}), 404, "PROJECT_NOT_FOUND")
    _err(client.post("/v1/scan", json={"project_root": "a\u0000b"}), 404, "PROJECT_NOT_FOUND")


def test_request_bodies_are_strict_not_coerced(client: TestClient) -> None:
    _err(client.post("/v1/scan", json={"full": 0}), 422, "VALIDATION_FAILED")
    _err(client.post("/v1/proxy/start", json={"listen_port": "9999"}), 422, "VALIDATION_FAILED")


def test_405_lists_every_supported_method_in_allow(client: TestClient) -> None:
    r = client.request("OPTIONS", "/v1/policy")
    assert r.status_code == 405 and r.headers["allow"] == "GET, PUT"
