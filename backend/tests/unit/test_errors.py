from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from kavach.app import create_app
from kavach.config import Settings
from kavach.errors import AppError
from kavach.errors_registry import REGISTRY
from pydantic import BaseModel


class Body(BaseModel):
    count: int


@pytest.fixture
def client(settings: Settings) -> Iterator[TestClient]:
    app: FastAPI = create_app(settings)

    @app.get("/t/app-error")
    def app_error() -> None:
        raise AppError("PROJECT_NOT_FOUND", details={"id": "x"})

    @app.get("/t/boom")
    def boom() -> None:
        raise RuntimeError("secret-internal-detail /home/dev/.ssh sql=SELECT")

    @app.post("/t/validate")
    def validate(body: Body) -> dict[str, int]:
        return {"count": body.count}

    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


def test_app_error_renders_registry_status_and_envelope(client: TestClient) -> None:
    r = client.get("/t/app-error", headers={"x-request-id": "rid-1"})
    assert r.status_code == 404
    err = r.json()["error"]
    assert (
        err["code"] == "PROJECT_NOT_FOUND" and err["request_id"] == "rid-1" and err["details"] == {"id": "x"}
    )
    assert r.headers["x-request-id"] == "rid-1"


def test_validation_error_is_422_and_never_echoes_the_input(client: TestClient) -> None:
    r = client.post("/t/validate", json={"count": "SECRET-TOKEN-abc123"})
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "VALIDATION_FAILED"
    assert "SECRET-TOKEN-abc123" not in r.text


def test_unknown_error_is_500_without_leaking_internals(client: TestClient) -> None:
    r = client.get("/t/boom")
    assert r.status_code == 500
    assert r.json()["error"]["code"] == "INTERNAL"
    for leak in ("secret-internal-detail", ".ssh", "SELECT", "Traceback", "RuntimeError"):
        assert leak not in r.text


def test_unknown_route_and_wrong_method(client: TestClient) -> None:
    assert client.get("/nope").json()["error"]["code"] == "NOT_FOUND"
    assert client.get("/t/validate").status_code == 405
    assert client.get("/t/validate").json()["error"]["code"] == "METHOD_NOT_ALLOWED"


def test_every_registered_code_has_a_valid_status_and_message() -> None:
    assert REGISTRY
    for code, entry in REGISTRY.items():
        assert code.isupper() and 400 <= entry["status"] < 600 and entry["message"], code


def test_generated_registry_matches_errors_json() -> None:
    src = json.loads((Path(__file__).parents[2] / "errors.json").read_text())
    assert REGISTRY == src


def test_no_auth_codes_while_auth_is_off() -> None:
    assert "UNAUTHENTICATED" not in REGISTRY and "FORBIDDEN" not in REGISTRY
