"""07e: the running app and openapi.yaml agree (operations, error codes, freshness)."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import yaml
from fastapi.testclient import TestClient
from kavach.app import create_app
from kavach.config import Settings
from kavach.control_token import HEADER
from openapi_spec_validator import validate

ROOT = Path(__file__).parents[3]
SPEC = json.loads((ROOT / "backend" / "openapi.json").read_text())
REGISTRY = json.loads((ROOT / "backend" / "errors.json").read_text())


def test_spec_is_valid_openapi_and_yaml_equals_json() -> None:
    validate(SPEC)
    assert yaml.safe_load((ROOT / "backend" / "openapi.yaml").read_text()) == SPEC


def test_every_spec_operation_is_served_by_the_app(tmp_path: Path) -> None:
    """Call each documented operation: none may fall through to the router's generic 404/405."""
    from uuid import uuid4

    cfg = Settings(
        db_path=str(tmp_path / "d" / "c.db"),
        project_root=str(tmp_path),
        log_level="error",
        integration_mode="mock",
    )
    app = create_app(cfg)
    with TestClient(app) as c:
        c.headers[HEADER] = c.app.state.token  # type: ignore[attr-defined]
        for path, item in SPEC["paths"].items():
            for method, op in item.items():
                if (
                    method not in {"get", "post", "put", "patch", "delete"}
                    or op["operationId"] == "streamWatchEvents"
                ):
                    continue
                url = re.sub(r"\{\w+\}", str(uuid4()), path)
                r = c.request(method.upper(), url, json={} if method in {"post", "put", "patch"} else None)
                code = (
                    r.json().get("error", {}).get("code")
                    if r.headers["content-type"].startswith("application/json")
                    else None
                )
                assert code not in {"NOT_FOUND", "METHOD_NOT_ALLOWED"}, (method, path, r.status_code, code)
        assert app.openapi()["paths"].keys() == SPEC["paths"].keys()


def test_spec_error_codes_equal_the_registry() -> None:
    assert set(SPEC["components"]["schemas"]["ErrorCode"]["enum"]) == set(REGISTRY)


def test_every_error_response_uses_the_envelope() -> None:
    for item in SPEC["paths"].values():
        for op in item.values():
            for code, resp in op["responses"].items():
                if int(code) >= 400:
                    assert "ErrorEnvelope" in json.dumps(resp)


def test_generated_spec_is_fresh() -> None:
    before = (ROOT / "backend" / "openapi.json").read_text()
    script = str(ROOT / "backend" / "scripts" / "gen_openapi.py")
    subprocess.run([sys.executable, script], check=True)  # noqa: S603 - fixed argv, our own script
    assert (ROOT / "backend" / "openapi.json").read_text() == before
