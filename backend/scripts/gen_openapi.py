"""Write backend/openapi.yaml and backend/openapi.json from the app. Needs no server and no database.

Run: python backend/scripts/gen_openapi.py
"""

import json
from pathlib import Path

import yaml
from kavach.app import create_app
from kavach.config import Settings
from kavach.openapi import build_openapi

ROOT = Path(__file__).resolve().parents[1]


def render() -> tuple[str, str]:
    app = create_app(Settings(db_path=":memory:", log_level="error"))
    spec = build_openapi(app)
    return yaml.safe_dump(spec, sort_keys=False, allow_unicode=True), json.dumps(spec, indent=2) + "\n"


if __name__ == "__main__":
    y, j = render()
    (ROOT / "openapi.yaml").write_text(y, encoding="utf-8")
    (ROOT / "openapi.json").write_text(j, encoding="utf-8")
    print("wrote openapi.yaml and openapi.json")
