"""Generate backend/kavach/errors_registry.py from backend/errors.json (source of truth).

Run: python backend/scripts/gen_errors.py
The generated module carries a Literal of every code, so a typo in `AppError("TYPO")` is a mypy error.
"""

import json
from pathlib import Path
from pprint import pformat

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "errors.json"
OUT = ROOT / "kavach" / "errors_registry.py"


def render() -> str:
    reg = json.loads(SRC.read_text(encoding="utf-8"))
    codes = ", ".join(f'"{c}"' for c in reg)
    body = pformat(reg, sort_dicts=False, width=100)
    return (
        '"""Generated from backend/errors.json by backend/scripts/gen_errors.py. Do not edit."""\n\n'
        "from typing import Any, Literal\n\n"
        f"ErrorCode = Literal[{codes}]\n\n"
        f"REGISTRY: dict[str, dict[str, Any]] = {body}\n"
    )


if __name__ == "__main__":
    OUT.write_text(render(), encoding="utf-8")
    print("wrote", OUT)
