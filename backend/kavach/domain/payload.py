"""Payload structure analysis (`inferShape`, `schemaDiff`, `detectInjectionPatterns`). Pure.

Shapes hold keys, types and sizes only, never raw values, so nothing sensitive is ever stored.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from kavach.errors import AppError

MAX_KEYS = 500
MAX_DEPTH = 4


@dataclass(frozen=True)
class PayloadShape:
    keys: dict[str, str]  # path -> type ('str', 'int', 'float', 'bool', 'null', 'list', 'object')
    n_keys: int
    depth: int
    max_str_len: int


@dataclass(frozen=True)
class SchemaViolation:
    kind: str  # 'unexpected_key' | 'type_mismatch'
    key: str
    detail: str


@dataclass(frozen=True)
class PatternHit:
    kind: str  # 'sqli' | 'nosql' | 'command' | 'path_traversal' | 'xss'
    key: str


def _type_name(v: Any) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "bool"
    if isinstance(v, int):
        return "int"
    if isinstance(v, float):
        return "float"
    if isinstance(v, str):
        return "str"
    if isinstance(v, list | tuple):
        return "list"
    return "object"


def infer_shape(payload: Any) -> PayloadShape:
    keys: dict[str, str] = {}
    state = {"depth": 0, "max_str": 0}

    def walk(value: Any, path: str, depth: int) -> None:
        state["depth"] = max(state["depth"], depth)
        if isinstance(value, str):
            state["max_str"] = max(state["max_str"], len(value))
        if depth >= MAX_DEPTH:
            return
        if isinstance(value, dict):
            for k, v in value.items():
                p = f"{path}.{k}" if path else str(k)
                if len(keys) >= MAX_KEYS:
                    raise AppError("PAYLOAD_TOO_LARGE")
                keys[p] = _type_name(v)
                walk(v, p, depth + 1)
        elif isinstance(value, list | tuple):
            for item in value[:20]:
                if isinstance(item, dict):
                    walk(item, f"{path}[]", depth + 1)
                elif isinstance(item, str):
                    state["max_str"] = max(state["max_str"], len(item))

    walk(payload, "", 0)
    return PayloadShape(keys=keys, n_keys=len(keys), depth=state["depth"], max_str_len=state["max_str"])


def collect_strings(payload: Any, limit: int = 200) -> list[tuple[str, str]]:
    """Transient (key, value) pairs for injection scanning. Never stored."""
    out: list[tuple[str, str]] = []

    def walk(value: Any, path: str, depth: int) -> None:
        if len(out) >= limit or depth > MAX_DEPTH:
            return
        if isinstance(value, str):
            out.append((path or "$", value[:2000]))
        elif isinstance(value, dict):
            for k, v in value.items():
                walk(v, f"{path}.{k}" if path else str(k), depth + 1)
        elif isinstance(value, list | tuple):
            for item in value[:20]:
                walk(item, f"{path}[]", depth + 1)

    walk(payload, "", 0)
    return out


_ANN_TYPES = {
    "int": {"int"},
    "float": {"float", "int"},
    "str": {"str"},
    "bool": {"bool"},
    "bytes": {"str"},
    "list": {"list"},
    "List": {"list"},
    "set": {"list"},
    "dict": {"object"},
    "Dict": {"object"},
}


def schema_diff(shape: PayloadShape, schema: dict[str, Any]) -> list[SchemaViolation]:
    """Strict fallback used when no baseline is ready: compare a request with the declared model."""
    fields = schema.get("fields")
    if not isinstance(fields, dict):
        return []  # free-form body: nothing declared to compare with
    out: list[SchemaViolation] = []
    for key, typ in shape.keys.items():
        if "." in key or "[]" in key:
            continue
        if key not in fields:
            out.append(SchemaViolation("unexpected_key", key, "field is not declared in the request model"))
            continue
        base = re.sub(r"[\[\s|].*", "", str(fields[key]))
        allowed = _ANN_TYPES.get(base)
        if allowed and typ not in allowed and typ != "null":
            out.append(SchemaViolation("type_mismatch", key, f"expected {base}, got {typ}"))
    return out


_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "sqli",
        re.compile(
            r"""(?i)['"]\s*(?:or|and)\s+['"\d]\w*['"]?\s*=\s*['"\d]|\bunion\b[\s\S]{0,20}\bselect\b|;\s*(?:drop|delete|insert|update|alter)\s+|'\s*(?:--|#)"""
        ),
    ),
    ("command", re.compile(r"""(?i)[;&|`]\s*(?:cat|ls|rm|curl|wget|nc|bash|sh|powershell)\b|\$\(|`[^`]+`""")),
    ("path_traversal", re.compile(r"""\.\./|\.\.\\|/etc/passwd""")),
    ("xss", re.compile(r"""(?i)<\s*script|javascript:|\bonerror\s*=""")),
)


def detect_injection_patterns(keys: Sequence[str], strings: Sequence[tuple[str, str]]) -> list[PatternHit]:
    hits: list[PatternHit] = []
    seen: set[tuple[str, str]] = set()
    for k in keys:
        leaf = k.rsplit(".", 1)[-1]
        if leaf.startswith("$") and ("nosql", k) not in seen:
            seen.add(("nosql", k))
            hits.append(PatternHit("nosql", k))
    for key, value in strings:
        for kind, pat in _PATTERNS:
            if pat.search(value) and (kind, key) not in seen:
                seen.add((kind, key))
                hits.append(PatternHit(kind, key))
    return hits
