"""Template-based fixes (`buildTemplatePatch`, `applyPatch`, `transitionFix`). Pure.

Every fix is a small, deterministic line edit rendered as a unified diff. No model is involved.
"""

from __future__ import annotations

import difflib
import hashlib
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from kavach.domain.enums import FixStatus, Language
from kavach.domain.rules.catalog import BY_KEY
from kavach.domain.values import SourceFile
from kavach.errors import AppError
from kavach.snippets import (
    PY_API_SECRET_EXPR,
    PY_CORS_ORIGINS,
    PY_JWT_SECRET_EXPR,
    TS_API_SECRET_EXPR,
    TS_CORS_CALL,
    TS_CORS_ORIGIN_PROP,
    TS_JWT_SECRET_EXPR,
    TS_JWT_VERIFY_REPLACEMENT,
    py_env,
    ts_env,
)


@dataclass(frozen=True)
class FixTarget:
    rule_key: str
    file_path: str
    line_start: int
    endpoint_key: str | None = None


@dataclass(frozen=True)
class Patch:
    diff_text: str
    explanation: str
    base_file_hash: str


def file_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


_Edit = Callable[[list[str], int, Language], tuple[list[str], str] | None]


def _sub_line(
    lines: list[str], i: int, pattern: str, repl: str | Callable[[re.Match[str]], str]
) -> list[str] | None:
    new, n = re.subn(pattern, repl, lines[i], count=1)
    if n == 0:
        return None
    out = list(lines)
    out[i] = new
    return out


def _ensure_import_os(lines: list[str]) -> list[str]:
    if any(re.match(r"\s*import os\b", ln) for ln in lines):
        return lines
    at = 0
    for idx, ln in enumerate(lines[:30]):
        if ln.startswith(("import ", "from ")):
            at = idx
            break
    return [*lines[:at], "import os", *lines[at:]]


def _env_name(name: str) -> str:
    return (
        re.sub(r"[^A-Za-z0-9]+", "_", re.sub(r"([a-z])([A-Z])", r"\1_\2", name)).strip("_").upper()
        or "SECRET"
    )


def _jwt_verify(lines: list[str], i: int, lang: Language) -> tuple[list[str], str] | None:
    why = "Verify the token signature and pin the algorithm. Set JWT_SECRET in the environment."
    for pat, rep in (
        (
            r"""algorithms(\s*[:=]\s*)\[[^\]]*\]""",
            r"algorithms\1" + ("['HS256']" if lang is Language.TYPESCRIPT else '["HS256"]'),
        ),
        (r"ignoreExpiration\s*:\s*true", "ignoreExpiration: false"),
        (r"""(['"]verify_(?:signature|exp)['"]\s*:\s*)False""", r"\1True"),
        (r"(jwt\.decode\([^)]*?)verify\s*=\s*False", r"\1verify=True"),
    ):
        if "none" in pat and not re.search(r"""['"]none['"]""", lines[i], re.IGNORECASE):
            continue
        out = _sub_line(lines, i, pat, rep)
        if out:
            return out, why
    if lang is Language.TYPESCRIPT:
        out = _sub_line(lines, i, r"\bjwt\.decode\(\s*([^,)]+?)\s*\)", TS_JWT_VERIFY_REPLACEMENT)
        if out:
            return out, why
    return None


def _jwt_secret(lines: list[str], i: int, lang: Language) -> tuple[list[str], str] | None:
    expr = TS_JWT_SECRET_EXPR if lang is Language.TYPESCRIPT else PY_JWT_SECRET_EXPR
    pat = r"""(jwt\.(?:sign|verify|encode|decode)\(\s*[^,()]+,\s*)['"][^'"]{3,}['"]"""
    out = _sub_line(lines, i, pat, lambda m: m.group(1) + expr)
    if out is None:
        return None
    return (
        _ensure_import_os(out) if lang is Language.PYTHON else out
    ), "Read the JWT secret from the JWT_SECRET environment variable."


def _secret(lines: list[str], i: int, lang: Language) -> tuple[list[str], str] | None:
    ts = lang is Language.TYPESCRIPT
    m = re.search(r"""([A-Za-z_][\w.\-]*)\s*[:=]\s*(['"])[^'"\n]{6,}\2""", lines[i])
    if m:
        env = _env_name(m.group(1))
        expr = ts_env(env) if ts else py_env(env)
        out = _sub_line(lines, i, r"""(['"])[^'"\n]{6,}\1""", expr)
    else:
        expr = TS_API_SECRET_EXPR if ts else PY_API_SECRET_EXPR
        out = _sub_line(lines, i, r"""(['"])[^'"\n]{8,}\1""", expr)
        env = "API_SECRET"
    if out is None:
        return None
    return (
        out if ts else _ensure_import_os(out)
    ), f"Read the secret from the {env} environment variable, and rotate the leaked value."


def _tls_verify(lines: list[str], i: int, lang: Language) -> tuple[list[str], str] | None:
    why = "Keep certificate verification on."
    if re.search(r"NODE_TLS_REJECT_UNAUTHORIZED", lines[i]):
        return [*lines[:i], *lines[i + 1 :]], why + " The line that disables it is removed."
    for pat, rep in (
        (r"rejectUnauthorized\s*:\s*false", "rejectUnauthorized: true"),
        (r"strictSSL\s*:\s*false", "strictSSL: true"),
        (r"\bverify\s*=\s*False", "verify=True"),
        (r"ssl\._create_unverified_context", "ssl.create_default_context"),
    ):
        out = _sub_line(lines, i, pat, rep)
        if out:
            return out, why
    return None


def _debug_leak(lines: list[str], i: int, lang: Language) -> tuple[list[str], str] | None:
    why = "Do not expose debug mode or internal error details to clients."
    for pat, rep in (
        (r"debug\s*=\s*True", "debug=False"),
        (r"traceback\.format_exc\(\)", '"Internal server error"'),
        (r"detail\s*=\s*str\(\s*\w+\s*\)", 'detail="Internal server error"'),
        (r"\b\w+\.stack\b", "'Internal server error'"),
    ):
        out = _sub_line(lines, i, pat, rep)
        if out:
            return out, why
    return None


def _cors(lines: list[str], i: int, lang: Language) -> tuple[list[str], str] | None:
    why = "List explicit origins in the CORS_ORIGIN environment variable (comma separated)."
    if lang is Language.TYPESCRIPT:
        for pat, rep in (
            (r"""origin\s*:\s*['"]\*['"]""", TS_CORS_ORIGIN_PROP),
            (r"\bcors\(\s*\)", TS_CORS_CALL),
        ):
            out = _sub_line(lines, i, pat, rep)
            if out:
                return out, why
        return None
    out = _sub_line(lines, i, r"""allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]""", PY_CORS_ORIGINS)
    return (_ensure_import_os(out), why) if out else None


def _tls(lines: list[str], i: int, lang: Language) -> tuple[list[str], str] | None:
    out = _sub_line(lines, i, r"http://", "https://")
    return (out, "Use HTTPS for every non-local URL.") if out else None


def _add_dep(expr_py: str, expr_ts: str, why: str) -> _Edit:
    def edit(lines: list[str], i: int, lang: Language) -> tuple[list[str], str] | None:
        if lang is Language.TYPESCRIPT:
            out = _sub_line(
                lines,
                i,
                r"""(\.(?:get|post|put|patch|delete)\(\s*(['"`])[^'"`]+\2\s*,\s*)""",
                r"\1" + expr_ts + ", ",
            )
            return (out, why) if out else None
        line = lines[i]
        if "dependencies=[" in line:
            out = _sub_line(lines, i, r"dependencies=\[", f"dependencies=[Depends({expr_py}), ")
        else:
            out = _sub_line(
                lines,
                i,
                r"(@\w+\.(?:get|post|put|patch|delete)\([^)]*)\)(\s*(?:#.*)?)$",
                rf"\1, dependencies=[Depends({expr_py})])\2",
            )
        return (out, why) if out else None

    return edit


_TEMPLATES: dict[str, _Edit] = {
    "KV-API2-JWT-VERIFY": _jwt_verify,
    "KV-API2-JWT-SECRET": _jwt_secret,
    "KV-API8-SECRET": _secret,
    "KV-API8-TLS-VERIFY": _tls_verify,
    "KV-API8-DEBUG-LEAK": _debug_leak,
    "KV-ZT-CORS": _cors,
    "KV-ZT-TLS": _tls,
    "KV-ZT-AUTHN": _add_dep(
        "get_current_user",
        "requireAuth",
        "Require authentication on this route. The patch references requireAuth (Express) or get_current_user "
        "(FastAPI); define it in your project if it does not exist yet.",
    ),
    "KV-API4-RATELIMIT-AUTH": _add_dep(
        "rate_limiter",
        "rateLimiter",
        "Rate-limit this route. The patch references rateLimiter (Express) or rate_limiter (FastAPI); "
        "define it in your project if it does not exist yet.",
    ),
}
FIXABLE_KEYS = frozenset(_TEMPLATES)


def build_template_patch(target: FixTarget, source: SourceFile) -> Patch:
    if target.rule_key not in _TEMPLATES:
        raise AppError("NO_TEMPLATE_FOR_RULE", details={"rule": target.rule_key})
    lines = source.text.split("\n")
    i = target.line_start - 1
    if not 0 <= i < len(lines):
        raise AppError("PATCH_NOT_APPLICABLE")
    result = _TEMPLATES[target.rule_key](lines, i, source.language)
    if result is None:
        raise AppError("PATCH_NOT_APPLICABLE", details={"rule": target.rule_key, "line": target.line_start})
    new_lines, why = result
    diff = "\n".join(
        difflib.unified_diff(
            lines, new_lines, fromfile=f"a/{source.path}", tofile=f"b/{source.path}", n=2, lineterm=""
        )
    )
    if not diff:
        raise AppError("PATCH_NOT_APPLICABLE")
    return Patch(
        diff_text=diff + "\n",
        explanation=f"{BY_KEY[target.rule_key].title}. {why}",
        base_file_hash=file_hash(source.text),
    )


_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def apply_patch(source: SourceFile, diff_text: str, base_hash: str | None = None) -> str:
    """Apply a unified diff produced by build_template_patch. Raises STALE_BASE or PATCH_CONFLICT."""
    if base_hash is not None and base_hash != file_hash(source.text):
        raise AppError("STALE_BASE")
    lines = source.text.split("\n")
    out: list[str] = []
    pos = 0  # next unread index in `lines`
    patch_lines = diff_text.split("\n")
    i = 0
    while i < len(patch_lines) and not patch_lines[i].startswith("@@"):
        i += 1
    while i < len(patch_lines):
        m = _HUNK.match(patch_lines[i])
        if not m:
            i += 1
            continue
        start = int(m.group(1)) - 1 if int(m.group(2) or 1) else int(m.group(1))
        out.extend(lines[pos:start])
        pos = start
        i += 1
        while i < len(patch_lines) and not patch_lines[i].startswith("@@"):
            pl = patch_lines[i]
            tag, body = pl[:1], pl[1:]
            if tag == " ":
                if pos >= len(lines) or lines[pos] != body:
                    raise AppError("PATCH_CONFLICT")
                out.append(body)
                pos += 1
            elif tag == "-":
                if pos >= len(lines) or lines[pos] != body:
                    raise AppError("PATCH_CONFLICT")
                pos += 1
            elif tag == "+":
                out.append(body)
            i += 1
    out.extend(lines[pos:])
    return "\n".join(out)


_FIX_TABLE: dict[tuple[FixStatus, str], FixStatus] = {
    (FixStatus.PROPOSED, "apply"): FixStatus.APPLIED,
    (FixStatus.PROPOSED, "reject"): FixStatus.REJECTED,
    (FixStatus.PROPOSED, "file_changed"): FixStatus.STALE,
}


def transition_fix(state: FixStatus, event: str, ctx: Mapping[str, Any] | None = None) -> FixStatus:
    ctx = ctx or {}
    to = _FIX_TABLE.get((state, event))
    if to is None:
        raise AppError("ILLEGAL_TRANSITION", details={"from": state.value, "event": event})
    if event == "apply" and not ctx.get("base_matches", False):
        raise AppError(
            "GUARD_FAILED", details={"guard": "file must match the version the fix was built from"}
        )
    if event == "file_changed" and ctx.get("base_matches", False):
        raise AppError("GUARD_FAILED", details={"guard": "the file has not changed"})
    return to
