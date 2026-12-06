"""Helpers shared by the Express and FastAPI extractors."""

from __future__ import annotations

import re
from typing import Any

from kavach.domain.enums import AuthScheme, Language

HTTP_VERBS = ("get", "post", "put", "patch", "delete", "options", "head")

AUTHN_NAME = re.compile(
    r"(?i)auth|jwt|token|passport|bearer|oauth|login_?required|protect|guard|current_?user|api_?key"
    r"|permission|role|scope|admin|verify_?user|ensure_?logged"
)
AUTHN_BODY = re.compile(
    r"(?i)jwt\.verify|verify_?token|req\.headers\.authorization|req\.headers\[['\"]authorization['\"]\]"
    r"|request\.headers\.get\(['\"]authorization|getSession\(|req\.session\.user|\bHTTPBearer\b"
)
# Dependencies that are plumbing, not authentication (database sessions and the like).
PLUMBING_DEP = re.compile(
    r"(?i)^(get_)?(db|database|session|async_session|session_maker|engine|conn|connection)$|get_(db|session|database)"
)
AUTHZ_NAME = re.compile(
    r"(?i)role|permission|scope|admin|authoriz|\bcan[_A-Z]|acl|policy|rbac|abac|casbin|ability|ownership"
)
AUTHZ_BODY = re.compile(
    r"(?i)(req\.user|request\.user|current_user|request\.state\.user|ctx\.user|res\.locals\.user)\b.{0,40}"
    r"\b(role|roles|permissions?|scopes?|is_?admin|is_?superuser)"
    r"|\b(has_?role|has_?permission|check_?permission|is_?admin|is_?superuser|authorize|ability)\b|\.can\("
    r"|status_?code\s*=\s*403|status\(\s*403\s*\)|ForbiddenError|Forbidden\("
)
OWNER_BODY = re.compile(
    r"(?i)(owner_?id|user_?id|created_?by|author_?id|account_?id|tenant_?id)\s*(===?|!==?|==|!=)"
    r"|(===?|!==?|==|!=)\s*[\w.]*(req\.user|current_user|request\.user|session\.user|auth\.user)\b"
    r"|(req\.user|current_user|request\.user|auth\.user|res\.locals\.user)\.(id|_id|sub|uid|userId)"
    r"|where.{0,80}(owner|user_?id|tenant)|filter\(.{0,80}(owner|user_?id)|(owner|user_?id)\s*:\s*[\w.]*user"
)
ID_PARAM = re.compile(r"(?i)^(id|uuid|pk|.*_id|.*id)$")


def text(node: Any) -> str:
    raw = node.text
    return raw.decode("utf-8", errors="replace") if raw is not None else ""


def walk(node: Any):  # type: ignore[no-untyped-def]
    """Depth-first generator over every node."""
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


def normalize_path(*parts: str) -> str:
    joined = "/".join(p.strip("/") for p in parts if p and p != "/")
    path = "/" + joined
    path = re.sub(r"/{2,}", "/", path)
    path = re.sub(r":(\w+)\??", r"{\1}", path)  # express :id -> {id}
    path = re.sub(r"\{(\w+):[^}]*\}", r"{\1}", path)  # fastapi {id:int} -> {id}
    path = re.sub(r"\$\{([^}]+)\}", r"{\1}", path)  # template literal
    return path if path == "/" else path.rstrip("/")


def path_params(path: str) -> tuple[str, ...]:
    return tuple(re.findall(r"\{(\w+)\}", path))


def id_params(params: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(p for p in params if ID_PARAM.match(p))


def classify_auth(names: list[str]) -> AuthScheme:
    joined = " ".join(names).lower()
    if not AUTHN_NAME.search(joined):
        return AuthScheme.NONE
    if "jwt" in joined or "bearer" in joined:
        return AuthScheme.JWT
    if re.search(r"api_?key|apikey|x-api", joined):
        return AuthScheme.API_KEY
    if "oauth" in joined:
        return AuthScheme.OAUTH2
    if "session" in joined or "passport" in joined or "login_required" in joined:
        return AuthScheme.SESSION
    return AuthScheme.UNKNOWN


def has_authn(names: list[str], body: str) -> bool:
    return (
        any(AUTHN_NAME.search(n) for n in names)
        or bool(AUTHN_BODY.search(body))
        or bool(AUTHZ_BODY.search(body))
    )


def has_authz(names: list[str], body: str) -> bool:
    return any(AUTHZ_NAME.search(n) for n in names) or bool(AUTHZ_BODY.search(body))


def compact(s: str, limit: int = 80) -> str:
    return re.sub(r"\s+", " ", s).strip()[:limit]


_TS_COMMENT = re.compile(r"(?m)(^|(?<=[\s;,{}()]))//.*$")
_PY_COMMENT = re.compile(r"(?m)(^|(?<=\s))#.*$")


def strip_comments(text: str, language: Language) -> str:
    """Remove line comments but keep every newline, so line numbers stay valid."""
    return (_TS_COMMENT if language is Language.TYPESCRIPT else _PY_COMMENT).sub("", text)
