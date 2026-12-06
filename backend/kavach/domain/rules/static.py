"""Static OWASP API rules (`evaluateStaticRules`, `scoreSeverity`). Pure and deterministic."""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence

from kavach.domain.enums import SEVERITY_ORDER, FindingSource, Language, Severity
from kavach.domain.extract.common import OWNER_BODY, compact, strip_comments
from kavach.domain.rules.catalog import BY_KEY
from kavach.domain.secrets import detect_secrets, mask_sensitive
from kavach.domain.values import EndpointDescriptor, RawFinding, RuleDef, SourceFile

_ORDER = sorted(SEVERITY_ORDER, key=lambda s: SEVERITY_ORDER[s])
_SENSITIVE_FIELD = re.compile(
    r"(?i)^(password|passwd|hashed_?password|password_?hash|secret|api_?key|token|refresh_?token|access_?token|ssn|salt|private_?key|otp)$"
)
_PRIVILEGED_FIELD = re.compile(
    r"(?i)^(is_?admin|is_?superuser|role|roles|permissions?|balance|verified|is_?staff|scopes?)$"
)
_AUTH_ROUTE = re.compile(r"(?i)login|signin|sign-in|/token|password|reset|otp|verify-code|register|signup")
_LIMITER = re.compile(r"(?i)rate|limit|throttle|slowapi|limiter")
_DB_LOOKUP = re.compile(
    r"(?i)\b(findById|findOne|findUnique|findByPk|findFirst|findOneBy|findByIdAndUpdate|findByIdAndDelete|deleteOne|updateOne"
    r"|session\.get|db\.get|objects\.get)\b|\.get\(\s*\w+\s*,|\.query\(|\.filter\(|\.filter_by\(|\bselect\(|\.where\(|\.execute\("
)
_MASS_TS = re.compile(
    r"Object\.assign\([^,]+,\s*req\.body\s*\)|\.\.\.\s*req\.body|new\s+\w+\(\s*req\.body\s*\)"
    r"|\.(?:create|update|updateOne|findByIdAndUpdate|findOneAndUpdate|insert|save)\(\s*req\.body\b"
)
_JWT_VERIFY = (
    re.compile(r"\bjwt\.decode\(\s*[^,)]+\s*\)"),
    re.compile(r"""algorithms\s*[:=]\s*\[[^\]]*['"]none['"]""", re.IGNORECASE),
    re.compile(r"ignoreExpiration\s*:\s*true"),
    re.compile(r"""['"]verify_(?:signature|exp)['"]\s*:\s*False"""),
    re.compile(r"jwt\.decode\([^)]*verify\s*=\s*False"),
)
_JWT_SECRET = (
    re.compile(r"""jwt\.(?:sign|verify)\(\s*[^,]+,\s*['"][^'"]{3,}['"]"""),
    re.compile(r"""jwt\.(?:encode|decode)\(\s*[^,()]+,\s*['"][^'"]{3,}['"]"""),
)
_TLS_OFF = (
    re.compile(r"rejectUnauthorized\s*:\s*false"),
    re.compile(r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0"),
    re.compile(r"strictSSL\s*:\s*false"),
    re.compile(r"\bverify\s*=\s*False"),
    re.compile(r"ssl\._create_unverified_context"),
)
_DEBUG = (
    (re.compile(r"FastAPI\([^)]*debug\s*=\s*True"), 0.9, "debug mode is enabled"),
    (
        re.compile(r"res\.(?:json|send|status)\(.*\.stack\b|\bstack\s*:\s*\w+\.stack\b"),
        0.8,
        "a stack trace is sent to the client",
    ),
    (re.compile(r"traceback\.format_exc\(\)"), 0.7, "a traceback is built for the response"),
    (
        re.compile(r"detail\s*=\s*str\(\s*(?:e|exc|err|error)\s*\)"),
        0.55,
        "an exception message is returned to the client",
    ),
)
_SSRF_TS = re.compile(
    r"\b(?:fetch|axios(?:\.\w+)?|got|request|https?\.get)\(\s*([A-Za-z_][\w.\[\]'\"]*|`[^`]*`)"
)
_SSRF_PY = re.compile(
    r"""(?:requests|httpx|urllib\.request|aiohttp)\w*\.(?:get|post|put|patch|delete|request|urlopen|head)\(\s*"""
    r"""(?:f?['"][^'"]*\{?\w*(?:url|uri|target|link|host)\w*|\w*(?:url|uri|target|link|host|callback|webhook|redirect)\w*)""",
    re.IGNORECASE,
)
_ALLOWLIST = re.compile(r"(?i)allow_?list|allowed_?hosts|ALLOWED_|urlparse|new URL\(|ipaddress|is_private")


def _bump(sev: Severity) -> Severity:
    return _ORDER[min(_ORDER.index(sev) + 1, len(_ORDER) - 1)]


def score_severity(rule: RuleDef, endpoint: EndpointDescriptor | None = None) -> Severity:
    """Default severity, raised one level for unauthenticated state-changing exposure."""
    sev = rule.default_severity
    if (
        endpoint is not None
        and not endpoint.has_authn
        and endpoint.state_changing
        and rule.key.startswith("KV-API")
    ):
        sev = _bump(sev)
    return sev


def _mk(
    rule: RuleDef,
    confidence: float,
    file_path: str,
    line: int,
    message: str,
    evidence_line: str,
    endpoint: EndpointDescriptor | None = None,
    end_line: int | None = None,
) -> RawFinding:
    snippet = mask_sensitive(compact(evidence_line, 140))
    return RawFinding(
        rule_key=rule.key,
        severity=score_severity(rule, endpoint),
        confidence=round(confidence, 2),
        source=FindingSource.STATIC,
        file_path=file_path,
        line_start=line,
        line_end=end_line or line,
        message=message,
        evidence=snippet,
        endpoint_key=endpoint.key if endpoint else None,
        context=snippet,
    )


def _code_lines(text: str) -> Iterable[tuple[int, str]]:
    for i, line in enumerate(text.splitlines(), start=1):
        s = line.lstrip()
        if s.startswith(("//", "#", "*", "/*")):
            continue
        yield i, line


def _endpoint_lines(e: EndpointDescriptor) -> Iterable[tuple[int, str]]:
    start = e.body_start_line or e.line
    for off, line in enumerate(e.body_text.splitlines()):
        yield start + off, line


def _file_rules(source: SourceFile, enabled: set[str]) -> list[RawFinding]:
    out: list[RawFinding] = []
    path = source.path
    jwt_secret_lines: set[int] = set()
    clean = strip_comments(source.text, source.language)
    for i, line in _code_lines(clean):
        if "KV-API2-JWT-VERIFY" in enabled and any(p.search(line) for p in _JWT_VERIFY):
            out.append(
                _mk(
                    BY_KEY["KV-API2-JWT-VERIFY"],
                    0.85,
                    path,
                    i,
                    "JWT is decoded without verifying its signature, or weak verification is allowed.",
                    line,
                )
            )
        if "KV-API2-JWT-SECRET" in enabled and any(p.search(line) for p in _JWT_SECRET):
            jwt_secret_lines.add(i)
            out.append(
                _mk(
                    BY_KEY["KV-API2-JWT-SECRET"],
                    0.9,
                    path,
                    i,
                    "The JWT signing secret is a string literal in source code.",
                    line,
                )
            )
        if "KV-API8-TLS-VERIFY" in enabled and any(p.search(line) for p in _TLS_OFF):
            out.append(
                _mk(
                    BY_KEY["KV-API8-TLS-VERIFY"],
                    0.95,
                    path,
                    i,
                    "TLS certificate verification is turned off.",
                    line,
                )
            )
        if "KV-API8-DEBUG-LEAK" in enabled:
            for pat, conf, what in _DEBUG:
                if pat.search(line):
                    out.append(
                        _mk(BY_KEY["KV-API8-DEBUG-LEAK"], conf, path, i, f"Information leak: {what}.", line)
                    )
                    break
    if "KV-API8-SECRET" in enabled:
        for hit in detect_secrets(clean):
            if hit.line in jwt_secret_lines:
                continue  # already reported by the more specific JWT rule
            line_text = clean.splitlines()[hit.line - 1]
            conf = 0.9 if hit.kind != "hardcoded_credential" else 0.75
            label = hit.name or hit.kind
            out.append(
                _mk(
                    BY_KEY["KV-API8-SECRET"],
                    conf,
                    path,
                    hit.line,
                    f"Hard-coded secret ({label}). Move it to an environment variable.",
                    line_text,
                )
            )
    return out


def _endpoint_rules(e: EndpointDescriptor, enabled: set[str], language: Language) -> list[RawFinding]:
    out: list[RawFinding] = []
    body = e.body_text
    lines = list(_endpoint_lines(e))
    p = e.file_path

    # API1 BOLA: loads by client-supplied id with no ownership check, for an authenticated caller.
    if "KV-API1-BOLA" in enabled and e.id_params and body and e.has_authn:
        uses_id = any(re.search(rf"\b{re.escape(n)}\b", body) for n in e.id_params)
        if uses_id and _DB_LOOKUP.search(body) and not OWNER_BODY.search(body) and not e.has_authz:
            hit = next((ln for ln, t in lines if _DB_LOOKUP.search(t)), e.line)
            conf = 0.45 if e.mount_unresolved else 0.6
            out.append(
                _mk(
                    BY_KEY["KV-API1-BOLA"],
                    conf,
                    p,
                    hit,
                    f"{e.key} loads a record by '{e.id_params[0]}' but never compares its owner with the caller.",
                    next((t for ln, t in lines if ln == hit), e.key),
                    e,
                )
            )

    # API3 mass assignment.
    if "KV-API3-MASS-ASSIGN" in enabled and e.state_changing and body:
        hit_line: tuple[int, str] | None = None
        conf = 0.7
        if language is Language.TYPESCRIPT:
            hit_line = next(((ln, t) for ln, t in lines if _MASS_TS.search(t)), None)
        else:
            for name in e.body_params:
                pat = re.compile(
                    rf"\*\*\s*{re.escape(name)}\b|\w+\(\s*\*\*\s*{re.escape(name)}|setattr\([^)]*{re.escape(name)}"
                )
                hit_line = next(((ln, t) for ln, t in lines if pat.search(t)), None)
                if hit_line:
                    fields = (e.request_schema or {}).get("fields") or {}
                    conf = 0.85 if any(_PRIVILEGED_FIELD.match(f) for f in fields) else 0.7
                    break
        if hit_line:
            out.append(
                _mk(
                    BY_KEY["KV-API3-MASS-ASSIGN"],
                    conf,
                    p,
                    hit_line[0],
                    f"{e.key} writes the request body straight into a model; clients can set privileged fields.",
                    hit_line[1],
                    e,
                )
            )

    # API3 sensitive response properties.
    if "KV-API3-SENSITIVE-RESPONSE" in enabled:
        fields = (e.response_schema or {}).get("fields") or {}
        bad = [f for f in fields if _SENSITIVE_FIELD.match(f)]
        if bad:
            out.append(
                _mk(
                    BY_KEY["KV-API3-SENSITIVE-RESPONSE"],
                    0.85,
                    p,
                    e.line,
                    f"{e.key} response model exposes {', '.join(sorted(bad))}.",
                    e.key,
                    e,
                )
            )
        elif language is Language.TYPESCRIPT and body:
            lit = next(
                (
                    (ln, t)
                    for ln, t in lines
                    if re.search(r"res\.(?:json|send)\(\s*\{[^}]*\b(?:password\w*|secret|apiKey)\b", t)
                ),
                None,
            )
            if lit:
                out.append(
                    _mk(
                        BY_KEY["KV-API3-SENSITIVE-RESPONSE"],
                        0.75,
                        p,
                        lit[0],
                        f"{e.key} returns a sensitive property in the response body.",
                        lit[1],
                        e,
                    )
                )
            else:
                m = re.search(r"(?:const|let)\s+(\w+)\s*=\s*await\s+\w+\.(?:findById|findOne|find)\(", body)
                if (
                    m
                    and re.search(rf"res\.(?:json|send)\(\s*{re.escape(m.group(1))}\s*\)", body)
                    and not re.search(
                        r"(?i)\.select\(|-password|projection|toJSON|omit|\bpick\(|\.lean\(\)\s*\.select",
                        body,
                    )
                ):
                    ln = next(
                        (
                            ln
                            for ln, t in lines
                            if f"res.json({m.group(1)})" in t.replace(" ", "")
                            or f"res.send({m.group(1)})" in t.replace(" ", "")
                        ),
                        e.line,
                    )
                    out.append(
                        _mk(
                            BY_KEY["KV-API3-SENSITIVE-RESPONSE"],
                            0.4,
                            p,
                            ln,
                            f"{e.key} returns the whole database record; it may include sensitive fields.",
                            next((t for l2, t in lines if l2 == ln), e.key),
                            e,
                        )
                    )

    # API4 rate limiting on authentication routes.
    if "KV-API4-RATELIMIT-AUTH" in enabled and e.method == "POST" and _AUTH_ROUTE.search(e.path):
        if not any(_LIMITER.search(m) for m in e.middlewares) and not _LIMITER.search(body):
            out.append(
                _mk(
                    BY_KEY["KV-API4-RATELIMIT-AUTH"],
                    0.45 if e.mount_unresolved else 0.6,
                    p,
                    e.line,
                    f"{e.key} has no rate limiting; it is open to credential stuffing.",
                    e.key,
                    e,
                )
            )

    # API7 SSRF.
    if "KV-API7-SSRF" in enabled and body and not _ALLOWLIST.search(body):
        if language is Language.TYPESCRIPT:
            tainted = set(re.findall(r"(?:const|let|var)\s+(\w+)\s*=\s*req\.(?:query|body|params)\b", body))
            for grp in re.findall(
                r"(?:const|let|var)\s*\{([^}]+)\}\s*=\s*req\.(?:query|body|params)\b", body
            ):
                tainted |= {x.split(":")[-1].strip() for x in grp.split(",")}
            for ln, t in lines:
                m = _SSRF_TS.search(t)
                if not m:
                    continue
                arg = m.group(1)
                direct = bool(re.search(r"req\.(?:query|body|params)", arg))
                via = any(re.search(rf"\b{re.escape(v)}\b", arg) for v in tainted if v)
                if direct or via:
                    templ = arg.startswith("`")
                    out.append(
                        _mk(
                            BY_KEY["KV-API7-SSRF"],
                            0.4 if templ and not direct else 0.8,
                            p,
                            ln,
                            f"{e.key} makes an outbound request to a URL taken from request input.",
                            t,
                            e,
                        )
                    )
                    break
        else:
            for ln, t in lines:
                if _SSRF_PY.search(t):
                    out.append(
                        _mk(
                            BY_KEY["KV-API7-SSRF"],
                            0.65,
                            p,
                            ln,
                            f"{e.key} makes an outbound request to a URL derived from request input.",
                            t,
                            e,
                        )
                    )
                    break
    return out


def evaluate_static_rules(
    endpoints: Sequence[EndpointDescriptor], source: SourceFile, rules: Sequence[RuleDef]
) -> list[RawFinding]:
    enabled = {r.key for r in rules}
    findings = _file_rules(source, enabled)
    for e in endpoints:
        findings.extend(_endpoint_rules(e, enabled, source.language))
    findings.sort(key=lambda f: (f.file_path or "", f.line_start or 0, f.rule_key))
    seen: set[tuple[str, int | None, str | None]] = set()
    unique: list[RawFinding] = []
    for f in findings:  # one finding per rule per line
        k = (f.rule_key, f.line_start, f.endpoint_key)
        if k not in seen:
            seen.add(k)
            unique.append(f)
    return unique
