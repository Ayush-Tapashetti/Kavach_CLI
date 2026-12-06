"""The rule catalog: one entry per rule key. Services seed the Rule table from this tuple."""

from __future__ import annotations

from kavach.domain.enums import Language, RuleKind, Severity
from kavach.domain.values import RuleDef

BOTH = (Language.TYPESCRIPT, Language.PYTHON)

RULES: tuple[RuleDef, ...] = (
    # ----- static OWASP API Top 10 (2023)
    RuleDef(
        "KV-API1-BOLA",
        "API1:2023",
        "Possible broken object level authorization",
        "An endpoint loads a record by a client-supplied id but never compares the record owner with the "
        "caller. Any authenticated user may read or change other users' objects.",
        RuleKind.STATIC,
        Severity.HIGH,
        BOTH,
        False,
    ),
    RuleDef(
        "KV-API2-JWT-VERIFY",
        "API2:2023",
        "JWT accepted without signature verification",
        "Tokens are decoded without verifying the signature, or the 'none' algorithm is allowed, so anyone "
        "can forge a token.",
        RuleKind.STATIC,
        Severity.HIGH,
        BOTH,
        True,
    ),
    RuleDef(
        "KV-API2-JWT-SECRET",
        "API2:2023",
        "JWT signed with a hard-coded secret",
        "The signing secret is a string literal in source code, so it ships with the repository.",
        RuleKind.STATIC,
        Severity.HIGH,
        BOTH,
        True,
    ),
    RuleDef(
        "KV-API3-MASS-ASSIGN",
        "API3:2023",
        "Mass assignment from the request body",
        "The whole request body is spread into a model or update call, so clients can set fields such as "
        "role or is_admin.",
        RuleKind.STATIC,
        Severity.HIGH,
        BOTH,
        False,
    ),
    RuleDef(
        "KV-API3-SENSITIVE-RESPONSE",
        "API3:2023",
        "Sensitive property exposed in a response",
        "A response model or returned object includes password, secret, token or similar fields.",
        RuleKind.STATIC,
        Severity.MEDIUM,
        BOTH,
        False,
    ),
    RuleDef(
        "KV-API4-RATELIMIT-AUTH",
        "API4:2023",
        "No rate limiting on an authentication route",
        "Login, token and password-reset routes need a rate limit to stop credential stuffing.",
        RuleKind.STATIC,
        Severity.MEDIUM,
        BOTH,
        True,
    ),
    RuleDef(
        "KV-API7-SSRF",
        "API7:2023",
        "Server-side request forgery via request input",
        "An outbound HTTP request uses a URL taken from request input without an allowlist.",
        RuleKind.STATIC,
        Severity.HIGH,
        BOTH,
        False,
    ),
    RuleDef(
        "KV-API8-TLS-VERIFY",
        "API8:2023",
        "TLS certificate verification disabled",
        "Outbound calls disable certificate checks, which allows man-in-the-middle attacks.",
        RuleKind.STATIC,
        Severity.HIGH,
        BOTH,
        True,
    ),
    RuleDef(
        "KV-API8-DEBUG-LEAK",
        "API8:2023",
        "Debug mode or stack traces exposed",
        "Debug mode is on, or error details such as stack traces are returned to clients.",
        RuleKind.STATIC,
        Severity.MEDIUM,
        BOTH,
        True,
    ),
    RuleDef(
        "KV-API8-SECRET",
        "API8:2023",
        "Hard-coded secret",
        "A credential, API key or token is committed in source code.",
        RuleKind.STATIC,
        Severity.HIGH,
        BOTH,
        True,
    ),
    # ----- zero-trust policy rules
    RuleDef(
        "KV-ZT-AUTHN",
        "API2:2023",
        "Endpoint does not require authentication",
        "Zero-trust default: every endpoint requires authentication unless the policy allows it.",
        RuleKind.POLICY,
        Severity.HIGH,
        BOTH,
        True,
    ),
    RuleDef(
        "KV-ZT-AUTHZ",
        "API5:2023",
        "State-changing endpoint has no authorization check",
        "Zero-trust default: write endpoints must check the caller's role, scope or ownership.",
        RuleKind.POLICY,
        Severity.MEDIUM,
        BOTH,
        False,
    ),
    RuleDef(
        "KV-ZT-CORS",
        "API8:2023",
        "Wildcard CORS origin",
        "Zero-trust default: CORS must list explicit origins, never '*'.",
        RuleKind.POLICY,
        Severity.HIGH,
        BOTH,
        True,
    ),
    RuleDef(
        "KV-ZT-TLS",
        "API8:2023",
        "Plain-text HTTP to a non-local host",
        "Zero-trust default: all non-loopback traffic must use TLS.",
        RuleKind.POLICY,
        Severity.MEDIUM,
        BOTH,
        True,
    ),
    # ----- runtime anomaly rules (proxy)
    RuleDef(
        "KV-AN-SHAPE",
        "API3:2023",
        "Anomalous payload structure",
        "A request's keys, types or size differ from the learned baseline for this endpoint.",
        RuleKind.ANOMALY,
        Severity.MEDIUM,
        BOTH,
        False,
    ),
    RuleDef(
        "KV-AN-INJECTION",
        "API8:2023",
        "Injection-style payload",
        "A request contains SQL, NoSQL, command or path-traversal patterns.",
        RuleKind.ANOMALY,
        Severity.HIGH,
        BOTH,
        False,
    ),
)

BY_KEY: dict[str, RuleDef] = {r.key: r for r in RULES}
