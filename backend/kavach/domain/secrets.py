"""Secret detection and masking. Pure and idempotent: masked output never re-matches."""

from __future__ import annotations

import math
import re

from kavach.domain.values import SecretHit
from kavach.snippets import ENV_REF_PREFIXES

_TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("stripe_key", re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
)

_NAME = r"(?:pass(?:word|wd)?|secret|token|api[_-]?key|apikey|auth[_-]?key|private[_-]?key|client[_-]?secret|credential)"
_ASSIGN = re.compile(
    rf"""(?P<name>[A-Za-z_][\w.\-]*{_NAME}[\w\-]*|{_NAME}[\w.\-]*)\s*[:=]\s*(?P<q>['"])(?P<val>[^'"\n]{{6,}})(?P=q)""",
    re.IGNORECASE,
)
_PLACEHOLDER = re.compile(
    r"^(?:changeme|change_me|your[_\-\s]|<.*>|\$\{.*\}|\{\{.*\}\}|example|xxx+|\*+|todo|none|null|test$|\[masked)",
    re.IGNORECASE,
)
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=\-]{12,}")
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_CARD = re.compile(r"\b(?:\d[ -]?){13,16}\b")


def shannon_entropy(value: str) -> float:
    """Bits per character."""
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _luhn(digits: str) -> bool:
    total, flip = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if flip:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        flip = not flip
    return total % 10 == 0


def _is_comment(line: str) -> bool:
    s = line.lstrip()
    return s.startswith(("//", "#", "*", "/*"))


def _looks_secret(value: str, entropy_threshold: float) -> bool:
    if _PLACEHOLDER.match(value.strip()):
        return False
    if value.startswith(ENV_REF_PREFIXES):
        return False
    # Long enough to be a credential, and either random-looking or a plain literal password/secret.
    return len(value) >= 8 and (shannon_entropy(value) >= entropy_threshold or not value.isalpha())


def detect_secrets(text: str, entropy_threshold: float = 3.0) -> list[SecretHit]:
    """Return line numbers and kinds only, never the secret value."""
    hits: list[SecretHit] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        if _is_comment(line) and "PRIVATE KEY" not in line:
            continue
        found = False
        for kind, pat in _TOKEN_PATTERNS:
            if pat.search(line):
                hits.append(SecretHit(line=idx, kind=kind))
                found = True
                break
        if found:
            continue
        m = _ASSIGN.search(line)
        if m and _looks_secret(m.group("val"), entropy_threshold):
            hits.append(SecretHit(line=idx, kind="hardcoded_credential", name=m.group("name")))
    return hits


def mask_sensitive(text: str) -> str:
    """Replace secrets, bearer tokens, emails and card numbers with stable placeholders. Idempotent."""
    out = text
    for kind, pat in _TOKEN_PATTERNS:
        out = pat.sub(f"[MASKED:{kind}]", out)
    out = _BEARER.sub(lambda m: f"{m.group(1)} [MASKED:token]", out)

    def _assign(m: re.Match[str]) -> str:
        if not _looks_secret(m.group("val"), 3.0):
            return m.group(0)
        q = m.group("q")
        return m.group(0).replace(f"{q}{m.group('val')}{q}", f"{q}[MASKED:credential]{q}")

    out = _ASSIGN.sub(_assign, out)
    out = _EMAIL.sub("[MASKED:email]", out)

    def _card(m: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", m.group(0))
        return "[MASKED:card]" if 13 <= len(digits) <= 16 and _luhn(digits) else m.group(0)

    return _CARD.sub(_card, out)
