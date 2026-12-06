"""Zero-trust policy: parsing, merging and evaluation (`mergePolicy`, `evaluatePolicy`). Pure."""

from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import date, datetime
from typing import Any

import yaml

from kavach.domain.enums import FindingSource, PolicyEffect, PolicyRequirement, Severity
from kavach.domain.rules.catalog import BY_KEY
from kavach.domain.rules.static import score_severity
from kavach.domain.secrets import mask_sensitive
from kavach.domain.values import (
    EndpointDescriptor,
    FileFacts,
    PolicyDoc,
    PolicyRuleDef,
    RawFinding,
)
from kavach.errors import AppError

_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD", "ALL"}


def glob_match(pattern: str, path: str) -> bool:
    """`**` matches anything including '/', `*` matches within one segment."""
    rx = re.escape(pattern).replace(r"\*\*", ".*").replace(r"\*", "[^/]*")
    return re.fullmatch(rx, path) is not None


def _issues(raw: Any) -> list[dict[str, str]]:
    issues: list[dict[str, str]] = []
    if not isinstance(raw, dict):
        return [{"path": "$", "message": "policy must be a mapping with 'version' and 'rules'"}]
    if raw.get("version") != 1:
        issues.append({"path": "version", "message": "version must be 1"})
    rules = raw.get("rules")
    if not isinstance(rules, list) or not rules:
        issues.append({"path": "rules", "message": "rules must be a non-empty list"})
        return issues
    names: set[str] = set()
    for i, r in enumerate(rules):
        at = f"rules[{i}]"
        if not isinstance(r, dict):
            issues.append({"path": at, "message": "each rule must be a mapping"})
            continue
        name = r.get("name")
        if not isinstance(name, str) or not name.strip():
            issues.append({"path": f"{at}.name", "message": "name is required"})
        elif name in names:
            issues.append({"path": f"{at}.name", "message": f"duplicate rule name '{name}'"})
        else:
            names.add(name)
        if r.get("requirement") not in {x.value for x in PolicyRequirement}:
            issues.append(
                {
                    "path": f"{at}.requirement",
                    "message": "requirement must be one of authn, authz, tls, cors, scope",
                }
            )
        effect = r.get("effect")
        if effect == PolicyEffect.DENY.value:
            issues.append(
                {"path": f"{at}.effect", "message": "effect 'deny' is reserved and not supported in v1"}
            )
        elif effect not in {PolicyEffect.REQUIRE.value, PolicyEffect.ALLOW.value}:
            issues.append({"path": f"{at}.effect", "message": "effect must be 'require' or 'allow'"})
        mp = r.get("match_path")
        paths = mp if isinstance(mp, list) else [mp]
        if not paths or not all(isinstance(p, str) and p.startswith(("/", "*")) for p in paths):
            issues.append(
                {
                    "path": f"{at}.match_path",
                    "message": "match_path must be a path glob (or list) starting with '/'",
                }
            )
        mm = r.get("match_method")
        if mm is not None:
            ms = mm if isinstance(mm, list) else [mm]
            if not all(isinstance(m, str) and m.upper() in _METHODS for m in ms):
                issues.append(
                    {"path": f"{at}.match_method", "message": "match_method must be HTTP method names"}
                )
        if effect == PolicyEffect.ALLOW.value and not (
            isinstance(r.get("reason"), str) and len(r["reason"].strip()) >= 5
        ):
            issues.append(
                {"path": f"{at}.reason", "message": "an allow rule needs a reason of at least 5 characters"}
            )
        exp = r.get("expires")
        if exp is not None:
            try:
                date.fromisoformat(str(exp)[:10])
            except ValueError:
                issues.append(
                    {"path": f"{at}.expires", "message": "expires must be an ISO date like 2027-01-31"}
                )
        if r.get("params") is not None and not isinstance(r["params"], dict):
            issues.append({"path": f"{at}.params", "message": "params must be a mapping"})
    return issues


def validate_policy_yaml(text: str) -> list[dict[str, str]]:
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError:
        return [{"path": "$", "message": "not valid YAML"}]
    return _issues(raw)


def parse_policy_yaml(text: str) -> PolicyDoc:
    """Parse and validate. Raises AppError('INVALID_POLICY') with the issue list as details."""
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise AppError(
            "INVALID_POLICY", details=[{"path": "$", "message": "not valid YAML"}], cause=exc
        ) from exc
    issues = _issues(raw)
    if issues:
        raise AppError("INVALID_POLICY", details=issues)
    rules: list[PolicyRuleDef] = []
    for r in raw["rules"]:
        mp = r["match_path"] if isinstance(r["match_path"], list) else [r["match_path"]]
        mm = r.get("match_method")
        method = ",".join(m.upper() for m in (mm if isinstance(mm, list) else [mm])) if mm else None
        for idx, pattern in enumerate(mp):
            rules.append(
                PolicyRuleDef(
                    name=r["name"] if len(mp) == 1 else f"{r['name']}#{idx + 1}",
                    match_method=method,
                    match_path=pattern,
                    requirement=PolicyRequirement(r["requirement"]),
                    effect=PolicyEffect(r["effect"]),
                    params=r.get("params"),
                    reason=r.get("reason"),
                    expires_at=str(r["expires"])[:10] if r.get("expires") else None,
                )
            )
    return PolicyDoc(version=1, rules=tuple(rules))


def merge_policy(defaults: PolicyDoc, overrides: PolicyDoc | None, now: datetime) -> PolicyDoc:
    """Built-in defaults plus project overrides. Expired allow rules are dropped."""
    today = now.date()
    merged = list(defaults.rules)
    for r in overrides.rules if overrides else ():
        if r.expires_at and date.fromisoformat(r.expires_at) < today:
            continue
        merged.append(r)
    return PolicyDoc(version=defaults.version, rules=tuple(merged))


def _applies(rule: PolicyRuleDef, method: str | None, path: str | None) -> bool:
    if rule.match_method and method and method not in rule.match_method.split(","):
        return False
    return path is None or glob_match(rule.match_path, path)


def _exempt(policy: PolicyDoc, req: PolicyRequirement, method: str | None, path: str | None) -> bool:
    return any(
        r.requirement is req and r.effect is PolicyEffect.ALLOW and _applies(r, method, path)
        for r in policy.rules
    )


def _required(policy: PolicyDoc, req: PolicyRequirement, method: str, path: str) -> bool:
    return any(
        r.requirement is req and r.effect is PolicyEffect.REQUIRE and _applies(r, method, path)
        for r in policy.rules
    )


def _finding(
    key: str,
    conf: float,
    sev: Severity,
    file_path: str,
    line: int,
    message: str,
    evidence: str,
    ep: str | None,
) -> RawFinding:
    snippet = mask_sensitive(re.sub(r"\s+", " ", evidence).strip()[:140])
    return RawFinding(
        key, sev, round(conf, 2), FindingSource.POLICY, file_path, line, line, message, snippet, ep, snippet
    )


def evaluate_policy(
    endpoints: Sequence[EndpointDescriptor], facts: Sequence[FileFacts], policy: PolicyDoc
) -> list[RawFinding]:
    out: list[RawFinding] = []
    for e in endpoints:
        if _required(policy, PolicyRequirement.AUTHN, e.method, e.path) and not _exempt(
            policy, PolicyRequirement.AUTHN, e.method, e.path
        ):
            if not e.has_authn:
                rule = BY_KEY["KV-ZT-AUTHN"]
                sev = Severity.CRITICAL if e.state_changing else score_severity(rule, None)
                conf = 0.45 if e.mount_unresolved else 0.85
                note = (
                    " (its router is mounted in another file, so inherited auth is unknown)"
                    if e.mount_unresolved
                    else ""
                )
                out.append(
                    _finding(
                        rule.key,
                        conf,
                        sev,
                        e.file_path,
                        e.line,
                        f"{e.key} does not require authentication{note}.",
                        e.key,
                        e.key,
                    )
                )
        if _required(policy, PolicyRequirement.AUTHZ, e.method, e.path) and not _exempt(
            policy, PolicyRequirement.AUTHZ, e.method, e.path
        ):
            if e.has_authn and e.state_changing and not e.has_authz:
                rule = BY_KEY["KV-ZT-AUTHZ"]
                out.append(
                    _finding(
                        rule.key,
                        0.45 if e.mount_unresolved else 0.55,
                        rule.default_severity,
                        e.file_path,
                        e.line,
                        f"{e.key} changes state but checks no role, scope or ownership.",
                        e.key,
                        e.key,
                    )
                )
    cors_ok = _exempt(policy, PolicyRequirement.CORS, None, None)
    tls_ok = _exempt(policy, PolicyRequirement.TLS, None, None)
    cors_required = any(
        r.requirement is PolicyRequirement.CORS and r.effect is PolicyEffect.REQUIRE for r in policy.rules
    )
    tls_required = any(
        r.requirement is PolicyRequirement.TLS and r.effect is PolicyEffect.REQUIRE for r in policy.rules
    )
    for f in facts:
        if cors_required and not cors_ok:
            for c in f.cors_wildcards:
                rule = BY_KEY["KV-ZT-CORS"]
                sev = Severity.CRITICAL if c.with_credentials else rule.default_severity
                msg = "CORS allows any origin" + (
                    " together with credentials." if c.with_credentials else "."
                )
                out.append(
                    _finding(
                        rule.key,
                        0.95 if c.with_credentials else 0.9,
                        sev,
                        f.path,
                        c.line,
                        msg,
                        c.snippet,
                        None,
                    )
                )
        if tls_required and not tls_ok:
            for u in f.plaintext_urls:
                rule = BY_KEY["KV-ZT-TLS"]
                out.append(
                    _finding(
                        rule.key,
                        0.8,
                        rule.default_severity,
                        f.path,
                        u.line,
                        "A non-local URL uses plain-text HTTP.",
                        u.url,
                        None,
                    )
                )
    out.sort(key=lambda x: (x.file_path or "", x.line_start or 0, x.rule_key))
    return out
