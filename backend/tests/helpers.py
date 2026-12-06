"""Shared test helpers: fixture loading, label parsing and a pure end-to-end scan of one file."""

from __future__ import annotations

import re
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from kavach.domain.enums import Language
from kavach.domain.extract import extract_endpoints, extract_file_facts
from kavach.domain.parsing import language_for_path
from kavach.domain.policy import evaluate_policy, merge_policy, parse_policy_yaml
from kavach.domain.rules.catalog import RULES
from kavach.domain.rules.static import evaluate_static_rules
from kavach.domain.values import PolicyDoc, RawFinding, SourceFile

FIXTURES = Path(__file__).parent / "fixtures"
DEFAULT_POLICY_PATH = Path(__file__).parents[1] / "kavach" / "policies" / "default.policy.yaml"
FIXTURE_FILES = {
    "express_vulnerable": "app.ts",
    "express_hardened": "app.ts",
    "fastapi_vulnerable": "main.py",
    "fastapi_hardened": "main.py",
}
_MARK = re.compile(r"(?://|#) expect: ([A-Z0-9, \-]+)$")


def default_policy() -> PolicyDoc:
    return merge_policy(
        parse_policy_yaml(DEFAULT_POLICY_PATH.read_text()), None, datetime(2026, 1, 1, tzinfo=UTC)
    )


def load_fixture(name: str) -> SourceFile:
    path = FIXTURES / name / FIXTURE_FILES[name]
    lang = language_for_path(str(path))
    assert lang is not None
    return SourceFile(path=f"{name}/{path.name}", language=lang, text=path.read_text())


def expected_labels(source: SourceFile) -> set[tuple[str, int]]:
    out: set[tuple[str, int]] = set()
    for i, line in enumerate(source.text.splitlines(), start=1):
        m = _MARK.search(line)
        if m:
            out |= {(k.strip(), i) for k in m.group(1).split(",")}
    return out


def scan_source(source: SourceFile, policy: PolicyDoc | None = None) -> list[RawFinding]:
    eps = extract_endpoints(source)
    static = [r for r in RULES if r.kind.value == "static"]
    return evaluate_static_rules(eps, source, static) + evaluate_policy(
        eps, [extract_file_facts(source)], policy or default_policy()
    )


def rule_counts(findings: list[RawFinding]) -> Counter[str]:
    return Counter(f.rule_key for f in findings)


def ts(text: str, path: str = "a.ts") -> SourceFile:
    return SourceFile(path, Language.TYPESCRIPT, text)


def py(text: str, path: str = "a.py") -> SourceFile:
    return SourceFile(path, Language.PYTHON, text)
