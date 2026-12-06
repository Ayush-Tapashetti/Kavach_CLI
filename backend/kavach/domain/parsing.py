"""tree-sitter parsing. Deterministic and side-effect free; grammars ship as wheels (no network)."""

from __future__ import annotations

import threading
from typing import Any

import tree_sitter_python as _tspy
import tree_sitter_typescript as _tsts
from tree_sitter import Language as TsLanguage
from tree_sitter import Parser

from kavach.domain.enums import Language
from kavach.errors import AppError

_local = threading.local()


def _parser(language: Language) -> Parser:
    parsers: dict[Language, Parser] = getattr(_local, "parsers", None) or {}
    _local.parsers = parsers
    if language not in parsers:
        if language is Language.TYPESCRIPT:
            parsers[language] = Parser(TsLanguage(_tsts.language_typescript()))
        elif language is Language.PYTHON:
            parsers[language] = Parser(TsLanguage(_tspy.language()))
        else:  # pragma: no cover
            raise AppError("UNSUPPORTED_LANGUAGE")
    return parsers[language]


def parse(language: Language, source: bytes) -> Any:
    """Return the tree-sitter tree. Error-tolerant: half-typed code still yields a usable tree."""
    return _parser(language).parse(source)


def language_for_path(path: str) -> Language | None:
    if path.endswith((".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")):
        return Language.TYPESCRIPT
    if path.endswith(".py"):
        return Language.PYTHON
    return None
