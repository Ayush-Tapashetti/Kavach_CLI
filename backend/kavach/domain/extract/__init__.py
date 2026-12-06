"""Endpoint and file-fact extraction (`extractEndpoints`, `extractFileFacts`)."""

from __future__ import annotations

import re

from kavach.domain.enums import Language
from kavach.domain.extract.common import strip_comments
from kavach.domain.extract.py_fastapi import extract_fastapi
from kavach.domain.extract.ts_express import extract_express
from kavach.domain.values import CorsFact, EndpointDescriptor, FileFacts, SourceFile, UrlFact
from kavach.errors import AppError

_CORS_WILDCARD = re.compile(
    r"""origin\s*:\s*['"]\*['"]|allow_origins\s*=\s*\[\s*['"]\*['"]|Access-Control-Allow-Origin['"]?\s*[,:]\s*['"]\*['"]"""
    r"""|\bcors\(\s*\)|\bCORS\(\s*app\s*\)"""
)
_CREDENTIALS = re.compile(r"""credentials\s*:\s*true|allow_credentials\s*=\s*True|supports_credentials""")
_PLAIN_URL = re.compile(
    r"""['"](http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|host\.docker\.internal)[^'"\s]+)['"]"""
)


def extract_endpoints(file: SourceFile, language: Language | None = None) -> list[EndpointDescriptor]:
    lang = language or file.language
    if lang is Language.TYPESCRIPT:
        return extract_express(file)
    if lang is Language.PYTHON:
        return extract_fastapi(file)
    raise AppError("UNSUPPORTED_LANGUAGE")


def extract_file_facts(file: SourceFile) -> FileFacts:
    """File-level facts used by zero-trust policy rules (CORS wildcards, plain-text URLs)."""
    cors: list[CorsFact] = []
    urls: list[UrlFact] = []
    lines = strip_comments(file.text, file.language).splitlines()
    for i, line in enumerate(lines, start=1):
        s = line.lstrip()
        if s.startswith(("//", "#", "*")):
            continue
        if _CORS_WILDCARD.search(line):
            window = "\n".join(lines[max(0, i - 4) : i + 3])
            cors.append(CorsFact(line=i, with_credentials=bool(_CREDENTIALS.search(window)), snippet=s[:120]))
        m = _PLAIN_URL.search(line)
        if m:
            urls.append(UrlFact(line=i, url=m.group(1)[:200]))
    return FileFacts(path=file.path, cors_wildcards=tuple(cors), plaintext_urls=tuple(urls))
