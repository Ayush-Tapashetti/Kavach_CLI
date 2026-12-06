"""Tree-sitter adapter with a small content-keyed cache so unchanged files are not reparsed."""

from __future__ import annotations

import hashlib
from collections import OrderedDict
from typing import Any

from kavach.domain.enums import Language
from kavach.domain.parsing import parse
from kavach.errors import AppError


class CachedTreeParser:
    def __init__(self, max_entries: int = 128) -> None:
        self._cache: OrderedDict[tuple[str, str], Any] = OrderedDict()
        self._max = max_entries
        self.hits = 0
        self.misses = 0

    def parse(self, language: Language, source: bytes) -> Any:
        key = (language.value, hashlib.sha1(source, usedforsecurity=False).hexdigest())
        if key in self._cache:
            self._cache.move_to_end(key)
            self.hits += 1
            return self._cache[key]
        self.misses += 1
        try:
            tree = parse(language, source)
        except Exception as err:  # noqa: BLE001 - tree-sitter raises assorted native errors
            raise AppError("PARSE_FAILED", details={"language": language.value}) from err
        self._cache[key] = tree
        if len(self._cache) > self._max:
            self._cache.popitem(last=False)
        return tree
