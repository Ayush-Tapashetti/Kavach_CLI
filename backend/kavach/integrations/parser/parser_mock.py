from __future__ import annotations

from typing import Any

from kavach.domain.enums import Language
from kavach.errors import AppError


class MockTreeParser:
    def __init__(self) -> None:
        self.fail_next = False
        self.calls = 0

    def parse(self, language: Language, source: bytes) -> Any:
        self.calls += 1
        if self.fail_next:
            self.fail_next = False
            raise AppError("PARSE_FAILED")
        return {"language": language.value, "size": len(source)}
