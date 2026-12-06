from __future__ import annotations

from kavach.config import Settings
from kavach.integrations.parser.adapter import CachedTreeParser
from kavach.integrations.parser.parser_mock import MockTreeParser
from kavach.services.ports import TreeParser


def create_tree_parser(settings: Settings) -> TreeParser:
    return MockTreeParser() if settings.integration_mode == "mock" else CachedTreeParser()
