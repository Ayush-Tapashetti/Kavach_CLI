from __future__ import annotations

from kavach.config import Settings
from kavach.integrations.watcher.adapter import WatchfilesWatcher
from kavach.integrations.watcher.watcher_mock import MockFileWatcher
from kavach.services.ports import FileWatcher


def create_file_watcher(settings: Settings) -> FileWatcher:
    return MockFileWatcher() if settings.integration_mode == "mock" else WatchfilesWatcher()
