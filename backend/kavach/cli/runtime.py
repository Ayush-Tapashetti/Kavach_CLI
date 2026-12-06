"""Shared CLI plumbing: open the project's local database and build services in-process."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import Engine

from kavach.composition import build_services
from kavach.config import Settings
from kavach.routers.common import Services
from kavach.storage.session import init_db


@dataclass
class Runtime:
    settings: Settings
    engine: Engine
    services: Services
    root: Path

    def close(self) -> None:
        self.engine.dispose()


def open_runtime(path: str, *, db_path: str | None = None, **overrides: object) -> Runtime:
    root = Path(path).expanduser().resolve()
    db = db_path or str(root / ".kavach" / "kavach.db")
    Path(db).parent.mkdir(parents=True, exist_ok=True)
    settings = Settings(db_path=db, project_root=str(root), log_level="error", **overrides)  # type: ignore[arg-type]
    engine = init_db(db)
    return Runtime(settings, engine, build_services(engine, settings), root)
