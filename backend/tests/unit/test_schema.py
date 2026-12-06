"""07d: the committed migration, the SQLModel models and a freshly migrated database all agree."""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

from kavach.storage import models  # noqa: F401
from kavach.storage.session import init_db
from sqlalchemy import inspect
from sqlmodel import SQLModel

ROOT = Path(__file__).parents[3]


def test_committed_migration_matches_models() -> None:
    sys.path.insert(0, str(ROOT / "backend" / "scripts"))
    try:
        import gen_migration

        committed = gen_migration.OUT.read_text(encoding="utf-8")
        assert gen_migration.render() == committed, "run python backend/scripts/gen_migration.py"
    finally:
        sys.path.pop(0)


def test_fresh_database_has_every_table_column_and_index(tmp_path: Path) -> None:
    engine = init_db(str(tmp_path / "s.db"))
    insp = inspect(engine)
    assert set(insp.get_table_names()) >= {t.name for t in SQLModel.metadata.sorted_tables}
    for table in SQLModel.metadata.sorted_tables:
        assert {c["name"] for c in insp.get_columns(table.name)} == {c.name for c in table.columns}, (
            table.name
        )
        assert {i["name"] for i in insp.get_indexes(table.name)} >= {i.name for i in table.indexes}, (
            table.name
        )
    engine.dispose()


def test_migrations_are_idempotent_and_versioned(tmp_path: Path) -> None:
    path = str(tmp_path / "s.db")
    init_db(path).dispose()
    init_db(path).dispose()  # second start must be a no-op
    version = sqlite3.connect(path).execute("PRAGMA user_version").fetchone()[0]
    assert version >= 1


def test_foreign_keys_are_enforced(tmp_path: Path) -> None:
    engine = init_db(str(tmp_path / "s.db"))
    with engine.connect() as c:
        assert c.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1
        assert c.exec_driver_sql("PRAGMA journal_mode").scalar() == "wal"
    engine.dispose()
