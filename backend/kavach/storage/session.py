"""Engine, migrations and sessions for the local SQLite store."""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, event, text
from sqlalchemy.pool import StaticPool
from sqlmodel import Session, create_engine

from kavach.log import get_logger

log = get_logger("db")
MIGRATIONS_DIR = Path(__file__).parent / "migrations"


def make_engine(db_path: str) -> Engine:
    """Create the engine. `:memory:` is supported for tests (single shared connection)."""
    if db_path == ":memory:":
        engine = create_engine(
            "sqlite+pysqlite:///:memory:", poolclass=StaticPool, connect_args={"check_same_thread": False}
        )
    else:
        path = Path(db_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        engine = create_engine(f"sqlite+pysqlite:///{path}", connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _pragmas(dbapi_conn: sqlite3.Connection, _rec: Any) -> None:
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")  # SQLite ignores FKs unless asked
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA synchronous=NORMAL")
        cur.execute("PRAGMA busy_timeout=3000")
        cur.close()

    return engine


def migration_files() -> list[tuple[int, Path]]:
    files = sorted(MIGRATIONS_DIR.glob("[0-9][0-9][0-9][0-9]_*.sql"))
    return [(int(f.name[:4]), f) for f in files]


def apply_migrations(engine: Engine) -> int:
    """Apply numbered .sql files above PRAGMA user_version. Returns the resulting version."""
    raw = engine.raw_connection()
    try:
        current = int(raw.execute("PRAGMA user_version").fetchone()[0])
        for version, path in migration_files():
            if version <= current:
                continue
            log.info("applying migration", extra={"version": version, "file": path.name})
            raw.executescript(path.read_text(encoding="utf-8"))
            raw.execute(f"PRAGMA user_version={version}")
            raw.commit()
            current = version
        return current
    finally:
        raw.close()


def connect_with_retry(engine: Engine, attempts: int = 5) -> None:
    for i in range(1, attempts + 1):
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return
        except Exception as exc:
            log.warning("database not ready", extra={"attempt": i, "err": type(exc).__name__})
            if i == attempts:
                raise
            time.sleep(0.2 * 2**i)


def init_db(db_path: str) -> Engine:
    engine = make_engine(db_path)
    connect_with_retry(engine)
    apply_migrations(engine)
    return engine


def check_database(engine: Engine) -> bool:
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


def session_scope(engine: Engine) -> Iterator[Session]:
    with Session(engine) as session:
        yield session
