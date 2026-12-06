from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from kavach.config import Settings
from kavach.storage.session import init_db
from sqlalchemy import Engine
from sqlmodel import Session


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(db_path=str(tmp_path / "test.db"), log_level="error")


@pytest.fixture
def engine(tmp_path: Path) -> Iterator[Engine]:
    eng = init_db(str(tmp_path / "unit.db"))
    yield eng
    eng.dispose()


@pytest.fixture
def session(engine: Engine) -> Iterator[Session]:
    with Session(engine) as s:
        yield s


@pytest.fixture(autouse=True)
def _no_external_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Zero-network suites: any connection to a non-loopback address fails the test (loopback is allowed)."""
    import socket
    import sys

    real = socket.socket.connect

    def guard(self: socket.socket, address: object) -> None:
        host = address[0] if isinstance(address, tuple) else None
        if host is not None and str(host) not in {"127.0.0.1", "::1", "localhost"}:
            sys.audit("socket.connect", self, address)  # keep audit-based detectors (verify-privacy) working
            raise OSError(f"Network access is blocked in tests: {host}")
        real(self, address)  # type: ignore[arg-type]

    monkeypatch.setattr(socket.socket, "connect", guard)
