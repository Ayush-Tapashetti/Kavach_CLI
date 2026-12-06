"""Fuzz the running API against openapi.yaml with Schemathesis (mock integrations, throwaway project)."""

from __future__ import annotations

import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="kavach-contract-"))
    shutil.copytree(ROOT / "backend/tests/fixtures/express_vulnerable", tmp / "proj" / "api")
    port = free_port()
    server = subprocess.Popen(  # noqa: S603
        [PY, "-c",
         "import uvicorn;from kavach.app import create_app;from kavach.config import Settings;"
         f"c=Settings(project_root={str(tmp / 'proj')!r},db_path={str(tmp / 'd' / 'k.db')!r},integration_mode='mock',log_level='error');"
         f"uvicorn.run(create_app(c),host='127.0.0.1',port={port},log_level='error')"],
        cwd=ROOT,
    )  # fmt: skip
    try:
        for _ in range(100):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1)  # noqa: S310
                break
            except OSError:
                time.sleep(0.1)
        token = (tmp / "d" / "token").read_text().strip()
        cmd = [
            str(Path(PY).parent / "schemathesis"), "run", str(ROOT / "backend/openapi.yaml"),
            "--url", f"http://127.0.0.1:{port}", "-H", f"X-Kavach-Token: {token}",
            "--max-examples", "25", "--exclude-operation-id", "streamWatchEvents",
            "--phases", "examples,coverage,fuzzing",
            "--exclude-checks", "positive_data_acceptance",  # free-form strings (cursor, yaml, paths) are schema-valid but domain-validated: 422 is the documented answer
        ]  # fmt: skip
        return subprocess.run(cmd, cwd=ROOT).returncode  # noqa: S603
    finally:
        server.terminate()
        server.wait(10)
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
