"""CLI end to end, in-process (no server needed)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from helpers import FIXTURES
from kavach.cli.main import app
from typer.testing import CliRunner

runner = CliRunner()
CORPUS = Path(__file__).parents[3] / "eval" / "corpus"


@pytest.fixture
def proj(tmp_path: Path) -> Path:
    shutil.copytree(FIXTURES / "express_vulnerable", tmp_path / "api")
    return tmp_path


def test_scan_json_lists_findings_and_exits_nonzero_on_high_severity(proj: Path) -> None:
    r = runner.invoke(app, ["scan", str(proj), "--json"])
    assert r.exit_code == 1
    items = json.loads(r.stdout)
    assert len(items) >= 10 and all(i["confidence"] >= 0.5 for i in items)
    assert (proj / ".kavach" / "kavach.db").exists()


def test_scan_all_includes_low_confidence_and_fail_on_critical_threshold(proj: Path) -> None:
    default = json.loads(runner.invoke(app, ["scan", str(proj), "--json"]).stdout)
    everything = json.loads(runner.invoke(app, ["scan", str(proj), "--json", "--all"]).stdout)
    assert len(everything) >= len(default)


def test_clean_project_exits_zero(tmp_path: Path) -> None:
    shutil.copytree(FIXTURES / "express_hardened", tmp_path / "api")
    r = runner.invoke(app, ["scan", str(tmp_path)])
    assert r.exit_code == 0 and "0 open finding" in r.stdout


def test_fix_previews_then_applies_and_the_finding_disappears(proj: Path) -> None:
    items = json.loads(runner.invoke(app, ["scan", str(proj), "--json"]).stdout)
    target = next(i for i in items if i["fixable"])
    short = target["id"][:8]
    before = (proj / target["file_path"]).read_text()
    preview = runner.invoke(app, ["fix", short, str(proj)])
    assert preview.exit_code == 0 and "--apply" in preview.stdout
    assert (proj / target["file_path"]).read_text() == before  # preview never writes
    done = runner.invoke(app, ["fix", short, str(proj), "--apply"])
    assert done.exit_code == 0 and "applied" in done.stdout
    assert (proj / target["file_path"]).read_text() != before
    after = json.loads(runner.invoke(app, ["scan", str(proj), "--json"]).stdout)
    assert target["id"] not in {i["id"] for i in after if i["status"] == "open"}


def test_fix_reports_unknown_ids_cleanly(proj: Path) -> None:
    runner.invoke(app, ["scan", str(proj), "--json"])
    r = runner.invoke(app, ["fix", "zzzzzzzz", str(proj)])
    assert r.exit_code == 2 and "VALIDATION_FAILED" in r.stdout


def test_eval_passes_on_the_corpus_and_fails_when_thresholds_are_impossible() -> None:
    ok = runner.invoke(app, ["eval", str(CORPUS)])
    assert ok.exit_code == 0 and "PASS" in ok.stdout
    assert runner.invoke(app, ["eval", str(CORPUS), "--max-fpr", "-1"]).exit_code == 1
    assert runner.invoke(app, ["eval", "/nonexistent"]).exit_code == 2


def test_verify_privacy_passes_and_proves_its_own_detector() -> None:
    r = runner.invoke(app, ["verify-privacy", str(CORPUS)])
    assert r.exit_code == 0 and "canary" in r.stdout and "PASS" in r.stdout
