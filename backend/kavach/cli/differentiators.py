"""The three commands that prove the claims: `verify-privacy`, `bench` and `eval`."""

from __future__ import annotations

import asyncio
import random
import re
import resource
import shutil
import socket
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

import psutil
import typer
from rich.table import Table

from kavach.cli.render import console
from kavach.cli.runtime import open_runtime
from kavach.domain.anomaly import (
    BaselineData,
    Thresholds,
    combine_anomaly_signals,
    score_anomaly_stat,
    update_baseline,
)
from kavach.domain.extract import extract_endpoints, extract_file_facts
from kavach.domain.metrics import (
    BenchMeasurements,
    Budgets,
    EgressAttempt,
    LabeledFinding,
    check_budgets,
    compute_detection_metrics,
    evaluate_egress_log,
)
from kavach.domain.payload import collect_strings, detect_injection_patterns, infer_shape
from kavach.domain.policy import evaluate_policy, merge_policy, parse_policy_yaml
from kavach.domain.rules.catalog import RULES
from kavach.domain.rules.static import evaluate_static_rules
from kavach.domain.secrets import shannon_entropy
from kavach.domain.values import RawFinding
from kavach.schemas.proxy import ProxyStartRequest
from kavach.schemas.scan import ScanRequest
from kavach.schemas.watch import WatchStartRequest
from kavach.services.common import default_policy_text
from kavach.services.scan import collect_sources

_MARK = re.compile(r"(?://|#) expect: ([A-Z0-9, \-]+)$")
_EGRESS_LOG: list[EgressAttempt] = []
_RECORDING = False


def _audit(event: str, args: tuple[Any, ...]) -> None:
    if not _RECORDING:
        return
    if event == "socket.connect" and isinstance(args[1], tuple):
        _EGRESS_LOG.append(EgressAttempt(str(args[1][0]), int(args[1][1])))
    elif event in {"socket.getaddrinfo", "socket.gethostbyname"}:
        host = args[0]
        if isinstance(host, str | bytes):
            _EGRESS_LOG.append(EgressAttempt(host.decode() if isinstance(host, bytes) else host))


sys.addaudithook(_audit)  # audit hooks cannot be removed; `_RECORDING` gates it


def _record(on: bool) -> None:
    global _RECORDING
    _RECORDING = on


# ------------------------------------------------------------------ verify-privacy
def verify_privacy(
    path: Annotated[str, typer.Argument(help="Project to exercise")] = ".",
    allow: Annotated[str, typer.Option(help="Comma-separated extra hosts to allow")] = "",
) -> None:
    """Prove that nothing leaves this machine: run a real workload and audit every network attempt."""
    # 1. Canary: a deliberate off-box connection must be caught, or the check proves nothing.
    _EGRESS_LOG.clear()
    _record(True)
    try:
        s = socket.socket()
        s.settimeout(0.05)
        try:
            s.connect(("203.0.113.7", 443))  # TEST-NET-3: never routable
        except OSError:
            pass
        finally:
            s.close()
    finally:
        _record(False)
    canary_caught = not evaluate_egress_log(list(_EGRESS_LOG)).ok
    _EGRESS_LOG.clear()
    console.print(
        f"[{'green' if canary_caught else 'red'}]canary[/] off-box connection attempt is detected: {canary_caught}"
    )
    if not canary_caught:
        raise typer.Exit(2)

    # 2. Real workload.
    rt = open_runtime(path, db_path=str(Path(tempfile.mkdtemp(prefix="kavach-privacy-")) / "k.db"))
    steps: list[str] = []
    _record(True)
    try:
        res = rt.services.scan.scan(ScanRequest(full=True))
        steps.append(f"scan: {res.run.files_scanned} files, {res.open_total} findings")
        page = rt.services.findings.list_findings(
            status=None, min_severity=None, min_confidence=0.0, endpoint_id=None, limit=100, cursor=None
        )
        fixable = [f for f in page.items if f.fixable]
        if fixable:
            rt.services.fixes.get_fix(fixable[0].id)
            steps.append("fix proposal generated")
        rt.services.policy.validate_policy(default_policy_text())
        steps.append("policy validated")

        async def live() -> None:
            await rt.services.watch.start(WatchStartRequest())
            await asyncio.sleep(0.3)
            await rt.services.watch.stop()
            await rt.services.proxy.start(ProxyStartRequest(listen_port=_free_port()))
            await rt.services.proxy.stop()

        asyncio.run(live())
        steps.append("watcher and proxy started and stopped")
    finally:
        _record(False)
        rt.close()
    verdict = evaluate_egress_log(list(_EGRESS_LOG), [h.strip() for h in allow.split(",") if h.strip()])
    for s_ in steps:
        console.print(f"  [dim]{s_}[/]")
    console.print(f"network attempts observed: {len(_EGRESS_LOG)}")
    if verdict.ok:
        console.print("[bold green]PASS[/] zero egress: every connection stayed on this machine")
        return
    console.print("[bold red]FAIL[/] unexpected network destinations:")
    for v in verdict.violations:
        console.print(f"  {v.host}:{v.port}")
    raise typer.Exit(1)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


# ------------------------------------------------------------------ bench
def _synthetic_project(root: Path, files: int) -> None:
    for i in range(files):
        d = root / f"svc{i % 20}"
        d.mkdir(parents=True, exist_ok=True)
        (d / f"routes{i}.ts").write_text(
            "import express from 'express';\nconst app = express();\n"
            + "".join(
                f"app.get('/svc{i}/r{j}/:id', requireAuth, (req, res) => res.json({{ id: req.params.id, n: {j} }}));\n"
                for j in range(8)
            )
            + f"app.post('/svc{i}/create', requireAuth, (req, res) => res.json(req.body));\n"
        )


def _rss_mb() -> float:
    return float(psutil.Process().memory_info().rss) / 1_048_576


def bench(
    path: Annotated[
        str | None, typer.Argument(help="Project (default: a generated 200-file project)")
    ] = None,
    files: Annotated[int, typer.Option(help="Files in the generated project")] = 200,
    runs: Annotated[int, typer.Option(help="Incremental scans to time")] = 30,
) -> None:
    """Measure the resource budget: idle RSS/CPU, peak RSS, incremental scan p95."""
    tmp = Path(tempfile.mkdtemp(prefix="kavach-bench-"))
    root = Path(path).resolve() if path else tmp / "proj"
    if not path:
        _synthetic_project(root, files)
    rt = open_runtime(str(root), db_path=str(tmp / "bench.db"))
    budgets = Budgets(idle_rss_mb=rt.settings.idle_rss_mb, peak_rss_mb=rt.settings.peak_rss_mb)
    try:
        t0 = time.perf_counter()
        full = rt.services.scan.scan(ScanRequest(full=True))
        console.print(
            f"full scan: {full.run.files_scanned} files in {time.perf_counter() - t0:.2f}s, {full.open_total} findings"
        )
        target = next(p for p in root.rglob("*") if p.suffix in {".ts", ".py"})
        rel = target.relative_to(root).as_posix()
        original = target.read_text()
        timings: list[float] = []
        for i in range(runs):
            target.write_text(original + f"\n// edit {i}\n")
            started = time.perf_counter()
            rt.services.scan.scan(ScanRequest(paths=[rel]))
            timings.append((time.perf_counter() - started) * 1000)
        target.write_text(original)
        p95 = sorted(timings)[max(0, int(len(timings) * 0.95) - 1)]

        async def idle() -> tuple[float, float]:
            await rt.services.watch.start(WatchStartRequest())
            await asyncio.sleep(1.0)
            proc = psutil.Process()
            proc.cpu_percent(None)
            await asyncio.sleep(3.0)
            cpu = proc.cpu_percent(None)
            rss = _rss_mb()
            await rt.services.watch.stop()
            return rss, cpu

        rss, cpu = asyncio.run(idle())
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024  # KiB on Linux
        report = check_budgets(
            BenchMeasurements(round(p95, 1), round(rss, 1), round(peak, 1), round(cpu, 2)), budgets
        )
    finally:
        rt.close()
        shutil.rmtree(tmp, ignore_errors=True)
    t = Table(title="Resource budget")
    for head in ("measure", "limit", "value", "result"):
        t.add_column(head)
    for chk in report.checks:
        t.add_row(chk.name, f"{chk.limit:g}", f"{chk.value:g}", "[green]ok[/]" if chk.ok else "[red]OVER[/]")
    console.print(t)
    if not report.passed:
        raise typer.Exit(1)


# ------------------------------------------------------------------ eval
def _labels(text: str, path: str) -> list[LabeledFinding]:
    out: list[LabeledFinding] = []
    for i, line in enumerate(text.splitlines(), start=1):
        m = _MARK.search(line)
        if m:
            out += [LabeledFinding(path, k.strip(), i) for k in m.group(1).split(",")]
    return out


def _static_eval(corpus: Path) -> tuple[Table, float, float]:
    policy = merge_policy(parse_policy_yaml(default_policy_text()), None, datetime.now(UTC))
    static_rules = [r for r in RULES if r.kind.value == "static"]
    expected: list[LabeledFinding] = []
    actual: list[RawFinding] = []
    for app_dir in sorted(p for p in corpus.iterdir() if p.is_dir()):
        sources, _, _ = collect_sources(app_dir, None, 1_048_576)
        for src in sources:
            path = f"{app_dir.name}/{src.path}"
            labelled = type(src)(path, src.language, src.text)
            expected += _labels(src.text, path)
            eps = extract_endpoints(labelled)
            actual += evaluate_static_rules(eps, labelled, static_rules)
            actual += evaluate_policy(eps, [extract_file_facts(labelled)], policy)
    metrics = compute_detection_metrics(expected, actual)
    t = Table(title=f"Static + policy detection ({len(expected)} labelled findings)")
    for c in ("rule", "tp", "fp", "fn", "precision", "recall"):
        t.add_column(c)
    for k in sorted(metrics, key=lambda x: (x == "TOTAL", x)):
        m = metrics[k]
        t.add_row(k, str(m.tp), str(m.fp), str(m.fn), f"{m.precision:.2f}", f"{m.recall:.2f}")
    return t, metrics["TOTAL"].precision, metrics["TOTAL"].recall


def _anomaly_eval(seed: int = 42) -> tuple[Table, float, float]:
    rnd = random.Random(seed)  # noqa: S311 - seeded for a reproducible benchmark, not for security
    th = Thresholds()

    def normal(i: int) -> dict[str, Any]:
        return {"name": f"user{rnd.randint(0, 9999)}", "age": rnd.randint(18, 80),
                "email": f"u{rnd.randint(0, 9999)}@example.com", "tags": ["a"] * rnd.randint(0, 3)}  # fmt: skip

    def features(body: dict[str, Any]) -> tuple[Any, float, float]:
        import json

        raw = json.dumps(body, sort_keys=True)
        return infer_shape(body), float(len(raw)), shannon_entropy(raw)

    base = BaselineData()
    for i in range(50):
        shape, size, ent = features(normal(i))
        base = update_baseline(base, shape, size, ent)

    def flagged(body: dict[str, Any]) -> bool:
        shape, size, ent = features(body)
        stat = score_anomaly_stat(base, shape, size, ent)
        hits = detect_injection_patterns(list(shape.keys), collect_strings(body))
        return combine_anomaly_signals(stat, None, hits, th).is_anomalous

    attacks: list[dict[str, Any]] = []
    for i in range(40):
        b = normal(i)
        kind = i % 4
        if kind == 0:
            b["is_admin"] = True  # mass assignment
        elif kind == 1:
            b["age"] = "18 OR 1=1"  # type confusion + injection
        elif kind == 2:
            b["name"] = "x'; DROP TABLE users;--"
        else:
            b["email"] = {"$ne": None}  # nosql operator
        attacks.append(b)
    normals = [normal(i) for i in range(400)]
    fp = sum(flagged(b) for b in normals)
    tp = sum(flagged(b) for b in attacks)
    tpr, fpr = tp / len(attacks), fp / len(normals)
    t = Table(title="Payload anomaly detection (50-sample baseline, strict-diff fallback detector)")
    for c in ("set", "n", "flagged", "rate"):
        t.add_column(c)
    t.add_row("attacks", str(len(attacks)), str(tp), f"{tpr:.2f} (detection rate)")
    t.add_row("normal", str(len(normals)), str(fp), f"{fpr:.3f} (false-positive rate)")
    return t, tpr, fpr


def eval_(
    corpus: Annotated[str, typer.Argument(help="Directory of labelled apps")] = "eval/corpus",
    min_precision: Annotated[float, typer.Option()] = 0.9,
    min_recall: Annotated[float, typer.Option()] = 0.9,
    max_fpr: Annotated[float, typer.Option(help="Max anomaly false-positive rate")] = 0.02,
) -> None:
    """Score the detectors against labelled apps (`// expect: RULE` markers) and synthetic traffic."""
    root = Path(corpus)
    if not root.is_dir():
        console.print(f"[red]corpus not found:[/] {root}")
        raise typer.Exit(2)
    st, precision, recall = _static_eval(root)
    at, tpr, fpr = _anomaly_eval()
    console.print(st)
    console.print(at)
    ok = precision >= min_precision and recall >= min_recall and tpr >= min_recall and fpr <= max_fpr
    console.print(
        f"[{'bold green' if ok else 'bold red'}]{'PASS' if ok else 'FAIL'}[/] precision {precision:.2f} (>= {min_precision}), "
        f"recall {recall:.2f} (>= {min_recall}), anomaly detection {tpr:.2f}, false positives {fpr:.3f} (<= {max_fpr})"
    )
    if not ok:
        raise typer.Exit(1)


def register(app: typer.Typer) -> None:
    app.command("verify-privacy")(verify_privacy)
    app.command("bench")(bench)
    app.command("eval")(eval_)


__all__ = ["register"]
