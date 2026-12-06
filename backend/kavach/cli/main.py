"""`kavach` command line."""

from __future__ import annotations

import asyncio
import json
from typing import Annotated
from uuid import UUID

import typer
from rich.syntax import Syntax

from kavach.cli.render import console, findings_table
from kavach.cli.runtime import Runtime, open_runtime
from kavach.domain.enums import FindingStatus, Severity
from kavach.errors import AppError
from kavach.schemas.proxy import ProxyStartRequest
from kavach.schemas.scan import ScanRequest
from kavach.schemas.watch import WatchStartRequest

app = typer.Typer(
    name="kavach", no_args_is_help=True, add_completion=False,
    help="Local, privacy-first API security scanner. Nothing leaves this machine.",
)  # fmt: skip
PathArg = Annotated[str, typer.Argument(help="Project root")]


def _fail(err: AppError) -> typer.Exit:
    console.print(f"[red]error[/] {err.code}: {err}")
    return typer.Exit(2)


def _resolve_id(rt: Runtime, prefix: str) -> UUID:
    try:
        return UUID(prefix)
    except ValueError:
        pass
    page = rt.services.findings.list_findings(
        status=None, min_severity=None, min_confidence=0.0, endpoint_id=None, limit=100, cursor=None
    )
    hits = [f.id for f in page.items if str(f.id).startswith(prefix)]
    if len(hits) != 1:
        raise AppError("VALIDATION_FAILED", details={"id": f"'{prefix}' matches {len(hits)} findings"})
    return hits[0]


@app.command()
def scan(
    path: PathArg = ".",
    all_: Annotated[bool, typer.Option("--all", help="Also show low-confidence findings")] = False,
    as_json: Annotated[bool, typer.Option("--json", help="Machine-readable output")] = False,
    fail_on: Annotated[
        Severity, typer.Option(help="Exit 1 if an open finding is at least this severe")
    ] = Severity.HIGH,
) -> None:
    """Scan a project once and print open findings."""
    rt = open_runtime(path)
    try:
        res = rt.services.scan.scan(ScanRequest(full=True))
        page = rt.services.findings.list_findings(
            status=FindingStatus.OPEN, min_severity=None, min_confidence=0.0 if all_ else 0.5,
            endpoint_id=None, limit=100, cursor=None,
        )  # fmt: skip
    except AppError as err:
        raise _fail(err) from err
    finally:
        rt.close()
    if as_json:
        typer.echo(json.dumps([f.model_dump(mode="json") for f in page.items], indent=2))
    else:
        console.print(
            findings_table(
                page.items,
                f"{len(page.items)} open finding(s) ({res.run.files_scanned} files, {res.run.duration_ms} ms)",
            )
        )
        if not all_:
            console.print(
                "[dim]Showing confidence >= 0.5. Use --all to include low-confidence findings. * = auto-fixable[/]"
            )
    rank = list(Severity).index(fail_on)
    if any(list(Severity).index(f.severity) >= rank for f in page.items):
        raise typer.Exit(1)


@app.command()
def fix(
    finding_id: Annotated[str, typer.Argument(help="Finding id or unique prefix")],
    path: PathArg = ".",
    apply: Annotated[bool, typer.Option("--apply", help="Write the patch to disk")] = False,
) -> None:
    """Show (or apply) the template fix for a finding. Run `kavach scan` first."""
    rt = open_runtime(path)
    try:
        fid = _resolve_id(rt, finding_id)
        suggestion = rt.services.fixes.get_fix(fid)
        console.print(Syntax(suggestion.diff_text, "diff", theme="ansi_dark"))
        console.print(f"[dim]{suggestion.explanation}[/]")
        if apply:
            done = rt.services.fixes.apply_fix(fid)
            console.print(f"[green]applied[/] -> finding is now {done.finding.status.value}")
        else:
            console.print("Re-run with --apply to write this change.")
    except AppError as err:
        raise _fail(err) from err
    finally:
        rt.close()


@app.command()
def watch(path: PathArg = ".") -> None:
    """Watch the project and re-scan only the files you save."""
    rt = open_runtime(path)

    async def run() -> None:
        events = rt.services.watch.events()
        status = await rt.services.watch.start(WatchStartRequest())
        console.print(f"[green]watching[/] {status.root}  (Ctrl-C to stop)")
        async for ev in events:
            if ev.type == "finding_new":
                d = ev.data
                console.print(
                    f"[red]new[/] {d['severity']:>8} {d['rule']['key']} {d.get('file_path')}:{d.get('line_start')}"
                )
            elif ev.type == "finding_resolved":
                console.print(f"[green]resolved[/] {ev.data['id'][:8]}")
            elif ev.type == "scan_completed":
                console.print(f"[dim]scan: {ev.data['files']} file(s), {ev.data['open_total']} open[/]")

    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        console.print("stopped")
    except AppError as err:
        raise _fail(err) from err
    finally:
        rt.close()


@app.command()
def proxy(
    path: PathArg = ".",
    upstream: Annotated[str | None, typer.Option(help="Your local API, e.g. http://127.0.0.1:3000")] = None,
    port: Annotated[int | None, typer.Option(help="Port to listen on")] = None,
) -> None:
    """Run the local inspection proxy: learns normal payloads, flags anomalies."""
    rt = open_runtime(path)

    async def run() -> None:
        events = rt.services.watch.events()  # the proxy publishes anomalies on the same bus
        await asyncio.to_thread(rt.services.scan.scan, ScanRequest(full=True))
        st = await rt.services.proxy.start(ProxyStartRequest(upstream_url=upstream, listen_port=port))
        console.print(f"[green]proxy[/] 127.0.0.1:{st.listen_port} -> {st.upstream_url}  (Ctrl-C to stop)")
        try:
            async for ev in events:
                if ev.type == "finding_new" and ev.data.get("file_path") is None:
                    d = ev.data
                    console.print(
                        f"[red]anomaly[/] {d['rule']['key']} {d.get('endpoint')}: {'; '.join(d.get('reasons', []))}"
                    )
        finally:
            await rt.services.proxy.stop()

    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        console.print("stopped")
    except AppError as err:
        raise _fail(err) from err
    finally:
        rt.close()


@app.command()
def serve(path: PathArg = ".", port: Annotated[int, typer.Option(help="Control API port")] = 7878) -> None:
    """Run the control API on 127.0.0.1 (token in .kavach/token)."""
    from pathlib import Path

    import uvicorn

    from kavach.app import create_app
    from kavach.config import Settings

    root = Path(path).expanduser().resolve()
    (root / ".kavach").mkdir(parents=True, exist_ok=True)
    cfg = Settings(project_root=str(root), db_path=str(root / ".kavach" / "kavach.db"), port=port)
    uvicorn.run(create_app(cfg), host=cfg.host, port=cfg.port, log_level="warning")


from kavach.cli import differentiators  # noqa: E402  (registers verify-privacy, bench, eval)

differentiators.register(app)
