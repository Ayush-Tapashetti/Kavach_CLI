"""Rich rendering helpers."""

from __future__ import annotations

from rich.console import Console
from rich.table import Table

from kavach.domain.enums import Severity
from kavach.schemas.findings import FindingResponse

console = Console()
SEV_STYLE = {
    Severity.CRITICAL: "bold red", Severity.HIGH: "red", Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan", Severity.INFO: "dim",
}  # fmt: skip


def findings_table(items: list[FindingResponse], title: str = "Findings") -> Table:
    t = Table(title=title, show_lines=False)
    for col in ("id", "severity", "conf", "rule", "where", "message"):
        t.add_column(col, overflow="fold")
    for f in items:
        loc = f"{f.file_path}:{f.line_start}" if f.file_path else "(runtime)"
        t.add_row(
            str(f.id)[:8], f"[{SEV_STYLE[f.severity]}]{f.severity.value}[/]", f"{f.confidence:.2f}",
            f.rule.key + (" *" if f.fixable else ""), loc, f.message,
        )  # fmt: skip
    return t
