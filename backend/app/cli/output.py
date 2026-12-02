"""Terminal output helpers for the UnWeb CLI.

All user-facing output honours the ``NO_COLOR`` environment variable and keeps
machine-readable output (JSON, SARIF) on stdout while diagnostics go to
stderr.
"""

from __future__ import annotations

import os
import sys

from rich.console import Console
from rich.table import Table

#: Severity to Rich colour mapping used across CLI output.
SEVERITY_COLOURS: dict[str, str] = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "green",
    "info": "blue",
}


def _no_color() -> bool:
    """Return whether colour output is disabled."""
    value = os.environ.get("NO_COLOR")
    if value is not None and value != "":
        return True
    return os.environ.get("TERM", "") == "dumb"


def make_console(stderr: bool = False) -> Console:
    """Create a Rich console honouring ``NO_COLOR`` and ``TERM=dumb``."""
    return Console(
        stderr=stderr,
        no_color=_no_color(),
        force_terminal=None if not _no_color() else False,
        width=120,
        soft_wrap=False,
    )


#: The shared console used for regular command output.
console = make_console()
#: The shared console used for diagnostics.
error_console = make_console(stderr=True)


def echo(message: str = "") -> None:
    """Write a plain line to stdout."""
    sys.stdout.write(f"{message}\n")


def warn(message: str) -> None:
    """Write a warning to stderr."""
    error_console.print(f"[yellow]{message}[/yellow]")


def fail(message: str) -> None:
    """Write an error to stderr."""
    error_console.print(f"[red]{message}[/red]")


def severity_label(severity: str) -> str:
    """Return a colourised severity label."""
    key = (severity or "info").strip().lower()
    colour = SEVERITY_COLOURS.get(key, "white")
    return f"[{colour}]{key}[/{colour}]"


def findings_table(
    findings: list[dict],
    severity_counts: dict[str, int],
    repository: str,
    files_scanned: int = 0,
    bytes_scanned: int = 0,
    skipped_files: int = 0,
    truncated: bool = False,
    limit: int = 50,
) -> Table:
    """Build the findings summary table used by repository and website scans."""
    table = Table(
        title=f"UnWeb Repository Analysis: {repository}",
        box=Table.box.ROUNDED,
        show_header=True,
        header_style="bold magenta",
    )
    table.add_column("ID", style="cyan", width=6)
    table.add_column("Title", style="white", min_width=40)
    table.add_column("Severity", justify="center", width=12)
    table.add_column("Confidence", justify="center", width=12)
    table.add_column("Path", style="blue", min_width=20)
    table.add_column("Line", justify="right", width=8)

    for index, finding in enumerate(findings[:limit]):
        severity = (finding.get("severity") or "info").strip().lower()
        title = str(finding.get("title") or "Unnamed finding")[:60]
        path = str(finding.get("path") or "unknown")[:40]
        line = str(finding.get("line") if finding.get("line") is not None else "N/A")
        confidence = str(finding.get("confidence") or "medium")[:10]
        table.add_row(str(index + 1), title, severity_label(severity), confidence, path, line)

    if len(findings) > limit:
        table.add_row("", "", "", "", f"... showing first {limit} of {len(findings)} findings", "")
    table.add_row("", "", "", "", f"total: {sum(severity_counts.values())} findings", "")
    return table


def summary_line(severity_counts: dict[str, int]) -> str:
    """Return a one-line severity summary."""
    parts = [f"{severity.upper()}: {severity_counts.get(severity, 0)}" for severity in ("critical", "high", "medium", "low", "info")]
    return " | ".join(parts)
