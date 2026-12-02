"""``unweb scan`` — run a website scan through the UnWeb API."""

from __future__ import annotations

import typer

from .. import config as config_module
from ..api_client import ApiClient, CliError
from ..output import console, severity_label, summary_line
from ..severity import severity_counts


def _confirm_authorization(confirmed: bool, url: str) -> None:
    """Require an explicit authorisation acknowledgement before scanning."""
    if confirmed:
        return
    console.print("[bold]Website authorisation required[/bold]")
    console.print(f"You must own or be explicitly authorised to assess {url}.")
    console.print("Re-run with --confirm-authorized to acknowledge this.")
    raise typer.Exit(2)


def scan(
    url: str,
    max_pages: int = 8,
    target_id: str | None = None,
    scope_paths: list[str] | None = None,
    confirm_authorized: bool = False,
    active_checks: bool = False,
    base_url: str | None = None,
) -> None:
    """Scan a website using the UnWeb API."""
    if max_pages < 1 or max_pages > 30:
        console.print("[red]--max-pages must be between 1 and 30.[/red]")
        raise typer.Exit(2)

    _confirm_authorization(confirm_authorized, url)

    resolved = config_module.load_config(base_url=base_url)
    client = ApiClient(resolved.api_base_url)
    payload: dict[str, object] = {
        "url": url,
        "max_pages": max_pages,
        "authorised": True,
        "active_checks": active_checks,
    }
    paths = [path for path in (scope_paths or []) if path.strip()]
    if paths:
        payload["scope_paths"] = paths
    if target_id:
        payload["target_id"] = target_id

    try:
        result = client.post_json("/api/scans", payload, timeout=180.0)
    except CliError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(exc.exit_code) from exc

    if not isinstance(result, dict):
        console.print("[red]The API returned an unexpected scan response.[/red]")
        raise typer.Exit(1)

    findings = result.get("findings", []) or []
    counts = severity_counts(findings)

    console.print(f"\n[bold]Scan: {result.get('requested_url', url)}[/bold]")
    console.print(f"  Scan ID:       {result.get('id', 'unknown')}")
    console.print(f"  Status code:   {result.get('status_code', 'N/A')}")
    console.print(f"  Pages analysed: {len(result.get('pages', []) or [])}")
    console.print(f"  Findings:      {len(findings)}")
    console.print(f"  {summary_line(counts)}")

    if findings:
        from rich.table import Table

        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("#", style="cyan", width=5)
        table.add_column("Title", style="white", min_width=30)
        table.add_column("Severity", justify="center", width=12)
        table.add_column("Confidence", justify="center", width=12)
        for index, finding in enumerate(findings[:20]):
            severity = str(finding.get("severity") or "info")
            confidence = str(finding.get("confidence") or "medium")
            table.add_row(str(index + 1), str(finding.get("title", ""))[:50], severity_label(severity), confidence[:10])
        if len(findings) > 20:
            table.add_row("", f"... and {len(findings) - 20} more findings", "", "")
        console.print(table)
    else:
        console.print("[green]No findings.[/green]")
