"""``unweb repo scan`` — analyse a local repository through the UnWeb API."""

from __future__ import annotations

import tempfile
from pathlib import Path

import typer

from .. import config as config_module
from ..api_client import ApiClient, CliError
from ..archive import ArchiveError, ArchiveSummary, create_archive, is_zip_path, validate_zip_archive
from ..output import console, echo, findings_table, summary_line
from ..sarif import render_sarif
from ..severity import SeverityError, first_matching, severity_counts, validate_threshold


def _confirm_authorization(confirmed: bool, target: str) -> None:
    """Require an explicit authorisation acknowledgement before scanning."""
    if confirmed:
        return
    console.print("[bold]Repository authorisation required[/bold]")
    console.print(f"You must own or be explicitly authorised to assess {target}.")
    console.print("Re-run with --confirm-authorized to acknowledge this.")
    raise typer.Exit(2)


def _stream_upload(client: ApiClient, archive_path: Path, filename: str) -> dict:
    """Stream a ZIP archive from disk to the repository scan endpoint."""
    headers = {
        "Content-Type": "application/zip",
        "X-UnWeb-Authorised": "true",
        "X-Repository-Filename": filename,
    }
    with archive_path.open("rb") as handle:
        payload = client.post_bytes("/api/repository-scans", handle.read(), headers=headers, timeout=300.0)
    if not isinstance(payload, dict):
        raise CliError("The API returned an unexpected repository scan response.", 1)
    return payload


def _report(result: dict, output_format: str, repository: str) -> None:
    findings = result.get("findings", []) or []
    counts = severity_counts(findings)
    if output_format == "json":
        echo(
            __import__("json").dumps(
                {
                    "repository": repository,
                    "scanner_version": result.get("scanner_version", "0.2.0"),
                    "findings": findings,
                    "dependency_inventory": result.get("dependency_inventory", []),
                    "route_inventory": result.get("route_inventory", []),
                    "files_scanned": result.get("files_scanned", 0),
                    "bytes_scanned": result.get("bytes_scanned", 0),
                    "skipped_files": result.get("skipped_files", 0),
                    "truncated": result.get("truncated", False),
                },
                indent=2,
            )
        )
        return
    if output_format == "sarif":
        echo(render_sarif(findings, repository))
        return

    table = findings_table(
        findings,
        counts,
        repository,
        files_scanned=result.get("files_scanned", 0),
        bytes_scanned=result.get("bytes_scanned", 0),
        skipped_files=result.get("skipped_files", 0),
        truncated=bool(result.get("truncated", False)),
    )
    console.print(table)
    console.print(f"\n{summary_line(counts)}")
    console.print(f"[dim]Total: {sum(counts.values())} findings[/dim]")


def scan(
    path: str,
    output_format: str = "table",
    fail_on: str | None = None,
    confirm_authorized: bool = False,
    base_url: str | None = None,
) -> None:
    """Analyse a local repository checkout or ZIP archive for security findings."""
    if output_format not in {"table", "json", "sarif"}:
        console.print(f"[red]Unknown output format '{output_format}'. Use table, json or sarif.[/red]")
        raise typer.Exit(2)

    threshold = None
    if fail_on:
        try:
            threshold = validate_threshold(fail_on)
        except SeverityError as exc:
            console.print(f"[red]{exc}[/red]")
            raise typer.Exit(2) from exc

    source = Path(path).expanduser()
    if not source.exists():
        console.print(f"[red]Path does not exist: {path}[/red]")
        raise typer.Exit(2)

    _confirm_authorization(confirm_authorized, str(source))

    resolved = config_module.load_config(base_url=base_url)
    client = ApiClient(resolved.api_base_url)

    if is_zip_path(source):
        try:
            summary = validate_zip_archive(source)
        except ArchiveError as exc:
            console.print(f"[red]{exc}[/red]")
            raise typer.Exit(2) from exc
        console.print(f"[dim]Uploading {summary.path.name} ({summary.size_bytes / 1024:.0f} KB, {summary.file_count} files)[/dim]")
        try:
            result = _stream_upload(client, summary.path, summary.path.name)
        except CliError as exc:
            console.print(f"[red]{exc}[/red]")
            raise typer.Exit(exc.exit_code) from exc
        repository = str(result.get("repository") or source.stem)
    elif source.is_dir():
        with tempfile.TemporaryDirectory(prefix="unweb-cli-") as workdir:
            destination = Path(workdir) / "repository.zip"
            try:
                summary = create_archive(source, destination)
            except ArchiveError as exc:
                console.print(f"[red]{exc}[/red]")
                raise typer.Exit(2) from exc
            console.print(
                f"[dim]Archiving {summary.file_count} files ({summary.size_bytes / 1024:.0f} KB) and uploading[/dim]"
            )
            try:
                result = _stream_upload(client, summary.path, f"{source.name}.zip")
            except CliError as exc:
                console.print(f"[red]{exc}[/red]")
                raise typer.Exit(exc.exit_code) from exc
            repository = str(result.get("repository") or source.name)
    else:
        console.print(f"[red]Path must be a directory or a ZIP archive: {path}[/red]")
        raise typer.Exit(2)

    findings = result.get("findings", []) or []
    _report(result, output_format, repository)

    if threshold:
        match = first_matching(findings, threshold)
        if match is not None:
            console.print(
                f"[red]Threshold met:[/red] {match.get('severity', 'info')} finding '{match.get('title', 'unnamed')}'"
            )
            raise typer.Exit(5)


__all__ = ["scan", "ArchiveSummary"]
