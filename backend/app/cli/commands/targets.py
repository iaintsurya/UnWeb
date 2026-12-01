"""``unweb targets`` — manage verified target authorisations."""

from __future__ import annotations

import typer

from .. import config as config_module
from ..api_client import ApiClient, CliError
from ..output import console


def _client(base_url: str | None) -> ApiClient:
    resolved = config_module.load_config(base_url=base_url)
    return ApiClient(resolved.api_base_url)


def list_targets(base_url: str | None = None, limit: int = 50) -> None:
    """List the verified targets owned by the authenticated user."""
    client = _client(base_url)
    try:
        payload = client.get("/api/targets", params={"limit": limit}, timeout=15.0)
    except CliError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(exc.exit_code) from exc

    items = payload.get("items", []) if isinstance(payload, dict) else []
    if not items:
        console.print("[yellow]No verified targets.[/yellow]")
        console.print("Create a verification challenge with: unweb targets challenge <hostname>")
        return

    from rich.table import Table

    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("Target ID", style="cyan", min_width=20)
    table.add_column("Hostname", style="white", min_width=20)
    table.add_column("Ports", justify="center", width=14)
    table.add_column("Expires", style="dim", min_width=24)
    for item in items:
        table.add_row(
            str(item.get("target_id", "")),
            str(item.get("hostname", "")),
            ",".join(str(port) for port in item.get("ports", []) or []),
            str(item.get("expires_at", "")),
        )
    console.print(table)


def create_challenge(
    hostname: str,
    ports: str = "443,80",
    scope_paths: str = "/",
    base_url: str | None = None,
) -> None:
    """Create a DNS verification challenge for a hostname."""
    parsed_ports: list[int] = []
    for part in ports.split(","):
        candidate = part.strip()
        if not candidate:
            continue
        try:
            parsed_ports.append(int(candidate))
        except ValueError as exc:
            console.print(f"[red]Invalid port '{candidate}'. Ports must be numbers.[/red]")
            raise typer.Exit(2) from exc
    if not parsed_ports:
        console.print("[red]At least one port is required.[/red]")
        raise typer.Exit(2)

    paths = [path.strip() for path in scope_paths.split(",") if path.strip()] or ["/"]
    client = _client(base_url)
    try:
        payload = client.post_json(
            "/api/targets/challenges",
            {"hostname": hostname, "ports": parsed_ports, "scope_paths": paths},
            timeout=15.0,
        )
    except CliError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(exc.exit_code) from exc

    if not isinstance(payload, dict):
        console.print("[red]The API returned an unexpected challenge response.[/red]")
        raise typer.Exit(1)

    console.print("[bold]Target verification challenge[/bold]\n")
    console.print(f"  Challenge ID: {payload.get('challenge_id', '')}")
    console.print(f"  Hostname:     {payload.get('hostname', hostname)}")
    console.print(f"  Record name:  {payload.get('record_name', '')}")
    console.print(f"  Record type:  {payload.get('record_type', 'TXT')}")
    console.print(f"  Record value: {payload.get('record_value', '')}")
    console.print(f"  Expires at:   {payload.get('expires_at', '')}")
    console.print(f"\n{payload.get('instructions', '')}")
    console.print(f"\nVerify with: unweb targets verify {payload.get('challenge_id', '')}")


def verify(challenge_id: str, base_url: str | None = None) -> None:
    """Verify a DNS challenge and activate the target authorisation."""
    client = _client(base_url)
    try:
        payload = client.post_json(f"/api/targets/challenges/{challenge_id}/verify", {}, timeout=30.0)
    except CliError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(exc.exit_code) from exc

    if isinstance(payload, dict):
        console.print("[green]Target verified.[/green]")
        console.print(f"  Target ID: {payload.get('target_id', '')}")
        console.print(f"  Hostname:  {payload.get('hostname', '')}")
        console.print(f"  Expires:   {payload.get('expires_at', '')}")
    else:
        console.print("[green]Target verified.[/green]")


def revoke(target_id: str, base_url: str | None = None) -> None:
    """Revoke a verified target authorisation."""
    client = _client(base_url)
    try:
        client.post_json(f"/api/targets/{target_id}/revoke", {}, timeout=15.0)
    except CliError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(exc.exit_code) from exc
    console.print(f"[green]Target revoked:[/green] {target_id}")
