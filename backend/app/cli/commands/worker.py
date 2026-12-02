"""``unweb worker`` — inspect the browser worker service."""

from __future__ import annotations

import typer

from .. import config as config_module
from ..api_client import ApiClient, CliError
from ..output import console


def status(base_url: str | None = None) -> None:
    """Check the status of the browser-worker component."""
    resolved = config_module.load_config(base_url=base_url)
    client = ApiClient(resolved.api_base_url)
    try:
        payload = client.get("/api/health/browser-worker", timeout=10.0)
    except CliError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(exc.exit_code) from exc

    console.print("[bold]Browser worker status[/bold]")
    if isinstance(payload, dict):
        worker_status = str(payload.get("status", "unknown"))
        console.print(f"  Status:   {worker_status}")
        console.print(f"  Service:  {payload.get('service', 'unweb-browser-worker')}")
        if worker_status == "online":
            console.print(f"  Heartbeat TTL: {payload.get('heartbeat_ttl_seconds', 'N/A')} seconds")
        elif worker_status == "offline":
            console.print("[red]The browser worker is offline.[/red]")
        elif worker_status == "not_configured":
            console.print("[yellow]The browser worker is not configured (no shared queue configured).[/yellow]")
    else:
        console.print(f"  {payload}")
