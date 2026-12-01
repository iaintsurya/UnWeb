"""``unweb api`` — inspect the UnWeb backend API."""

from __future__ import annotations

import typer

from .. import config as config_module
from ..api_client import ApiClient, CliError
from ..output import console


def _client(base_url: str | None) -> ApiClient:
    resolved = config_module.load_config(base_url=base_url)
    return ApiClient(resolved.api_base_url)


def health(base_url: str | None = None) -> None:
    """Check the health of the UnWeb API."""
    client = _client(base_url)
    try:
        payload = client.get("/api/health", timeout=10.0)
    except CliError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(exc.exit_code) from exc
    console.print("[bold]API health[/bold]")
    if isinstance(payload, dict):
        console.print(f"  Status:  {payload.get('status', 'unknown')}")
        console.print(f"  Service: {payload.get('service', 'unweb-api')}")
        console.print(f"  Version: {payload.get('version', 'unknown')}")
    else:
        console.print(f"  {payload}")


def status(base_url: str | None = None) -> None:
    """Check the full status of the UnWeb API and its dependencies."""
    client = _client(base_url)
    console.print("[bold]UnWeb API status[/bold]\n")
    for label, path in (
        ("API", "/api/health"),
        ("Readiness", "/api/health/ready"),
        ("Browser worker", "/api/health/browser-worker"),
    ):
        try:
            payload = client.get(path, timeout=10.0)
        except CliError as exc:
            console.print(f"  {label:<16} unavailable ({exc})")
            continue
        if isinstance(payload, dict):
            detail = payload.get("status") or payload.get("ready") or "unknown"
            service = payload.get("service", "")
            console.print(f"  {label:<16} {detail} {f'({service})' if service else ''}".rstrip())
            if label == "Browser worker" and payload.get("status") == "online":
                console.print(f"  {'Heartbeat TTL':<16} {payload.get('heartbeat_ttl_seconds', 'N/A')} seconds")
        else:
            console.print(f"  {label:<16} {payload}")
