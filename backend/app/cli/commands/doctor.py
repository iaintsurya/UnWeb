"""``unweb doctor`` — diagnose the CLI installation and backend connectivity."""

from __future__ import annotations

import sys

import typer

from .. import config as config_module
from ..api_client import ApiClient, CliError
from ..output import console


def _check_installation() -> tuple[str, bool]:
    from importlib import metadata

    try:
        version = metadata.version("unweb")
    except metadata.PackageNotFoundError:
        return "not installed as a distribution", False
    return f"unweb {version}", True


def _check_api(client: ApiClient) -> list[tuple[str, str, bool]]:
    checks: list[tuple[str, str, bool]] = []
    for label, path in (
        ("Backend API", "/api/health"),
        ("API readiness", "/api/health/ready"),
        ("Browser worker", "/api/health/browser-worker"),
    ):
        try:
            payload = client.get(path, timeout=5.0)
        except CliError as exc:
            checks.append((label, f"unreachable: {exc}", False))
            continue
        status = "available"
        if isinstance(payload, dict):
            status = str(payload.get("status") or payload.get("ready") or "available")
        checks.append((label, status, True))
    return checks


def doctor() -> None:
    """Run diagnostics on the UnWeb CLI and the connected backend."""
    console.print("\n[bold]UnWeb doctor[/bold]\n")
    checks: list[tuple[str, str, bool]] = []

    python_version = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    checks.append(("Python version", python_version, sys.version_info >= (3, 11)))

    installation, installed = _check_installation()
    checks.append(("CLI installation", installation, installed))

    target = config_module.config_path()
    has_config = target.exists()
    checks.append(("Configuration file", str(target) if has_config else "missing", has_config))

    resolved = config_module.load_config()
    checks.append(("API base URL", f"{resolved.api_base_url} ({resolved.source})", True))

    for label, detail, ok in _check_api(ApiClient(resolved.api_base_url)):
        checks.append((label, detail, ok))

    for label, detail, ok in checks:
        status = "[green]OK[/green]" if ok else "[red]FAIL[/red]"
        console.print(f"  {status}  {label}: {detail}")

    passed = sum(1 for _, _, ok in checks if ok)
    total = len(checks)
    colour = "green" if passed == total else "red"
    console.print(f"\n[{colour}]({passed}/{total}) checks passed[/{colour}]")
    if passed != total:
        console.print("Run 'unweb init' to create configuration, then 'unweb doctor' for more detail.")
        raise typer.Exit(1)
