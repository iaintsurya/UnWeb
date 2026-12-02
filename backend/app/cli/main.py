"""Root Typer application for the UnWeb CLI.

The CLI exposes a nested command structure::

    unweb --help
    unweb --version
    unweb init
    unweb doctor
    unweb config show|get|set|validate
    unweb api health|status
    unweb repo scan
    unweb scan
    unweb worker status
    unweb targets list|challenge|verify|revoke
"""

from __future__ import annotations

import typer
from typer import Option

from .commands import api as api_commands
from .commands import config as config_commands
from .commands import doctor as doctor_commands
from .commands import init as init_commands
from .commands import repository as repository_commands
from .commands import targets as targets_commands
from .commands import website as website_commands
from .commands import worker as worker_commands
from .output import echo

__version__ = "0.2.0"

app = typer.Typer(
    name="unweb",
    help="Authorised web application security assessment platform.",
    add_completion=False,
    no_args_is_help=True,
)

config_app = typer.Typer(name="config", help="Inspect and update the CLI configuration.", no_args_is_help=True)
api_app = typer.Typer(name="api", help="Inspect the UnWeb backend API.", no_args_is_help=True)
repo_app = typer.Typer(name="repo", help="Repository analysis commands.", no_args_is_help=True)
worker_app = typer.Typer(name="worker", help="Browser worker commands.", no_args_is_help=True)
targets_app = typer.Typer(name="targets", help="Verified target authorisation commands.", no_args_is_help=True)


def _version_callback(value: bool) -> None:
    """Print the CLI version and exit."""
    if value:
        echo(f"unweb {__version__}")
        raise typer.Exit()


@app.callback()
def root(
    version: bool = Option(
        False,
        "--version",
        "-V",
        help="Show the CLI version and exit.",
        callback=_version_callback,
        is_eager=True,
    ),
) -> None:
    """UnWeb command-line interface."""


@app.command("init")
def init_command() -> None:
    """Create the CLI configuration file."""
    init_commands.init()


@app.command("doctor")
def doctor_command() -> None:
    """Diagnose the CLI installation and backend connectivity."""
    doctor_commands.doctor()


@app.command("scan")
def scan_command(
    url: str = typer.Argument(..., help="URL to scan."),
    max_pages: int = typer.Option(8, "--max-pages", help="Maximum pages to scan (1-30)."),
    target_id: str = typer.Option(None, "--target-id", help="Verified target ID for the hostname."),
    scope_path: list[str] = typer.Option(None, "--scope-path", help="Allowed path prefix; repeatable."),
    confirm_authorized: bool = typer.Option(
        False,
        "--confirm-authorized",
        help="Acknowledge that you own or are authorised to assess the target.",
    ),
    active_checks: bool = typer.Option(
        False,
        "--active-checks",
        help="Run one bounded unauthenticated CORS preflight probe.",
    ),
    base_url: str = typer.Option(None, "--base-url", help="Override the configured API base URL."),
) -> None:
    """Scan a website using the UnWeb API."""
    website_commands.scan(
        url=url,
        max_pages=max_pages,
        target_id=target_id,
        scope_paths=list(scope_path) if scope_path else None,
        confirm_authorized=confirm_authorized,
        active_checks=active_checks,
        base_url=base_url,
    )


@config_app.command("show")
def config_show_command() -> None:
    """Show the effective CLI configuration."""
    config_commands.show()


@config_app.command("get")
def config_get_command(key: str = typer.Argument(..., help="Configuration key, e.g. api.base_url.")) -> None:
    """Print a stored configuration value."""
    config_commands.get(key)


@config_app.command("set")
def config_set_command(
    key: str = typer.Argument(..., help="Configuration key, e.g. api.base_url."),
    value: str = typer.Argument(..., help="Configuration value."),
) -> None:
    """Set a configuration value."""
    config_commands.set_value(key, value)


@config_app.command("validate")
def config_validate_command() -> None:
    """Validate the stored configuration file."""
    config_commands.validate()


@api_app.command("health")
def api_health_command(
    base_url: str = typer.Option(None, "--base-url", help="Override the configured API base URL."),
) -> None:
    """Check the health of the UnWeb API."""
    api_commands.health(base_url)


@api_app.command("status")
def api_status_command(
    base_url: str = typer.Option(None, "--base-url", help="Override the configured API base URL."),
) -> None:
    """Check the status of the API and its dependencies."""
    api_commands.status(base_url)


@repo_app.command("scan")
def repo_scan_command(
    path: str = typer.Argument(..., help="Path to a repository directory or ZIP archive."),
    output_format: str = typer.Option("table", "--format", help="Output format: table, json or sarif."),
    fail_on: str = typer.Option(None, "--fail-on", help="Exit with code 5 when a finding meets this severity."),
    confirm_authorized: bool = typer.Option(
        False,
        "--confirm-authorized",
        help="Acknowledge that you own or are authorised to assess the repository.",
    ),
    base_url: str = typer.Option(None, "--base-url", help="Override the configured API base URL."),
) -> None:
    """Analyse a local repository for security findings."""
    repository_commands.scan(
        path=path,
        output_format=output_format,
        fail_on=fail_on,
        confirm_authorized=confirm_authorized,
        base_url=base_url,
    )


@worker_app.command("status")
def worker_status_command(
    base_url: str = typer.Option(None, "--base-url", help="Override the configured API base URL."),
) -> None:
    """Check the status of the browser-worker service."""
    worker_commands.status(base_url)


@targets_app.command("list")
def targets_list_command(
    base_url: str = typer.Option(None, "--base-url", help="Override the configured API base URL."),
    limit: int = typer.Option(50, "--limit", help="Maximum number of targets to list."),
) -> None:
    """List verified targets."""
    targets_commands.list_targets(base_url=base_url, limit=limit)


@targets_app.command("challenge")
def targets_challenge_command(
    hostname: str = typer.Argument(..., help="Hostname to verify."),
    ports: str = typer.Option("443,80", "--ports", help="Comma-separated TCP ports."),
    scope_path: str = typer.Option("/", "--scope-path", help="Comma-separated allowed path prefixes."),
    base_url: str = typer.Option(None, "--base-url", help="Override the configured API base URL."),
) -> None:
    """Create a DNS verification challenge."""
    targets_commands.create_challenge(hostname=hostname, ports=ports, scope_paths=scope_path, base_url=base_url)


@targets_app.command("verify")
def targets_verify_command(
    challenge_id: str = typer.Argument(..., help="Challenge ID returned when the challenge was created."),
    base_url: str = typer.Option(None, "--base-url", help="Override the configured API base URL."),
) -> None:
    """Verify a DNS challenge."""
    targets_commands.verify(challenge_id=challenge_id, base_url=base_url)


@targets_app.command("revoke")
def targets_revoke_command(
    target_id: str = typer.Argument(..., help="Target ID to revoke."),
    base_url: str = typer.Option(None, "--base-url", help="Override the configured API base URL."),
) -> None:
    """Revoke a verified target authorisation."""
    targets_commands.revoke(target_id=target_id, base_url=base_url)


app.add_typer(config_app, name="config")
app.add_typer(api_app, name="api")
app.add_typer(repo_app, name="repo")
app.add_typer(worker_app, name="worker")
app.add_typer(targets_app, name="targets")


def main() -> None:
    """Console script entry point."""
    app()


if __name__ == "__main__":
    main()
