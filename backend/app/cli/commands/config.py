"""``unweb config`` — inspect and update the CLI configuration."""

from __future__ import annotations

import typer

from .. import config as config_module
from ..output import console, echo


def show() -> None:
    """Show the effective UnWeb CLI configuration."""
    target = config_module.config_path()
    if not target.exists():
        console.print("[yellow]No configuration found.[/yellow]")
        console.print("Run 'unweb init' to create the configuration file.")
        raise typer.Exit(2)

    resolved = config_module.load_config()
    stored = config_module.stored_values(target)
    console.print("[bold]UnWeb CLI configuration[/bold]\n")
    console.print(f"  File: {target}")
    for key in sorted(config_module.SUPPORTED_KEYS):
        stored_value = stored.get(key, "(not set)")
        effective = resolved.values.get(key, resolved.api_base_url)
        console.print(f"  {key}")
        console.print(f"    stored:  {stored_value}")
        console.print(f"    active:  {effective}")
    console.print("")
    console.print(f"  The active value comes from: {resolved.source}")


def get(key_path: str) -> None:
    """Print a single configuration value from the configuration file."""
    try:
        value = config_module.get_value(key_path)
    except config_module.ConfigError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(2) from exc
    echo(value)


def set_value(key_path: str, value: str) -> None:
    """Set a single configuration value and persist it atomically."""
    try:
        target = config_module.set_value(key_path, value)
    except config_module.ConfigError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(2) from exc
    console.print(f"[green]Configuration updated:[/green] {key_path} = \"{value}\"")
    console.print(f"[dim]Saved to {target}[/dim]")


def validate() -> None:
    """Validate the stored configuration file."""
    problems = config_module.validate()
    if problems:
        for problem in problems:
            console.print(f"[red]{problem}[/red]")
        raise typer.Exit(2)
    console.print(f"[green]Configuration is valid:[/green] {config_module.config_path()}")
