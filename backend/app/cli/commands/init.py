"""``unweb init`` — create the CLI configuration file."""

from __future__ import annotations

import platform
import sys

from .. import config as config_module
from ..output import console


def init() -> None:
    """Initialise the UnWeb CLI configuration file."""
    python_version = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    target = config_module.config_path()
    target.parent.mkdir(parents=True, exist_ok=True)

    if target.exists():
        console.print(f"[yellow]Configuration already exists at: {target}[/yellow]")
    else:
        target.write_text(config_module.default_config_text(), encoding="utf-8")
        target.chmod(0o600)
        console.print(f"[green]Configuration initialised at: {target}[/green]")

    console.print("\n[bold]UnWeb CLI initialisation complete[/bold]\n")
    console.print(f"  Python version:   {python_version}")
    console.print(f"  Operating system: {platform.system()} {platform.release()}")
    console.print(f"  Config directory: {target.parent}")
    console.print("\n  Next steps:")
    console.print("    1. Ensure your UnWeb backend is running")
    console.print("    2. Run:  unweb doctor")
    console.print("    3. Run:  unweb config set api.base_url http://127.0.0.1:8000")
    console.print("    4. Run:  unweb repo scan ./your-project --confirm-authorized")
    console.print("    5. Run:  unweb scan https://example.com --confirm-authorized\n")
