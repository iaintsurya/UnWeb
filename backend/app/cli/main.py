"""UnWeb CLI main module.

Exports the Typer application instance for the unweb CLI entry point.
"""

from app.cli.__init__ import app

# Re-export for convenience
__all__ = ["app"]