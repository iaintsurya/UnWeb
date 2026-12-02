"""UnWeb CLI — Authorised web application security assessment command-line tool.

The implementation is split into focused modules:

``config``
    Configuration discovery, parsing and atomic persistence.
``api_client``
    Shared HTTP client and API error handling.
``output``
    Terminal rendering helpers that honour ``NO_COLOR``.
``severity``
    Severity ranking and threshold evaluation.
``sarif``
    SARIF 2.1.0 generation.
``archive``
    Repository archive creation and validation.
``commands``
    The individual Typer command implementations.
"""

from __future__ import annotations

from .main import __version__, app, main

__all__ = ["__version__", "app", "main"]
