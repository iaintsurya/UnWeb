"""Severity ranking and counting shared by the backend services.

The CLI has its own copy under ``app/cli/severity.py`` because the CLI must
work without importing the FastAPI application.  This module is the backend
copy used by the risk prioritisation and posture services.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

#: Severity ranking.  Higher numbers are more severe.
SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

#: Every severity the platform understands, ordered from least to most severe.
SUPPORTED_SEVERITIES: tuple[str, ...] = ("info", "low", "medium", "high", "critical")


def _get(finding: Any, key: str, default: Any = None) -> Any:
    if isinstance(finding, Mapping):
        return finding.get(key, default)
    return getattr(finding, key, default)


def normalise_severity(severity: Any) -> str:
    """Normalise a severity string, defaulting to ``info`` for unknown values."""
    candidate = str(severity or "").strip().lower()
    return candidate if candidate in SEVERITY_RANK else "info"


def severity_rank(severity: Any) -> int:
    """Return the numeric rank of a severity string."""
    return SEVERITY_RANK[normalise_severity(severity)]


def severity_counts(findings: Sequence[Any]) -> dict[str, int]:
    """Count findings per severity, always returning every supported key."""
    counts = {severity: 0 for severity in SUPPORTED_SEVERITIES}
    for finding in findings or []:
        counts[normalise_severity(_get(finding, "severity", "info"))] += 1
    return counts
