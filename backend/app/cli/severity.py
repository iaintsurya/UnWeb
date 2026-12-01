"""Severity ranking and threshold helpers for the UnWeb CLI."""

from __future__ import annotations

#: Severity ranking.  Higher numbers are more severe.
SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

#: Every severity the CLI understands, ordered from least to most severe.
SUPPORTED_SEVERITIES: tuple[str, ...] = ("info", "low", "medium", "high", "critical")


class SeverityError(ValueError):
    """Raised when an unknown severity threshold is requested."""


def normalise_severity(severity: str) -> str:
    """Normalise a severity string, defaulting to ``info`` for unknown values."""
    candidate = (severity or "").strip().lower()
    return candidate if candidate in SEVERITY_RANK else "info"


def severity_rank(severity: str) -> int:
    """Return the numeric rank of a severity string."""
    return SEVERITY_RANK[normalise_severity(severity)]


def validate_threshold(threshold: str) -> str:
    """Validate and normalise a ``--fail-on`` threshold."""
    candidate = (threshold or "").strip().lower()
    if candidate not in SEVERITY_RANK:
        supported = ", ".join(SUPPORTED_SEVERITIES)
        raise SeverityError(f"Unknown severity '{threshold}'. Supported severities: {supported}.")
    return candidate


def meets_threshold(severity: str, threshold: str) -> bool:
    """Return whether ``severity`` is at least as severe as ``threshold``.

    ``critical`` matches only critical findings, ``high`` matches critical and
    high, ``medium`` matches critical, high and medium, ``low`` matches
    critical, high, medium and low, and ``info`` matches every severity.
    """
    return severity_rank(severity) >= severity_rank(validate_threshold(threshold))


def severity_counts(findings: list[dict]) -> dict[str, int]:
    """Count findings per severity, always returning every supported key."""
    counts = {severity: 0 for severity in SUPPORTED_SEVERITIES}
    for finding in findings:
        severity = normalise_severity(finding.get("severity", "info"))
        counts[severity] += 1
    return counts


def first_matching(findings: list[dict], threshold: str) -> dict | None:
    """Return the first finding that meets ``threshold``, or ``None``."""
    for finding in findings:
        if meets_threshold(finding.get("severity", "info"), threshold):
            return finding
    return None
