"""Security change detection between two scans.

This module compares the evidence records produced by two scans and classifies
the difference between them.

Two rules govern the whole module:

1. A finding is identified by a *stable fingerprint* built from the fields
   that describe what was checked and where.  The human readable title and
   description are deliberately excluded, because a reworded title must not
   make a finding look new.
2. A finding is never reported as *resolved* just because it is missing from
   the newer scan.  It is only resolved when the newer scan is known to be
   complete.  If the newer scan was truncated, errored or otherwise
   incomplete, the finding is reported as *uncertain* instead.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

#: The attributes that are compared when deciding whether a finding changed.
CHANGED_ATTRIBUTES = ("severity", "confidence", "validation_state", "evidence", "impact")

#: Attributes that are only used for reporting and never for identity.
NON_IDENTITY_ATTRIBUTES = ("title", "description", "remediation", "scanner_version", "observed_at")


def _get(finding: Any, key: str, default: Any = None) -> Any:
    if isinstance(finding, Mapping):
        return finding.get(key, default)
    return getattr(finding, key, default)


def _normalise_location(location: Any) -> dict[str, Any]:
    """Return a stable, comparable representation of a finding location."""
    if not isinstance(location, Mapping):
        return {"kind": "unknown", "value": str(location or "")}
    kind = str(location.get("kind") or "unknown")
    if kind == "file":
        path = str(location.get("path") or "").replace("\\", "/").lstrip("./")
        result: dict[str, Any] = {"kind": "file", "path": path}
        line = location.get("line")
        if isinstance(line, int) and line > 0:
            result["line"] = line
        return result
    if kind == "url":
        value = str(location.get("value") or "")
        return {"kind": "url", "value": value.rstrip("/").lower()}
    return {key: location.get(key) for key in sorted(location) if key != "column"}


def _normalise_target(target: Any) -> str:
    """Return a stable representation of a finding target."""
    return str(target or "").strip().rstrip("/").lower()


def finding_fingerprint(finding: Any) -> str:
    """Return a stable fingerprint for a finding.

    The fingerprint is derived from the source, the check identifier, the
    normalised target and the normalised location.  Titles, descriptions,
    remediation text and scanner versions are excluded so that editorial
    changes never turn a persistent finding into a new one.

    The returned value is prefixed with ``unw_`` and is safe to persist and
    compare across scans.
    """
    source = str(_get(finding, "source", "") or "")
    check_id = str(_get(finding, "check_id", "") or _get(finding, "id", "") or "")
    target = _normalise_target(_get(finding, "target", ""))
    location = _normalise_location(_get(finding, "location", None))

    if not check_id:
        # Legacy findings without a check identifier fall back to the title so
        # they can still be tracked, but the title is normalised aggressively.
        check_id = re.sub(r"[^a-z0-9]+", "-", str(_get(finding, "title", "")).lower()).strip("-")

    identity = json.dumps(
        {"source": source, "check_id": check_id, "target": target, "location": location},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return "unw_" + hashlib.sha256(identity).hexdigest()[:24]


def _material_attributes(finding: Any) -> dict[str, Any]:
    """Return the attributes that are compared when detecting a change."""
    attributes: dict[str, Any] = {}
    for name in CHANGED_ATTRIBUTES:
        value = _get(finding, name, None)
        if isinstance(value, str):
            value = value.strip()
        attributes[name] = value
    return attributes


def _describe_change(before: Any, after: Any) -> list[dict[str, Any]]:
    """Return the list of attributes that differ between two findings."""
    changes: list[dict[str, Any]] = []
    previous = _material_attributes(before)
    current = _material_attributes(after)
    for name in CHANGED_ATTRIBUTES:
        if previous[name] != current[name]:
            changes.append(
                {
                    "attribute": name,
                    "previous": previous[name],
                    "current": current[name],
                }
            )
    return changes


class ScanCompleteness:
    """Describes how complete a scan was.

    A scan is only considered complete when the caller states that it ran to
    completion without truncation.  Anything else is treated as incomplete,
    which prevents findings from being falsely reported as resolved.
    """

    def __init__(self, complete: bool, reason: str = "") -> None:
        self.complete = complete
        self.reason = reason

    @classmethod
    def complete_scan(cls) -> "ScanCompleteness":
        """Return a completeness marker for a scan that finished cleanly."""
        return cls(True, "")

    @classmethod
    def incomplete_scan(cls, reason: str = "the scan did not complete") -> "ScanCompleteness":
        """Return a completeness marker for a scan that did not finish cleanly."""
        return cls(False, reason)

    @classmethod
    def from_report(cls, report: Mapping[str, Any]) -> "ScanCompleteness":
        """Derive completeness from a stored repository report."""
        if report.get("truncated"):
            return cls.incomplete_scan("the scan was truncated")
        if report.get("error"):
            return cls.incomplete_scan("the scan reported an error")
        return cls.complete_scan()

    def __bool__(self) -> bool:
        return self.complete


def _index(findings: Sequence[Any]) -> dict[str, Any]:
    """Index findings by their fingerprint."""
    indexed: dict[str, Any] = {}
    for finding in findings or []:
        fingerprint = finding_fingerprint(finding)
        # The first occurrence wins so that a duplicated finding does not
        # shadow the original.
        indexed.setdefault(fingerprint, finding)
    return indexed


def compare_scans(
    current_findings: Sequence[Any],
    baseline_findings: Sequence[Any],
    *,
    current_complete: bool = True,
    baseline_complete: bool = True,
    current_reason: str = "",
    baseline_reason: str = "",
) -> dict[str, Any]:
    """Compare two sets of findings and classify the difference.

    The result contains the following lists:

    ``new``
        Findings that are present in the current scan and absent from the
        baseline.
    ``resolved``
        Findings that were present in the baseline and are absent from a
        complete current scan.
    ``persistent``
        Findings present in both scans with no material change.
    ``changed``
        Findings present in both scans whose material attributes differ.
    ``reopened``
        Findings that were absent from a complete baseline and present again
        in the current scan.
    ``uncertain``
        Baseline findings that are absent from the current scan when the
        current scan is not known to be complete.
    """
    current_index = _index(current_findings)
    baseline_index = _index(baseline_findings)

    new: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    persistent: list[dict[str, Any]] = []
    resolved: list[dict[str, Any]] = []
    reopened: list[dict[str, Any]] = []
    uncertain: list[dict[str, Any]] = []

    for fingerprint, finding in current_index.items():
        if fingerprint not in baseline_index:
            entry = {"fingerprint": fingerprint, "finding": finding}
            if baseline_complete:
                new.append(entry)
            else:
                # Without a complete baseline we cannot tell whether this is a
                # genuinely new finding or one the baseline simply missed.
                entry["reason"] = baseline_reason or "the baseline scan is incomplete"
                uncertain.append(entry)
            continue

        baseline_finding = baseline_index[fingerprint]
        differences = _describe_change(baseline_finding, finding)
        if differences:
            changed.append(
                {
                    "fingerprint": fingerprint,
                    "finding": finding,
                    "previous": baseline_finding,
                    "changes": differences,
                }
            )
        else:
            persistent.append({"fingerprint": fingerprint, "finding": finding})

    for fingerprint, finding in baseline_index.items():
        if fingerprint in current_index:
            continue
        if current_complete:
            resolved.append({"fingerprint": fingerprint, "finding": finding})
        else:
            uncertain.append(
                {
                    "fingerprint": fingerprint,
                    "finding": finding,
                    "reason": current_reason or "the current scan is incomplete",
                }
            )

    # A finding that was absent from a complete baseline and present now is a
    # reopened finding rather than a new one when it was previously resolved.
    if baseline_complete:
        for entry in list(new):
            fingerprint = entry["fingerprint"]
            history = entry.get("previously_resolved")
            if history:
                reopened.append(entry)
                new.remove(entry)

    return {
        "new": new,
        "resolved": resolved,
        "persistent": persistent,
        "changed": changed,
        "reopened": reopened,
        "uncertain": uncertain,
        "summary": {
            "new": len(new),
            "resolved": len(resolved),
            "persistent": len(persistent),
            "changed": len(changed),
            "reopened": len(reopened),
            "uncertain": len(uncertain),
            "current_complete": current_complete,
            "baseline_complete": baseline_complete,
        },
    }


def mark_reopened(
    comparison: dict[str, Any],
    previously_resolved_fingerprints: Sequence[str],
) -> dict[str, Any]:
    """Move findings whose fingerprint was previously resolved into ``reopened``.

    ``previously_resolved_fingerprints`` should contain the fingerprints of
    findings that a previous comparison reported as resolved.  A finding in the
    ``new`` list whose fingerprint appears there has been fixed and has now
    returned, so it is reported as reopened instead of new.
    """
    resolved_before = set(previously_resolved_fingerprints or [])
    if not resolved_before:
        return comparison
    new_entries = comparison.get("new", [])
    reopened_entries = comparison.get("reopened", [])
    remaining = []
    for entry in new_entries:
        if entry.get("fingerprint") in resolved_before:
            entry = dict(entry)
            entry["previously_resolved"] = True
            reopened_entries.append(entry)
        else:
            remaining.append(entry)
    comparison["new"] = remaining
    comparison["reopened"] = reopened_entries
    comparison.setdefault("summary", {})["new"] = len(remaining)
    comparison["summary"]["reopened"] = len(reopened_entries)
    return comparison


def finding_history(
    scans: Sequence[Mapping[str, Any]],
) -> dict[str, int]:
    """Count how many scans each fingerprint appeared in.

    ``scans`` is a sequence of mappings with a ``findings`` key.  The result
    maps a fingerprint to the number of scans it was observed in, which is the
    persistence signal used by risk prioritisation.
    """
    history: dict[str, int] = {}
    for scan in scans or []:
        seen: set[str] = set()
        for finding in scan.get("findings", []) or []:
            seen.add(finding_fingerprint(finding))
        for fingerprint in seen:
            history[fingerprint] = history.get(fingerprint, 0) + 1
    return history
