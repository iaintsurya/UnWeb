"""Deterministic, explainable risk prioritisation.

The scanner severity of a finding is never changed.  Risk prioritisation is a
separate layer that produces a priority score, a priority band and a list of
reasons explaining exactly why a finding was prioritised.

Every input is evidence that the product actually stores.  No CVSS score is
invented and no exploitation is claimed unless the stored record supports it.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

#: Base score contributed by the original scanner severity.
SEVERITY_WEIGHT: dict[str, int] = {
    "critical": 50,
    "high": 35,
    "medium": 20,
    "low": 8,
    "info": 0,
}

#: Additional score contributed by the confidence in the observation.
CONFIDENCE_WEIGHT: dict[str, int] = {
    "high": 12,
    "medium": 7,
    "low": 2,
}

#: Additional score contributed by the validation state.
VALIDATION_WEIGHT: dict[str, int] = {
    "validated": 18,
    "observed": 8,
    "suspected": 4,
    "inconclusive": 0,
    "not_observed": 0,
    "not_tested": 0,
}

#: Additional score when the finding affects an internet reachable target.
EXPOSURE_WEIGHT: dict[str, int] = {
    "internet": 10,
    "internal": 4,
    "unknown": 0,
}

#: Additional score when the affected asset has been marked as important.
ASSET_IMPORTANCE_WEIGHT: dict[str, int] = {
    "critical": 12,
    "high": 8,
    "medium": 4,
    "low": 1,
    "none": 0,
}

#: Additional score when exploitation evidence is actually present.
EXPLOITABILITY_WEIGHT: dict[str, int] = {
    "demonstrated": 20,
    "partial": 10,
    "none": 0,
}

#: Additional score for each scan the finding has persisted across.
PERSISTENCE_WEIGHT_PER_SCAN = 4
#: Maximum number of persistence increments that are counted.
MAX_PERSISTENCE_SCORE = 12

#: The upper bound of each priority band.
PRIORITY_BANDS: tuple[tuple[str, int], ...] = (
    ("critical", 80),
    ("high", 60),
    ("medium", 35),
    ("low", 15),
    ("informational", 0),
)

#: Validation states that represent confirmed evidence of a condition.
CONFIRMED_VALIDATION_STATES = {"validated", "observed"}


def _get(finding: Any, key: str, default: Any = None) -> Any:
    if isinstance(finding, Mapping):
        return finding.get(key, default)
    return getattr(finding, key, default)


def _severity(finding: Any) -> str:
    severity = str(_get(finding, "severity", "info") or "info").strip().lower()
    return severity if severity in SEVERITY_WEIGHT else "info"


def _confidence(finding: Any) -> str:
    confidence = str(_get(finding, "confidence", "low") or "low").strip().lower()
    return confidence if confidence in CONFIDENCE_WEIGHT else "low"


def _validation_state(finding: Any) -> str:
    state = str(_get(finding, "validation_state", "inconclusive") or "inconclusive").strip().lower()
    return state if state in VALIDATION_WEIGHT else "inconclusive"


def _exposure(finding: Any) -> str:
    """Return the exposure class of the affected asset.

    Exposure is only known when the caller supplies it, either on the finding
    or through the asset context.  It is never guessed.
    """
    raw = _get(finding, "exposure", None)
    if raw is None:
        raw = _get(finding, "asset_exposure", None)
    value = str(raw or "unknown").strip().lower()
    return value if value in EXPOSURE_WEIGHT else "unknown"


def _asset_importance(finding: Any) -> str:
    """Return the importance class of the affected asset."""
    raw = _get(finding, "asset_importance", None)
    value = str(raw or "none").strip().lower()
    return value if value in ASSET_IMPORTANCE_WEIGHT else "none"


def _exploitability(finding: Any) -> str:
    """Return the level of exploitation evidence that is actually stored.

    Exploitability is only recognised when the record carries explicit
    evidence.  The scanner severity alone is never treated as proof of
    exploitability.
    """
    raw = _get(finding, "exploitability", None)
    if raw is None:
        evidence = str(_get(finding, "evidence", "") or "").lower()
        if "exploit" in evidence and "not exploitable" not in evidence:
            return "partial"
        return "none"
    value = str(raw).strip().lower()
    return value if value in EXPLOITABILITY_WEIGHT else "none"


def _has_exploit_evidence(finding: Any) -> bool:
    """Return whether the record carries real exploitation evidence."""
    state = _validation_state(finding)
    if state != "validated":
        return False
    exploitability = _exploitability(finding)
    return exploitability in {"demonstrated", "partial"}


def _persistence_count(finding: Any) -> int:
    """Return how many scans the finding has been observed in."""
    raw = _get(finding, "persistence_count", None)
    if raw is None:
        raw = _get(finding, "seen_in_scans", None)
    try:
        count = int(raw)
    except (TypeError, ValueError):
        return 0
    return max(0, count)


def priority_band(score: int) -> str:
    """Return the priority band for a numeric score."""
    for name, threshold in PRIORITY_BANDS:
        if score >= threshold:
            return name
    return "informational"


def prioritise_finding(finding: Any) -> dict[str, Any]:
    """Return the priority score, band and reasons for a single finding.

    The original scanner severity is preserved untouched in ``severity``.
    """
    severity = _severity(finding)
    confidence = _confidence(finding)
    validation_state = _validation_state(finding)
    exposure = _exposure(finding)
    importance = _asset_importance(finding)
    exploitability = _exploitability(finding)
    persistence = _persistence_count(finding)

    score = 0
    reasons: list[str] = []

    severity_score = SEVERITY_WEIGHT[severity]
    score += severity_score
    reasons.append(f"Scanner severity is {severity} (contributes {severity_score}).")

    confidence_score = CONFIDENCE_WEIGHT[confidence]
    score += confidence_score
    reasons.append(f"Observation confidence is {confidence} (contributes {confidence_score}).")

    validation_score = VALIDATION_WEIGHT[validation_state]
    score += validation_score
    reasons.append(f"Validation state is {validation_state} (contributes {validation_score}).")

    if exposure != "unknown":
        exposure_score = EXPOSURE_WEIGHT[exposure]
        score += exposure_score
        reasons.append(f"The affected asset is {exposure} reachable (contributes {exposure_score}).")
    else:
        reasons.append("The exposure of the affected asset is not established, so no exposure score was applied.")

    if importance != "none":
        importance_score = ASSET_IMPORTANCE_WEIGHT[importance]
        score += importance_score
        reasons.append(f"The affected asset is marked {importance} importance (contributes {importance_score}).")

    if _has_exploit_evidence(finding):
        exploitability_score = EXPLOITABILITY_WEIGHT[exploitability]
        score += exploitability_score
        reasons.append(f"Exploitation evidence is recorded as {exploitability} (contributes {exploitability_score}).")
    else:
        reasons.append("No exploitation evidence is recorded, so no exploitation score was applied.")

    if persistence > 1:
        persistence_score = min(MAX_PERSISTENCE_SCORE, (persistence - 1) * PERSISTENCE_WEIGHT_PER_SCAN)
        score += persistence_score
        reasons.append(f"The finding has persisted across {persistence} scans (contributes {persistence_score}).")
    elif persistence == 1:
        reasons.append("The finding was only observed in a single scan, so no persistence score was applied.")

    if validation_state in {"suspected", "inconclusive", "not_tested"}:
        reasons.append(
            "The finding is an unconfirmed observation, so the priority reflects likelihood rather than confirmed impact."
        )

    return {
        "priority_score": score,
        "priority_band": priority_band(score),
        "severity": severity,
        "original_severity": severity,
        "confidence": confidence,
        "validation_state": validation_state,
        "exposure": exposure,
        "asset_importance": importance,
        "exploitability": exploitability,
        "persistence_count": persistence,
        "reasons": reasons,
    }


def prioritise_findings(findings: Sequence[Any]) -> list[dict[str, Any]]:
    """Return prioritised findings ordered by descending priority.

    The original severity is preserved on every entry and the ordering is
    stable: findings with the same score keep their original relative order.
    """
    prioritised: list[dict[str, Any]] = []
    for index, finding in enumerate(findings or []):
        result = prioritise_finding(finding)
        result["finding"] = finding
        result["original_severity"] = result["severity"]
        result["_order"] = index
        prioritised.append(result)
    prioritised.sort(key=lambda item: (-item["priority_score"], item["_order"]))
    for item in prioritised:
        item.pop("_order", None)
    return prioritised


def filter_by_band(findings: Sequence[Any], minimum_band: str) -> list[dict[str, Any]]:
    """Return only the findings whose priority band is at or above a band."""
    order = [name for name, _ in PRIORITY_BANDS]
    wanted = str(minimum_band or "").strip().lower()
    if wanted not in order:
        return []
    threshold = order.index(wanted)
    selected: list[dict[str, Any]] = []
    for entry in prioritise_findings(findings):
        band = entry["priority_band"]
        if band in order and order.index(band) <= threshold:
            selected.append(entry)
    return selected
