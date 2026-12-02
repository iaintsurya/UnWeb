"""Explainable security findings.

Every explanation is derived from the fields the scanner actually stored.  When
the stored record does not support a statement, the explanation says so
explicitly rather than guessing.

The distinction that matters most here is between a *confirmed* finding, where
the stored record validates the condition, and an *uncertain observation*,
where the scanner only saw a signal.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

#: Validation states that represent a confirmed condition.
CONFIRMED_STATES = {"validated"}
#: Validation states that represent an uncertain observation.
UNCERTAIN_STATES = {"observed", "suspected", "inconclusive", "not_tested", "not_observed"}

#: Category specific reproduction guidance.  Each entry describes a safe,
#: non-destructive way to confirm the condition.
REPRODUCTION_GUIDANCE: dict[str, str] = {
    "security-headers": (
        "Request the target over HTTPS and inspect the response headers for the missing header. "
        "This is a passive check and does not require sending credentials."
    ),
    "transport-security": (
        "Request the target over HTTPS and inspect the negotiated protocol and the transport headers. "
        "Compare the result with the expected baseline."
    ),
    "session-management": (
        "Inspect the response headers and cookie attributes for the target. "
        "Use a dedicated test account rather than a live session."
    ),
    "source-analysis": (
        "Open the reported file and line and confirm that the flagged pattern is present. "
        "Do not execute the code."
    ),
    "dependency-analysis": (
        "Inspect the reported dependency manifest entry and confirm the pinned version. "
        "Compare the version against the published advisory without upgrading it automatically."
    ),
    "secret-detection": (
        "Confirm the reported match in the indicated file. If the value is a live credential, "
        "rotate it through the provider's own process rather than copying it elsewhere."
    ),
    "javascript-intelligence": (
        "Locate the reported script reference and confirm the endpoint or behaviour it references. "
        "Do not replay requests against production endpoints without authorisation."
    ),
}

#: Default reproduction guidance when the category is not recognised.
DEFAULT_REPRODUCTION_GUIDANCE = (
    "Confirm the condition using the recorded evidence and the reported location. "
    "Use a non-destructive method and a test environment where one is available."
)

#: Default verification guidance after a fix has been applied.
DEFAULT_VERIFICATION_GUIDANCE = (
    "Re-run the same authorised check against the same target and scope, then compare the saved results. "
    "Treat a finding as resolved only when the later crawl is known to be complete and the relevant evidence is absent."
)


def _get(finding: Any, key: str, default: Any = None) -> Any:
    if isinstance(finding, Mapping):
        return finding.get(key, default)
    return getattr(finding, key, default)


def _location_description(location: Any) -> str:
    """Return a readable description of where a finding was detected."""
    if not isinstance(location, Mapping):
        return "The location was not recorded."
    kind = str(location.get("kind") or "unknown")
    if kind == "file":
        path = str(location.get("path") or "unknown")
        line = location.get("line")
        if isinstance(line, int) and line > 0:
            return f"{path} line {line}"
        return path
    if kind == "url":
        return str(location.get("value") or "unknown URL")
    return str(location.get("value") or kind)


def _impact_description(finding: Any) -> tuple[str, bool]:
    """Return the impact description and whether it is established."""
    impact = _get(finding, "impact", None)
    if isinstance(impact, str) and impact.strip():
        return impact.strip(), True
    if isinstance(impact, Mapping) and impact:
        parts = []
        for key in sorted(impact):
            value = impact[key]
            if value in (None, "", [], {}):
                continue
            parts.append(f"{key}: {value}")
        if parts:
            return "; ".join(parts), True
    return (
        "The potential impact is not established by the stored evidence. "
        "No impact assessment was recorded for this finding.",
        False,
    )


def explain_finding(finding: Any) -> dict[str, Any]:
    """Return a full explanation for a single stored finding."""
    title = str(_get(finding, "title", "") or "Untitled finding")
    category = str(_get(finding, "category", "") or "unknown")
    severity = str(_get(finding, "severity", "info") or "info")
    confidence = str(_get(finding, "confidence", "low") or "low")
    validation_state = str(_get(finding, "validation_state", "inconclusive") or "inconclusive")
    evidence = str(_get(finding, "evidence", "") or "").strip()
    remediation = str(_get(finding, "remediation", "") or "").strip()
    check_id = str(_get(finding, "check_id", "") or _get(finding, "id", "") or "unknown-check")
    source = str(_get(finding, "source", "") or "unknown")
    target = str(_get(finding, "target", "") or "")

    location = _get(finding, "location", None)
    location_text = _location_description(location)

    confirmed = validation_state in CONFIRMED_STATES
    if confirmed:
        status = "confirmed"
        status_detail = (
            "The stored record validates this condition, so the finding reflects an observed state of the target."
        )
    elif validation_state in UNCERTAIN_STATES:
        status = "uncertain observation"
        if validation_state == "observed":
            status_detail = (
                "The scanner observed this response or source fact, but that observation does not by itself "
                "confirm an exploitable vulnerability. Review the application context before treating it as a security defect."
            )
        else:
            status_detail = (
                "The stored record only observed a signal. The condition is not confirmed, "
                "so it should be verified before it is treated as a definite issue."
            )
    else:
        status = "unclassified"
        status_detail = "The validation state of this record is not recognised, so it was not classified."

    if evidence:
        what_was_detected = f"{title}. The check '{check_id}' reported this condition."
        evidence_text = evidence
    else:
        what_was_detected = f"{title}. The check '{check_id}' reported this condition."
        evidence_text = "No evidence text was recorded for this finding."

    impact_text, impact_established = _impact_description(finding)

    reproduction = REPRODUCTION_GUIDANCE.get(category, DEFAULT_REPRODUCTION_GUIDANCE)

    if remediation:
        remediation_text = remediation
    else:
        remediation_text = (
            "No remediation guidance was recorded for this check. "
            "Review the check definition and the reported location before choosing a fix."
        )

    verification = DEFAULT_VERIFICATION_GUIDANCE
    if not confirmed:
        verification = (
            "Re-run the check and confirm the condition directly before changing anything. "
            "Then re-scan and verify the finding is no longer reported."
        )

    return {
        "finding_id": str(_get(finding, "finding_id", "") or ""),
        "check_id": check_id,
        "source": source,
        "target": target,
        "title": title,
        "category": category,
        "severity": severity,
        "confidence": confidence,
        "validation_state": validation_state,
        "status": status,
        "status_detail": status_detail,
        "what_was_detected": what_was_detected,
        "where_detected": location_text,
        "evidence": evidence_text,
        "why_it_matters": _why_it_matters(category, severity, confirmed),
        "potential_impact": impact_text,
        "impact_established": impact_established,
        "safe_reproduction": reproduction,
        "recommended_remediation": remediation_text,
        "how_to_verify_the_fix": verification,
    }


def _why_it_matters(category: str, severity: str, confirmed: bool) -> str:
    """Return a category and severity aware explanation of why this matters."""
    category_reason = {
        "security-headers": "Missing response headers remove a layer of browser-side protection.",
        "transport-security": "Weak transport settings can expose traffic to interception or downgrade.",
        "session-management": "Weak session and cookie settings can increase the impact of session theft.",
        "source-analysis": "The matched source pattern can indicate a weakness in how the code is written.",
        "dependency-analysis": "An affected dependency version can carry known defects into the application.",
        "secret-detection": "A committed secret can grant access to the service it belongs to.",
        "javascript-intelligence": "The client-side behaviour may expose internal endpoints or trust assumptions.",
    }.get(category, "This category of finding can weaken the security posture of the target.")
    if confirmed:
        return f"{category_reason} The recorded severity for this finding is {severity}."
    return (
        f"{category_reason} The recorded severity for this finding is {severity}, "
        "but the condition is not confirmed, so the real impact may be lower."
    )


def explain_findings(findings: Sequence[Any]) -> list[dict[str, Any]]:
    """Return explanations for a list of stored findings."""
    return [explain_finding(finding) for finding in findings or []]
