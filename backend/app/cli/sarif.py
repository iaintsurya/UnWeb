"""SARIF 2.1.0 generation for repository analysis findings."""

from __future__ import annotations

import json

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

#: Mapping from UnWeb severities to SARIF result levels.
SEVERITY_TO_LEVEL: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

#: Mapping from UnWeb confidences to SARIF properties.
CONFIDENCE_TO_PROPERTY: dict[str, str] = {
    "high": "high",
    "medium": "medium",
    "low": "low",
}


def _safe_uri(path: str) -> str:
    """Return a SARIF friendly artifact URI."""
    candidate = (path or "unknown").replace("\\", "/").lstrip("/")
    return candidate or "unknown"


def build_result(finding: dict) -> dict:
    """Build a single SARIF result object from a finding dictionary."""
    severity = (finding.get("severity") or "info").strip().lower()
    confidence = (finding.get("confidence") or "medium").strip().lower()

    title = str(finding.get("title") or "Unnamed finding")
    description = finding.get("description")
    message_text = f"{title}: {description}" if description else title

    region: dict[str, int] = {}
    line = finding.get("line")
    if isinstance(line, int) and line > 0:
        region["startLine"] = line
    column = finding.get("column")
    # A line number is never a valid column.  Only use a real column value,
    # and fall back to column 1 so a region always carries both fields.
    if isinstance(column, int) and column > 0:
        region["startColumn"] = column
    elif region:
        region["startColumn"] = 1

    artifact_location: dict[str, object] = {"uri": _safe_uri(str(finding.get("path") or ""))}
    if region:
        artifact_location["region"] = region

    result: dict[str, object] = {
        "ruleId": str(finding.get("id") or "unweb-finding"),
        "level": SEVERITY_TO_LEVEL.get(severity, "note"),
        "message": {"text": message_text},
        "locations": [{"physicalLocation": {"artifactLocation": artifact_location}}],
        "properties": {
            "severity": severity,
            "confidence": confidence,
        },
    }

    category = finding.get("category")
    if category:
        result["properties"]["category"] = str(category)
    validation_state = finding.get("validation_state")
    if validation_state:
        result["properties"]["validationState"] = str(validation_state)
    evidence = finding.get("evidence")
    if evidence:
        result["properties"]["evidence"] = str(evidence)
    recommendation = finding.get("recommendation")
    if recommendation:
        result["properties"]["remediation"] = str(recommendation)
    return result


def generate_sarif(findings: list[dict], repository: str = "repository") -> dict:
    """Build a complete SARIF 2.1.0 document for a list of findings."""
    rules: dict[str, dict[str, object]] = {}
    results: list[dict] = []
    for finding in findings:
        result = build_result(finding)
        rule_id = str(result["ruleId"])
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": str(finding.get("title") or rule_id)},
                "defaultConfiguration": {"level": result["level"]},
            },
        )
        results.append(result)

    run = {
        "tool": {
            "driver": {
                "name": "UnWeb",
                "informationUri": "https://github.com/iaintsurya/UnWeb",
                "version": "0.2.0",
                "rules": list(rules.values()),
            }
        },
        "automationDetails": {"id": f"unweb/{repository}"},
        "results": results,
    }
    return {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": [run]}


def render_sarif(findings: list[dict], repository: str = "repository") -> str:
    """Render a SARIF 2.1.0 document as JSON text."""
    return json.dumps(generate_sarif(findings, repository), indent=2)
