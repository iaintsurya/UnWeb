"""Tests for the deterministic risk prioritisation engine."""

from __future__ import annotations

import pytest

from app.risk_prioritisation import (
    filter_by_band,
    priority_band,
    prioritise_finding,
    prioritise_findings,
)


def make_finding(**overrides):
    """Build a common-schema finding for the tests."""
    finding = {
        "finding_id": "generated",
        "check_id": "missing-hsts",
        "source": "website",
        "target": "https://example.com",
        "location": {"kind": "url", "value": "https://example.com"},
        "title": "Missing HSTS header",
        "category": "security-headers",
        "severity": "medium",
        "confidence": "medium",
        "validation_state": "observed",
        "evidence": "Strict-Transport-Security is absent",
        "impact": None,
        "preconditions": [],
        "remediation": "Add the header.",
        "scanner_version": "0.2.0",
    }
    finding.update(overrides)
    return finding


class TestDeterminism:
    """The same input always produces the same score."""

    def test_score_is_stable_across_calls(self):
        finding = make_finding()
        first = prioritise_finding(finding)
        second = prioritise_finding(finding)
        assert first["priority_score"] == second["priority_score"]
        assert first["priority_band"] == second["priority_band"]

    def test_ordering_is_stable_for_equal_scores(self):
        findings = [make_finding(check_id=f"check-{index}") for index in range(5)]
        first = prioritise_findings(findings)
        second = prioritise_findings(findings)
        assert [entry["finding"]["check_id"] for entry in first] == [
            entry["finding"]["check_id"] for entry in second
        ]

    def test_no_wall_clock_influence(self):
        import time

        finding = make_finding()
        before = prioritise_finding(finding)["priority_score"]
        time.sleep(0.01)
        after = prioritise_finding(finding)["priority_score"]
        assert before == after


class TestOriginalSeverityIsPreserved:
    """Prioritisation never rewrites the scanner severity."""

    def test_severity_is_unchanged(self):
        finding = make_finding(severity="high")
        result = prioritise_finding(finding)
        assert result["severity"] == "high"
        assert result["original_severity"] == "high"

    def test_finding_dict_is_not_mutated(self):
        finding = make_finding(severity="high")
        prioritise_findings([finding])
        assert finding["severity"] == "high"
        assert "priority_score" not in finding

    def test_priority_is_reported_separately(self):
        result = prioritise_finding(make_finding(severity="low"))
        assert result["severity"] == "low"
        assert result["priority_score"] >= 0
        assert result["priority_band"] in {"critical", "high", "medium", "low", "informational"}


class TestEvidenceInputs:
    """Only real stored evidence contributes to the score."""

    def test_higher_severity_scores_higher(self):
        low = prioritise_finding(make_finding(severity="low"))["priority_score"]
        high = prioritise_finding(make_finding(severity="high"))["priority_score"]
        assert high > low

    def test_higher_confidence_scores_higher(self):
        low = prioritise_finding(make_finding(confidence="low"))["priority_score"]
        high = prioritise_finding(make_finding(confidence="high"))["priority_score"]
        assert high > low

    def test_validated_scores_higher_than_suspected(self):
        suspected = prioritise_finding(make_finding(validation_state="suspected"))["priority_score"]
        validated = prioritise_finding(make_finding(validation_state="validated"))["priority_score"]
        assert validated > suspected

    def test_exposure_increases_the_score(self):
        unknown = prioritise_finding(make_finding())["priority_score"]
        exposed = prioritise_finding(make_finding(exposure="internet"))["priority_score"]
        assert exposed > unknown

    def test_asset_importance_increases_the_score(self):
        plain = prioritise_finding(make_finding())["priority_score"]
        important = prioritise_finding(make_finding(asset_importance="high"))["priority_score"]
        assert important > plain

    def test_exploitation_evidence_increases_the_score(self):
        without = prioritise_finding(make_finding(validation_state="observed"))["priority_score"]
        with_evidence = prioritise_finding(
            make_finding(validation_state="validated", exploitability="demonstrated")
        )["priority_score"]
        assert with_evidence > without

    def test_exploitability_without_validation_evidence_is_not_scored(self):
        result = prioritise_finding(make_finding(validation_state="suspected", exploitability="demonstrated"))
        assert "No exploitation evidence is recorded" in " ".join(result["reasons"])

    def test_persistence_increases_the_score(self):
        once = prioritise_finding(make_finding(persistence_count=1))["priority_score"]
        many = prioritise_finding(make_finding(persistence_count=5))["priority_score"]
        assert many > once

    def test_unknown_exposure_is_not_scored(self):
        result = prioritise_finding(make_finding(exposure="moon"))
        assert result["exposure"] == "unknown"


class TestReasons:
    """Every score has a human readable justification."""

    def test_reasons_are_provided(self):
        result = prioritise_finding(make_finding())
        assert result["reasons"]
        assert all(isinstance(reason, str) and reason for reason in result["reasons"])

    def test_reason_mentions_the_severity(self):
        result = prioritise_finding(make_finding(severity="critical"))
        assert any("critical" in reason for reason in result["reasons"])

    def test_reason_explains_missing_exposure(self):
        result = prioritise_finding(make_finding())
        assert any("exposure" in reason.lower() for reason in result["reasons"])

    def test_reason_flags_unconfirmed_observations(self):
        result = prioritise_finding(make_finding(validation_state="suspected"))
        assert any("unconfirmed" in reason for reason in result["reasons"])

    def test_confirmed_finding_does_not_claim_unconfirmed(self):
        result = prioritise_finding(make_finding(validation_state="validated"))
        assert not any("unconfirmed" in reason for reason in result["reasons"])


class TestBands:
    """Priority bands map to score ranges."""

    def test_band_boundaries(self):
        assert priority_band(100) == "critical"
        assert priority_band(80) == "critical"
        assert priority_band(79) == "high"
        assert priority_band(60) == "high"
        assert priority_band(35) == "medium"
        assert priority_band(15) == "low"
        assert priority_band(0) == "informational"

    def test_findings_are_sorted_by_descending_priority(self):
        findings = [
            make_finding(check_id="info", severity="info", confidence="low", validation_state="not_tested"),
            make_finding(check_id="crit", severity="critical", confidence="high", validation_state="validated"),
            make_finding(check_id="med", severity="medium"),
        ]
        ordered = prioritise_findings(findings)
        scores = [entry["priority_score"] for entry in ordered]
        assert scores == sorted(scores, reverse=True)
        assert ordered[0]["finding"]["check_id"] == "crit"


class TestFiltering:
    """Findings can be filtered by priority band."""

    def test_filter_by_band_selects_at_or_above(self):
        findings = [
            make_finding(check_id="crit", severity="critical", confidence="high", validation_state="validated"),
            make_finding(check_id="low", severity="low", confidence="low", validation_state="not_tested"),
        ]
        selected = filter_by_band(findings, "high")
        assert [entry["finding"]["check_id"] for entry in selected] == ["crit"]

    def test_filter_with_an_unknown_band_returns_nothing(self):
        assert filter_by_band([make_finding()], "catastrophic") == []

    def test_filter_by_informational_returns_everything(self):
        findings = [make_finding(check_id="a"), make_finding(check_id="b", severity="info")]
        assert len(filter_by_band(findings, "informational")) == 2


if __name__ == "__main__":
    pytest.main([__file__])
