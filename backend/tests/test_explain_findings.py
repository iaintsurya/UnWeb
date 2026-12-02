"""Tests for the explainable findings module."""

from __future__ import annotations

import pytest

from app.explain_findings import explain_finding, explain_findings


def make_finding(**overrides):
    """Build a common-schema finding for the tests."""
    finding = {
        "finding_id": "unw_abc123",
        "check_id": "missing-hsts",
        "source": "website",
        "target": "https://example.com",
        "location": {"kind": "url", "value": "https://example.com"},
        "title": "Missing HSTS header",
        "category": "security-headers",
        "severity": "medium",
        "confidence": "high",
        "validation_state": "observed",
        "evidence": "The response did not include a Strict-Transport-Security header.",
        "impact": None,
        "preconditions": [],
        "remediation": "Add Strict-Transport-Security with a max-age of at least 31536000.",
        "scanner_version": "0.2.0",
    }
    finding.update(overrides)
    return finding


class TestExplanationContent:
    """An explanation covers every required aspect of a finding."""

    def test_explanation_has_every_required_field(self):
        explanation = explain_finding(make_finding())
        for field in (
            "what_was_detected",
            "where_detected",
            "evidence",
            "why_it_matters",
            "potential_impact",
            "confidence",
            "safe_reproduction",
            "recommended_remediation",
            "how_to_verify_the_fix",
        ):
            assert field in explanation, f"Missing '{field}'"
            assert explanation[field], f"'{field}' must not be empty"

    def test_explanation_quotes_the_real_evidence(self):
        evidence = "The response did not include a Strict-Transport-Security header."
        explanation = explain_finding(make_finding(evidence=evidence))
        assert explanation["evidence"] == evidence

    def test_explanation_uses_the_real_remediation(self):
        remediation = "Add Strict-Transport-Security with a max-age of at least 31536000."
        explanation = explain_finding(make_finding(remediation=remediation))
        assert explanation["recommended_remediation"] == remediation

    def test_explanation_reports_the_location(self):
        explanation = explain_finding(make_finding())
        assert explanation["where_detected"] == "https://example.com"

    def test_file_location_includes_the_line(self):
        finding = make_finding(location={"kind": "file", "path": "src/app.py", "line": 42})
        explanation = explain_finding(finding)
        assert "src/app.py" in explanation["where_detected"]
        assert "42" in explanation["where_detected"]

    def test_explanation_preserves_severity_and_confidence(self):
        explanation = explain_finding(make_finding(severity="high", confidence="medium"))
        assert explanation["severity"] == "high"
        assert explanation["confidence"] == "medium"

    def test_explanation_includes_the_check_identifier(self):
        explanation = explain_finding(make_finding(check_id="missing-csp"))
        assert explanation["check_id"] == "missing-csp"
        assert "missing-csp" in explanation["what_was_detected"]


class TestNoFabrication:
    """The explanation never invents evidence or impact."""

    def test_missing_impact_is_reported_as_not_established(self):
        explanation = explain_finding(make_finding(impact=None))
        assert explanation["impact_established"] is False
        assert "not established" in explanation["potential_impact"]

    def test_missing_evidence_is_reported_honestly(self):
        explanation = explain_finding(make_finding(evidence=""))
        assert "No evidence text was recorded" in explanation["evidence"]

    def test_missing_remediation_is_reported_honestly(self):
        explanation = explain_finding(make_finding(remediation=""))
        assert "No remediation guidance was recorded" in explanation["recommended_remediation"]

    def test_recorded_impact_is_used(self):
        explanation = explain_finding(make_finding(impact="Session hijacking becomes possible."))
        assert explanation["impact_established"] is True
        assert explanation["potential_impact"] == "Session hijacking becomes possible."

    def test_structured_impact_is_used(self):
        explanation = explain_finding(make_finding(impact={"risk": "data exposure"}))
        assert explanation["impact_established"] is True
        assert "data exposure" in explanation["potential_impact"]


class TestConfirmedVersusUncertain:
    """Confirmed findings and uncertain observations are distinguished."""

    def test_validated_finding_is_confirmed(self):
        explanation = explain_finding(make_finding(validation_state="validated"))
        assert explanation["status"] == "confirmed"

    def test_observed_finding_is_uncertain_not_a_confirmed_vulnerability(self):
        explanation = explain_finding(make_finding(validation_state="observed"))
        assert explanation["status"] == "uncertain observation"
        assert "does not by itself confirm an exploitable vulnerability" in explanation["status_detail"]

    def test_suspected_finding_is_uncertain(self):
        explanation = explain_finding(make_finding(validation_state="suspected"))
        assert explanation["status"] == "uncertain observation"

    @pytest.mark.parametrize("state", ["inconclusive", "not_tested", "not_observed"])
    def test_non_validated_states_are_not_confirmed(self, state):
        explanation = explain_finding(make_finding(validation_state=state))
        assert explanation["status"] == "uncertain observation"

    def test_inconclusive_finding_is_uncertain(self):
        explanation = explain_finding(make_finding(validation_state="inconclusive"))
        assert explanation["status"] == "uncertain observation"

    def test_uncertain_finding_explains_that_it_must_be_verified(self):
        explanation = explain_finding(make_finding(validation_state="suspected"))
        assert "verify" in explanation["how_to_verify_the_fix"].lower()

    def test_uncertain_finding_softens_the_impact_statement(self):
        explanation = explain_finding(make_finding(validation_state="suspected"))
        assert "not confirmed" in explanation["why_it_matters"]

    def test_confirmed_finding_does_not_soften_the_impact_statement(self):
        explanation = explain_finding(make_finding(validation_state="validated"))
        assert "not confirmed" not in explanation["why_it_matters"]


class TestCategoryGuidance:
    """Reproduction guidance is tailored to the finding category."""

    def test_security_headers_guidance_is_category_specific(self):
        explanation = explain_finding(make_finding(category="security-headers"))
        assert "header" in explanation["safe_reproduction"].lower()

    def test_source_analysis_guidance_warns_against_execution(self):
        explanation = explain_finding(make_finding(category="source-analysis"))
        assert "not execute" in explanation["safe_reproduction"].lower()

    def test_secret_guidance_warns_about_rotation(self):
        explanation = explain_finding(make_finding(category="secret-detection"))
        assert "rotate" in explanation["safe_reproduction"].lower()

    def test_unknown_category_uses_the_default_guidance(self):
        explanation = explain_finding(make_finding(category="something-new"))
        assert "non-destructive" in explanation["safe_reproduction"]


class TestBatchExplanation:
    """A list of findings can be explained at once."""

    def test_explain_findings_returns_one_entry_per_finding(self):
        findings = [make_finding(check_id="a"), make_finding(check_id="b")]
        explanations = explain_findings(findings)
        assert len(explanations) == 2
        assert [entry["check_id"] for entry in explanations] == ["a", "b"]

    def test_explain_findings_of_an_empty_list(self):
        assert explain_findings([]) == []


if __name__ == "__main__":
    pytest.main([__file__])
