"""Tests for the security change detection engine."""

from __future__ import annotations

import pytest

from app.change_detection import (
    ScanCompleteness,
    compare_scans,
    finding_fingerprint,
    finding_history,
    mark_reopened,
)


def make_finding(
    check_id: str = "missing-hsts",
    *,
    source: str = "website",
    target: str = "https://example.com",
    path: str | None = None,
    line: int | None = None,
    severity: str = "medium",
    confidence: str = "high",
    validation_state: str = "observed",
    title: str = "Missing HSTS header",
    evidence: str = "Strict-Transport-Security is absent",
):
    """Build a common-schema finding for the tests."""
    if path is not None:
        location = {"kind": "file", "path": path}
        if line is not None:
            location["line"] = line
    else:
        location = {"kind": "url", "value": target}
    return {
        "finding_id": "generated",
        "check_id": check_id,
        "source": source,
        "target": target,
        "location": location,
        "title": title,
        "category": "security-headers",
        "severity": severity,
        "confidence": confidence,
        "validation_state": validation_state,
        "evidence": evidence,
        "impact": None,
        "preconditions": [],
        "remediation": "Add the header.",
        "scanner_version": "0.2.0",
    }


class TestFingerprintStability:
    """Fingerprints identify a finding across scans."""

    def test_same_finding_gives_same_fingerprint(self):
        assert finding_fingerprint(make_finding()) == finding_fingerprint(make_finding())

    def test_title_change_does_not_change_the_fingerprint(self):
        original = make_finding(title="Missing HSTS header")
        reworded = make_finding(title="HSTS response header was not observed")
        assert finding_fingerprint(original) == finding_fingerprint(reworded)

    def test_evidence_change_does_not_change_the_fingerprint(self):
        original = make_finding(evidence="header absent")
        updated = make_finding(evidence="header absent in the initial response")
        assert finding_fingerprint(original) == finding_fingerprint(updated)

    def test_different_path_gives_a_different_fingerprint(self):
        first = make_finding(source="repository", target="repo", path="src/a.py", line=3)
        second = make_finding(source="repository", target="repo", path="src/b.py", line=3)
        assert finding_fingerprint(first) != finding_fingerprint(second)

    def test_different_line_gives_a_different_fingerprint(self):
        first = make_finding(source="repository", target="repo", path="src/a.py", line=3)
        second = make_finding(source="repository", target="repo", path="src/a.py", line=9)
        assert finding_fingerprint(first) != finding_fingerprint(second)

    def test_different_check_gives_a_different_fingerprint(self):
        assert finding_fingerprint(make_finding("missing-hsts")) != finding_fingerprint(make_finding("missing-csp"))

    def test_different_source_gives_a_different_fingerprint(self):
        website = make_finding(source="website")
        repository = make_finding(source="repository", target="repo", path="a.py")
        assert finding_fingerprint(website) != finding_fingerprint(repository)

    def test_trailing_slash_in_target_does_not_change_the_fingerprint(self):
        first = make_finding(target="https://example.com")
        second = make_finding(target="https://example.com/")
        assert finding_fingerprint(first) == finding_fingerprint(second)

    def test_fingerprint_has_a_stable_prefix(self):
        assert finding_fingerprint(make_finding()).startswith("unw_")


class TestComparison:
    """Findings are classified correctly between two scans."""

    def test_new_finding_is_detected(self):
        baseline = [make_finding("missing-hsts")]
        current = [make_finding("missing-hsts"), make_finding("missing-csp")]
        result = compare_scans(current, baseline)
        assert len(result["new"]) == 1
        assert result["new"][0]["finding"]["check_id"] == "missing-csp"
        assert result["resolved"] == []

    def test_resolved_finding_is_detected(self):
        baseline = [make_finding("missing-hsts"), make_finding("missing-csp")]
        current = [make_finding("missing-hsts")]
        result = compare_scans(current, baseline)
        assert len(result["resolved"]) == 1
        assert result["resolved"][0]["finding"]["check_id"] == "missing-csp"

    def test_persistent_finding_is_detected(self):
        finding = make_finding()
        result = compare_scans([finding], [make_finding()])
        assert len(result["persistent"]) == 1
        assert result["new"] == []
        assert result["resolved"] == []
        assert result["changed"] == []

    def test_changed_finding_is_detected(self):
        baseline = [make_finding(severity="low")]
        current = [make_finding(severity="high")]
        result = compare_scans(current, baseline)
        assert len(result["changed"]) == 1
        changes = result["changed"][0]["changes"]
        assert any(change["attribute"] == "severity" for change in changes)
        assert result["new"] == []
        assert result["resolved"] == []

    def test_changed_finding_records_the_previous_value(self):
        baseline = [make_finding(severity="low")]
        current = [make_finding(severity="high")]
        result = compare_scans(current, baseline)
        change = result["changed"][0]["changes"][0]
        assert change["previous"] == "low"
        assert change["current"] == "high"

    def test_validation_state_change_counts_as_a_change(self):
        baseline = [make_finding(validation_state="suspected")]
        current = [make_finding(validation_state="validated")]
        result = compare_scans(current, baseline)
        assert len(result["changed"]) == 1

    def test_reopened_finding_is_detected(self):
        baseline = [make_finding("missing-hsts")]
        current = [make_finding("missing-hsts"), make_finding("missing-csp")]
        first = compare_scans(baseline, current)
        assert len(first["resolved"]) == 1
        resolved_fingerprints = [entry["fingerprint"] for entry in first["resolved"]]

        second = compare_scans(current, baseline)
        marked = mark_reopened(second, resolved_fingerprints)
        assert len(marked["reopened"]) == 1
        assert marked["reopened"][0]["finding"]["check_id"] == "missing-csp"
        assert marked["new"] == []

    def test_summary_counts_match_the_lists(self):
        baseline = [make_finding("missing-hsts")]
        current = [make_finding("missing-hsts"), make_finding("missing-csp")]
        result = compare_scans(current, baseline)
        summary = result["summary"]
        assert summary["new"] == len(result["new"])
        assert summary["resolved"] == len(result["resolved"])
        assert summary["persistent"] == len(result["persistent"])
        assert summary["changed"] == len(result["changed"])
        assert summary["reopened"] == len(result["reopened"])
        assert summary["uncertain"] == len(result["uncertain"])


class TestIncompleteScans:
    """A finding is never resolved on the basis of an incomplete scan."""

    def test_absent_finding_is_uncertain_when_the_current_scan_is_incomplete(self):
        baseline = [make_finding("missing-hsts")]
        result = compare_scans([], baseline, current_complete=False, current_reason="the scan was truncated")
        assert result["resolved"] == []
        assert len(result["uncertain"]) == 1
        assert result["uncertain"][0]["reason"] == "the scan was truncated"

    def test_absent_finding_is_uncertain_when_the_baseline_is_incomplete(self):
        baseline = [make_finding("missing-hsts")]
        current = [make_finding("missing-csp")]
        result = compare_scans(current, baseline, baseline_complete=False, baseline_reason="the baseline was truncated")
        assert result["new"] == []
        assert len(result["uncertain"]) == 1

    def test_uncertain_findings_carry_a_reason(self):
        baseline = [make_finding("missing-hsts")]
        result = compare_scans([], baseline, current_complete=False, current_reason="the worker crashed")
        assert result["uncertain"][0]["reason"] == "the worker crashed"

    def test_complete_scan_still_resolves_findings(self):
        baseline = [make_finding("missing-hsts")]
        result = compare_scans([], baseline, current_complete=True)
        assert len(result["resolved"]) == 1
        assert result["uncertain"] == []

    def test_completeness_from_a_truncated_report(self):
        completeness = ScanCompleteness.from_report({"truncated": True})
        assert completeness.complete is False
        assert "truncated" in completeness.reason

    def test_completeness_from_a_clean_report(self):
        completeness = ScanCompleteness.from_report({"truncated": False})
        assert completeness.complete is True

    def test_completeness_from_an_errored_report(self):
        completeness = ScanCompleteness.from_report({"error": "boom"})
        assert completeness.complete is False


class TestHistory:
    """Persistence counts are derived from real scan history."""

    def test_history_counts_scans_per_fingerprint(self):
        scans = [
            {"findings": [make_finding("missing-hsts")]},
            {"findings": [make_finding("missing-hsts"), make_finding("missing-csp")]},
            {"findings": [make_finding("missing-hsts")]},
        ]
        history = finding_history(scans)
        assert history[finding_fingerprint(make_finding("missing-hsts"))] == 3
        assert history[finding_fingerprint(make_finding("missing-csp"))] == 1

    def test_history_of_no_scans_is_empty(self):
        assert finding_history([]) == {}


class TestComparisonEdgeCases:
    """Empty and duplicate inputs behave predictably."""

    def test_comparing_empty_scans(self):
        result = compare_scans([], [])
        assert result["new"] == []
        assert result["resolved"] == []
        assert result["summary"]["new"] == 0

    def test_duplicate_findings_are_deduplicated(self):
        result = compare_scans([make_finding(), make_finding()], [])
        assert len(result["new"]) == 1

    def test_legacy_findings_without_a_check_id_are_still_tracked(self):
        legacy = {"title": "Missing HSTS header", "severity": "medium"}
        other = {"title": "Missing HSTS header", "severity": "high"}
        assert finding_fingerprint(legacy) == finding_fingerprint(other)

    def test_comparison_does_not_mutate_the_inputs(self):
        baseline = [make_finding()]
        current = [make_finding(severity="high")]
        compare_scans(current, baseline)
        assert baseline[0]["severity"] == "medium"
        assert current[0]["severity"] == "high"


if __name__ == "__main__":
    pytest.main([__file__])
