"""Tests for the security intelligence API endpoints."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app import database, main
from app.models import PageSummary, ScanResult


def make_scan(
    scan_id: str,
    *,
    url: str = "https://example.com/",
    scanned_at: str = "2026-12-02T00:00:00+00:00",
    security_findings: list[dict] | None = None,
    findings: list | None = None,
    crawl_complete: bool | None = True,
) -> ScanResult:
    """Build a stored scan result for the tests."""
    return ScanResult(
        id=scan_id,
        requested_url=url,
        final_url=url,
        scope_paths=["/"],
        status_code=200,
        scanned_at=scanned_at,
        title="Example",
        headers={"content-type": "text/html"},
        technologies=[],
        assets=[],
        page=PageSummary(url=url, title="Example"),
        pages=[PageSummary(url=url, title="Example")],
        security_findings=security_findings or [],
        findings=findings or [],
        crawl_complete=crawl_complete,
    )


def make_finding(check_id: str, severity: str = "medium", **overrides) -> dict:
    """Build a common-schema finding for the tests."""
    finding = {
        "finding_id": f"unw_{check_id}",
        "check_id": check_id,
        "source": "website",
        "target": "https://example.com/",
        "location": {"kind": "url", "value": "https://example.com/"},
        "title": f"Finding {check_id}",
        "category": "security-headers",
        "severity": severity,
        "confidence": "high",
        "validation_state": "observed",
        "evidence": f"Evidence for {check_id}",
        "impact": None,
        "preconditions": [],
        "remediation": "Fix it.",
        "scanner_version": "0.2.0",
    }
    finding.update(overrides)
    return finding


@pytest.fixture()
def isolated_db(tmp_path, monkeypatch):
    """Point the database at a temporary file and initialise it."""
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "intelligence.sqlite3")
    database.initialize_database()
    return database.DB_PATH


class TestScanComparison:
    """Two stored scans can be compared."""

    def test_comparison_of_two_scans(self, isolated_db):
        baseline = make_scan("baseline-scan", scanned_at="2026-12-01T00:00:00+00:00",
                             security_findings=[make_finding("missing-hsts")])
        current = make_scan(
            "current-scan",
            scanned_at="2026-12-02T00:00:00+00:00",
            security_findings=[make_finding("missing-hsts"), make_finding("missing-csp")],
        )
        database.save_scan(baseline, "local")
        database.save_scan(current, "local")

        with TestClient(main.app) as client:
            response = client.get("/api/scans/compare?baseline=baseline-scan&current=current-scan")
        assert response.status_code == 200
        payload = response.json()
        assert payload["baseline_scan_id"] == "baseline-scan"
        assert payload["current_scan_id"] == "current-scan"
        assert payload["summary"]["new"] == 1
        assert payload["summary"]["persistent"] == 1
        assert payload["summary"]["resolved"] == 0

    def test_comparison_reports_resolved_findings(self, isolated_db):
        baseline = make_scan(
            "baseline-scan",
            scanned_at="2026-12-01T00:00:00+00:00",
            security_findings=[make_finding("missing-hsts")],
        )
        current = make_scan("current-scan", scanned_at="2026-12-02T00:00:00+00:00")
        database.save_scan(baseline, "local")
        database.save_scan(current, "local")

        with TestClient(main.app) as client:
            response = client.get("/api/scans/compare?baseline=baseline-scan&current=current-scan")
        assert response.status_code == 200
        assert response.json()["summary"]["resolved"] == 1

    def test_website_explanations_include_scope_for_safe_retest(self, isolated_db):
        scan = make_scan(
            "retest-source-scan",
            url="https://example.com/app",
            security_findings=[make_finding("missing-hsts")],
        )
        scan.target_id = "verified-target-1"
        scan.scope_paths = ["/app", "/docs"]
        scan.crawl_page_limit = 12
        database.save_scan(scan, "local")

        with TestClient(main.app) as client:
            response = client.get("/api/findings/explain?limit=10")

        assert response.status_code == 200
        item = response.json()["items"][0]
        assert item["scan_id"] == "retest-source-scan"
        assert item["scan_requested_url"] == "https://example.com/app"
        assert item["scan_target_id"] == "verified-target-1"
        assert item["scan_scope_paths"] == ["/app", "/docs"]
        assert item["scan_page_limit"] == 12
        assert item["scan_crawl_complete"] is True

    def test_explanations_include_legacy_website_findings(self, isolated_db):
        scan = make_scan(
            "legacy-explanation-scan",
            findings=[
                {
                    "id": "missing-hsts",
                    "title": "HSTS header missing",
                    "severity": "medium",
                    "confidence": "high",
                    "evidence": "Strict-Transport-Security was not observed.",
                    "recommendation": "Configure HSTS after validating HTTPS coverage.",
                }
            ],
        )
        database.save_scan(scan, "local")

        with TestClient(main.app) as client:
            response = client.get("/api/findings/explain?limit=10")

        assert response.status_code == 200
        items = response.json()["items"]
        assert len(items) == 1
        assert items[0]["source"] == "website"
        assert items[0]["check_id"] == "missing-hsts"
        assert items[0]["title"] == "HSTS header missing"
        assert items[0]["evidence"] == "Strict-Transport-Security was not observed."
        assert items[0]["recommended_remediation"] == "Configure HSTS after validating HTTPS coverage."

    def test_comparison_of_an_unknown_scan_is_404(self, isolated_db):
        database.save_scan(make_scan("known-scan"), "local")
        with TestClient(main.app) as client:
            response = client.get("/api/scans/compare?baseline=missing&current=known-scan")
        assert response.status_code == 404

    def test_comparison_cannot_use_another_users_scan(self, isolated_db):
        database.save_scan(make_scan("other-scan"), "somebody-else")
        database.save_scan(make_scan("my-scan"), "local")
        with TestClient(main.app) as client:
            response = client.get("/api/scans/compare?baseline=other-scan&current=my-scan")
        assert response.status_code == 404

    def test_comparison_requires_both_parameters(self, isolated_db):
        with TestClient(main.app) as client:
            response = client.get("/api/scans/compare?baseline=only-one")
        assert response.status_code == 422


class TestPosture:
    """The posture summary is backed by the stored records."""

    def test_empty_posture_is_honest(self, isolated_db):
        with TestClient(main.app) as client:
            response = client.get("/api/posture")
        assert response.status_code == 200
        payload = response.json()
        assert payload["open_findings"] == 0
        assert payload["verified_assets"] == 0
        assert payload["last_successful_scan"] is None
        assert "new_findings" in payload["unavailable_metrics"]
        assert "resolved_findings" in payload["unavailable_metrics"]

    def test_posture_counts_findings_by_severity(self, isolated_db):
        scan = make_scan(
            "scan-1",
            security_findings=[
                make_finding("a", severity="high"),
                make_finding("b", severity="high"),
                make_finding("c", severity="low"),
            ],
        )
        database.save_scan(scan, "local")
        with TestClient(main.app) as client:
            response = client.get("/api/posture")
        payload = response.json()
        assert payload["findings_by_severity"]["high"] == 2
        assert payload["findings_by_severity"]["low"] == 1
        assert payload["open_findings"] == 3

    def test_posture_reports_the_last_successful_scan(self, isolated_db):
        database.save_scan(
            make_scan("scan-1", scanned_at="2026-12-01T00:00:00+00:00"), "local"
        )
        database.save_scan(
            make_scan("scan-2", scanned_at="2026-12-02T00:00:00+00:00"), "local"
        )
        with TestClient(main.app) as client:
            response = client.get("/api/posture")
        assert response.json()["last_successful_scan"] == "2026-12-02T00:00:00+00:00"

    def test_posture_lists_high_priority_risks(self, isolated_db):
        scan = make_scan(
            "scan-1",
            security_findings=[make_finding("a", severity="critical")],
        )
        database.save_scan(scan, "local")
        with TestClient(main.app) as client:
            response = client.get("/api/posture")
        risks = response.json()["high_priority_risks"]
        assert risks
        assert risks[0]["priority_band"] in {"critical", "high"}
        assert risks[0]["reasons"]

    def test_posture_keeps_the_original_severity(self, isolated_db):
        scan = make_scan(
            "scan-1",
            security_findings=[make_finding("a", severity="critical")],
        )
        database.save_scan(scan, "local")
        with TestClient(main.app) as client:
            response = client.get("/api/posture")
        risk = response.json()["high_priority_risks"][0]
        assert risk["severity"] == "critical"
        assert risk["original_severity"] == "critical"

    def test_posture_excludes_another_users_findings(self, isolated_db):
        database.save_scan(
            make_scan("other-scan", security_findings=[make_finding("secret")]), "somebody-else"
        )
        with TestClient(main.app) as client:
            response = client.get("/api/posture")
        assert response.json()["open_findings"] == 0

    def test_posture_limit_is_bounded(self, isolated_db):
        with TestClient(main.app) as client:
            response = client.get("/api/posture?limit=5000")
        assert response.status_code == 422


class TestExplainEndpoint:
    """Findings can be explained through the API."""

    def test_explanations_are_returned(self, isolated_db):
        scan = make_scan("scan-1", security_findings=[make_finding("missing-hsts")])
        database.save_scan(scan, "local")
        with TestClient(main.app) as client:
            response = client.get("/api/findings/explain")
        assert response.status_code == 200
        items = response.json()["items"]
        assert len(items) == 1
        assert items[0]["check_id"] == "missing-hsts"
        assert items[0]["evidence"] == "Evidence for missing-hsts"

    def test_explanations_include_the_priority(self, isolated_db):
        scan = make_scan("scan-1", security_findings=[make_finding("a", severity="critical")])
        database.save_scan(scan, "local")
        with TestClient(main.app) as client:
            response = client.get("/api/findings/explain")
        item = response.json()["items"][0]
        assert item["priority"]["priority_score"] > 0
        assert item["priority"]["reasons"]

    def test_explanations_do_not_fabricate_impact(self, isolated_db):
        scan = make_scan("scan-1", security_findings=[make_finding("a")])
        database.save_scan(scan, "local")
        with TestClient(main.app) as client:
            response = client.get("/api/findings/explain")
        item = response.json()["items"][0]
        assert item["impact_established"] is False
        assert "not established" in item["potential_impact"]

    def test_explanations_exclude_another_users_findings(self, isolated_db):
        database.save_scan(
            make_scan("other-scan", security_findings=[make_finding("secret")]), "somebody-else"
        )
        with TestClient(main.app) as client:
            response = client.get("/api/findings/explain")
        assert response.json()["items"] == []


if __name__ == "__main__":
    pytest.main([__file__])
