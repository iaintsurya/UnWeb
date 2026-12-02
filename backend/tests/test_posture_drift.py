from app.posture_drift import compare_latest_complete_scans


def scan(scan_id, when, *, url="https://example.test/", scope=None, page_limit=8,
         complete=True, status=200, evidence="missing header"):
    return {
        "id": scan_id, "requested_url": url, "final_url": url,
        "scope_paths": scope or ["/"], "crawl_page_limit": page_limit,
        "crawl_complete": complete, "status_code": status, "scanned_at": when,
        "security_findings": [{
            "finding_id": "finding-1", "check_id": "header-check",
            "source": "website", "target": "https://example.test/",
            "location": {"kind": "url", "value": "https://example.test/"},
            "title": "Header observation", "category": "security-headers",
            "severity": "low", "confidence": "medium",
            "validation_state": "observed", "evidence": evidence, "impact": None,
        }],
    }


def test_compares_latest_known_complete_scans_with_identical_scope():
    result = compare_latest_complete_scans([
        scan("new", "2026-12-02T10:00:00Z", evidence="header still missing"),
        scan("old", "2026-12-01T10:00:00Z", evidence="header missing"),
    ])
    assert result["available"] is True
    assert result["baseline_scan_id"] == "old"
    assert result["current_scan_id"] == "new"
    assert result["changed_findings"] == 1
    assert result["new_findings"] == 0
    assert result["resolved_findings"] == 0


def test_does_not_compare_incomplete_or_failed_scans():
    result = compare_latest_complete_scans([
        scan("new", "2026-12-02T10:00:00Z", complete=False),
        scan("old", "2026-12-01T10:00:00Z"),
        scan("failed", "2026-12-03T10:00:00Z", status=500),
    ])
    assert result["available"] is False
    assert "two successful" in result["reason"]


def test_different_scopes_or_page_budgets_are_not_comparable():
    result = compare_latest_complete_scans([
        scan("new", "2026-12-02T10:00:00Z", scope=["/app"]),
        scan("old", "2026-12-01T10:00:00Z", scope=["/admin"]),
        scan("other", "2026-12-03T10:00:00Z", page_limit=20),
    ])
    assert result["available"] is False


def test_legacy_findings_are_normalised_for_comparison():
    current = scan("new", "2026-12-02T10:00:00Z")
    baseline = scan("old", "2026-12-01T10:00:00Z")
    for item in (current, baseline):
        item.pop("security_findings")
        item["findings"] = [{
            "id": "legacy-check", "title": "Legacy observation",
            "severity": "low", "confidence": "medium",
            "evidence": "observed", "recommendation": "configure header",
        }]
    result = compare_latest_complete_scans([current, baseline])
    assert result["available"] is True
    assert result["persistent_findings"] == 1
