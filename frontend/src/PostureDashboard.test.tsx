import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import PostureDashboard from "./PostureDashboard";
import type { SecurityPosture } from "./types";

const posture: SecurityPosture = {
  generated_at: "2026-12-02T00:00:00+00:00",
  verified_assets: 3,
  scanned_assets: 5,
  repository_analyses: 2,
  open_findings: 9,
  findings_by_severity: { critical: 1, high: 2, medium: 3, low: 2, info: 1 },
  high_priority_risks: [
    {
      priority_score: 92,
      priority_band: "critical",
      severity: "critical",
      original_severity: "critical",
      confidence: "high",
      validation_state: "validated",
      exposure: "internet",
      asset_importance: "high",
      exploitability: "demonstrated",
      persistence_count: 4,
      reasons: ["Scanner severity is critical (contributes 50)."],
      finding: {
        finding_id: "unw_1",
        check_id: "missing-hsts",
        source: "website",
        target: "https://example.com/",
        location: { kind: "url", value: "https://example.com/" },
        title: "Missing HSTS header",
        category: "security-headers",
        severity: "critical",
        confidence: "high",
        validation_state: "validated",
        evidence: "Header absent",
        impact: null,
        preconditions: [],
        remediation: "Add the header",
        scanner_version: "0.2.0",
        scope_id: null,
      },
    },
  ],
  last_successful_scan: "2026-12-02T00:00:00+00:00",
  scan_count: 7,
  drift: { available: false, reason: "Run two successful, known-complete scans with the same requested URL, path scope and page budget to calculate drift." },
  unavailable_metrics: ["comparable_scan_drift"],
};

describe("PostureDashboard", () => {
  it("renders the record backed metrics", () => {
    const markup = renderToStaticMarkup(<PostureDashboard posture={posture} />);
    expect(markup).toContain("Verified assets");
    expect(markup).toContain("Scanned assets");
    expect(markup).toContain("Open findings");
    expect(markup).toContain("Repository analyses");
    expect(markup).toContain("Scans recorded");
  });

  it("renders the severity breakdown", () => {
    const markup = renderToStaticMarkup(<PostureDashboard posture={posture} />);
    expect(markup).toContain("Findings by severity");
    for (const severity of ["critical", "high", "medium", "low", "info"]) {
      expect(markup).toContain(severity);
    }
  });

  it("renders the high priority risks with their score and reason", () => {
    const markup = renderToStaticMarkup(<PostureDashboard posture={posture} />);
    expect(markup).toContain("High priority risks");
    expect(markup).toContain("Missing HSTS header");
    expect(markup).toContain("92");
    expect(markup).toContain("Scanner severity is critical");
  });

  it("reports the last successful scan", () => {
    const markup = renderToStaticMarkup(<PostureDashboard posture={posture} />);
    expect(markup).toContain("Last successful scan");
    expect(markup).toContain("2026-12-02T00:00:00+00:00");
  });

  it("honestly reports metrics that could not be evaluated", () => {
    const markup = renderToStaticMarkup(<PostureDashboard posture={posture} />);
    expect(markup).toContain("Not evaluated");
    expect(markup).toContain("comparable_scan_drift");
    expect(markup).toContain("Run two successful, known-complete scans");
  });

  it("renders drift metrics only when comparable complete scans exist", () => {
    const comparable: SecurityPosture = {
      ...posture,
      drift: {
        available: true,
        baseline_scan_id: "baseline",
        current_scan_id: "current",
        baseline_scanned_at: "2026-12-01T00:00:00Z",
        current_scanned_at: "2026-12-02T00:00:00Z",
        new_findings: 2,
        resolved_findings: 1,
        persistent_findings: 3,
        changed_findings: 1,
      },
      unavailable_metrics: [],
    };
    const markup = renderToStaticMarkup(<PostureDashboard posture={comparable} />);
    expect(markup).toContain("Comparable scan drift");
    expect(markup).toContain("New");
    expect(markup).toContain("Resolved");
    expect(markup).toContain("Persistent");
    expect(markup).toContain("Changed");
    expect(markup).toContain("2");
    expect(markup).toContain("1");
  });

  it("does not claim a successful scan when there is none", () => {
    const empty: SecurityPosture = {
      ...posture,
      open_findings: 0,
      findings_by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      high_priority_risks: [],
      last_successful_scan: null,
      scan_count: 0,
    };
    const markup = renderToStaticMarkup(<PostureDashboard posture={empty} />);
    expect(markup).toContain("No successful scan has been recorded yet");
    expect(markup).toContain("No findings are recorded yet");
    expect(markup).toContain("No findings are currently prioritised as high or critical");
  });
});
