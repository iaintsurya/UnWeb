import { describe, expect, it } from "vitest";
import { buildRemediationHtmlReport } from "./remediation-report";
import type { FindingExplanation } from "../types";

function finding(overrides: Partial<FindingExplanation> = {}): FindingExplanation {
  return {
    finding_id: "finding-1", check_id: "header-check", source: "website",
    target: "https://example.test", title: "Missing header", category: "security-configuration",
    severity: "low", confidence: "medium", validation_state: "observed",
    status: "uncertain observation", status_detail: "A response header was not observed.",
    what_was_detected: "The response did not include the expected header.",
    where_detected: "https://example.test/", evidence: "Header missing",
    why_it_matters: "The configuration may reduce browser protections.",
    potential_impact: "Context dependent", impact_established: false,
    safe_reproduction: "Request the page normally.", recommended_remediation: "Configure the header.",
    how_to_verify_the_fix: "Repeat the authorised scan.",
    priority: {
      priority_score: 10, priority_band: "informational", severity: "low",
      original_severity: "low", confidence: "medium", validation_state: "observed",
      exposure: "unknown", asset_importance: "none", exploitability: "none",
      persistence_count: 1, reasons: ["Observation is not proof."],
    },
    ...overrides,
  };
}

describe("buildRemediationHtmlReport", () => {
  it("creates a printable self-contained report with the evidence disclaimer", () => {
    const html = buildRemediationHtmlReport([finding()], "2026-12-02T00:00:00Z");
    expect(html).toContain("<title>UnWeb remediation report</title>");
    expect(html).toContain("Generated 2026-12-02T00:00:00Z");
    expect(html).toContain("Potential impact has not been established");
    expect(html).toContain("not proof of exploitability");
  });

  it("escapes untrusted finding content rather than injecting markup", () => {
    const html = buildRemediationHtmlReport([finding({
      title: '<img src=x onerror="alert(1)">',
      evidence: "</blockquote><script>alert(1)</script>",
    })]);
    expect(html).toContain("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;");
    expect(html).toContain("&lt;/blockquote&gt;&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).not.toContain("<script>alert(1)</script>");
  });

  it("handles an empty filtered report", () => {
    expect(buildRemediationHtmlReport([])).toContain("No findings matched the selected filters.");
  });
});
