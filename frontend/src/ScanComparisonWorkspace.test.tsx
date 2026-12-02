import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import ScanComparisonWorkspace from "./ScanComparisonWorkspace";

describe("ScanComparisonWorkspace", () => {
  it("renders scan selectors and an initial loading state", () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ items: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      ),
    );

    const markup = renderToStaticMarkup(<ScanComparisonWorkspace />);

    expect(markup).toContain('data-testid="scan-comparison-workspace"');
    expect(markup).toContain("Baseline scan");
    expect(markup).toContain("Current scan");
    expect(markup).toContain("Compare scans");

    vi.unstubAllGlobals();
  });
});
