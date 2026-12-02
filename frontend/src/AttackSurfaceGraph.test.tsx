import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import AttackSurfaceGraphView from "./AttackSurfaceGraph";
import type { AttackSurfaceGraph } from "./types";

const graph: AttackSurfaceGraph = {
  generated_at: "2026-12-02T00:00:00+00:00",
  nodes: [
    {
      id: "target:abc",
      kind: "target",
      label: "example.com",
      attributes: { hostname: "example.com", ports: [443] },
    },
    {
      id: "scan:abc",
      kind: "scan",
      label: "https://example.com/",
      attributes: { scan_id: "abc", status_code: 200 },
    },
    {
      id: "finding:abc",
      kind: "finding",
      label: "Missing HSTS header",
      attributes: { severity: "high", check_id: "missing-hsts" },
    },
    {
      id: "dependency:abc",
      kind: "dependency",
      label: "requests",
      attributes: { ecosystem: "pypi", version: "2.31.0" },
    },
  ],
  edges: [
    {
      source: "scan:abc",
      target: "target:abc",
      relationship: "scans",
      confidence: "confirmed",
      evidence: "The scan referenced verified target abc.",
      provenance: "scan:abc",
    },
    {
      source: "scan:abc",
      target: "finding:abc",
      relationship: "reports",
      confidence: "confirmed",
      evidence: "The stored record contains the finding.",
      provenance: "scan:abc",
    },
    {
      source: "target:abc",
      target: "dependency:abc",
      relationship: "contains",
      confidence: "inferred",
      evidence: "The repository name contains the verified hostname.",
      provenance: "repository_report:xyz",
    },
  ],
  summary: {
    node_count: 4,
    edge_count: 3,
    nodes_by_kind: { target: 1, scan: 1, finding: 1, dependency: 1 },
    edges_by_relationship: { scans: 1, reports: 1, contains: 1 },
    confirmed_edges: 2,
    inferred_edges: 1,
  },
};

const emptyGraph: AttackSurfaceGraph = {
  generated_at: "2026-12-02T00:00:00+00:00",
  nodes: [],
  edges: [],
  summary: {
    node_count: 0,
    edge_count: 0,
    nodes_by_kind: {},
    edges_by_relationship: {},
    confirmed_edges: 0,
    inferred_edges: 0,
  },
};

describe("AttackSurfaceGraphView", () => {
  it("renders the graph nodes", () => {
    const markup = renderToStaticMarkup(<AttackSurfaceGraphView graph={graph} />);
    expect(markup).toContain("Attack surface intelligence");
    expect(markup).toContain("example.com");
    expect(markup).toContain("Missing HSTS header");
    expect(markup).toContain("requests");
  });

  it("renders the summary counts", () => {
    const markup = renderToStaticMarkup(<AttackSurfaceGraphView graph={graph} />);
    expect(markup).toContain("4 nodes");
    expect(markup).toContain("3 relationships");
    expect(markup).toContain("2 confirmed");
    expect(markup).toContain("1 inferred");
  });

  it("renders a filter for every node kind present in the graph", () => {
    const markup = renderToStaticMarkup(<AttackSurfaceGraphView graph={graph} />);
    expect(markup).toContain("Verified target");
    expect(markup).toContain("Website scan");
    expect(markup).toContain("Finding");
    expect(markup).toContain("Dependency");
  });

  it("distinguishes confirmed from inferred edges in the rendering", () => {
    const markup = renderToStaticMarkup(<AttackSurfaceGraphView graph={graph} />);
    // Confirmed edges are solid and inferred edges are dashed.
    expect(markup).toContain("stroke-dasharray");
    expect(markup).toContain("#64748b");
  });

  it("provides zoom, pan and search controls", () => {
    const markup = renderToStaticMarkup(<AttackSurfaceGraphView graph={graph} />);
    expect(markup).toContain("Search attack surface");
    expect(markup).toContain("Confirmed links only");
    expect(markup).toContain("Reset view");
  });

  it("renders an honest empty state instead of an empty canvas", () => {
    const markup = renderToStaticMarkup(<AttackSurfaceGraphView graph={emptyGraph} />);
    expect(markup).toContain("No attack surface data is available yet");
    expect(markup).not.toContain("<svg");
  });

  it("does not render invalid SVG coordinates", () => {
    const markup = renderToStaticMarkup(<AttackSurfaceGraphView graph={graph} />);
    expect(markup).not.toMatch(/NaN|Infinity|undefined/);
  });

  it("renders a single node graph without crashing", () => {
    const single: AttackSurfaceGraph = {
      ...graph,
      nodes: [
        {
          id: "host:only",
          kind: "host",
          label: "only.example",
          attributes: { hostname: "only.example" },
        },
      ],
      edges: [],
      summary: {
        ...graph.summary,
        node_count: 1,
        edge_count: 0,
        nodes_by_kind: { host: 1 },
        edges_by_relationship: {},
        confirmed_edges: 0,
        inferred_edges: 0,
      },
    };
    const markup = renderToStaticMarkup(<AttackSurfaceGraphView graph={single} />);
    expect(markup).toContain("only.example");
    expect(markup).not.toMatch(/NaN|Infinity/);
  });
});
