import { useEffect, useMemo, useState } from "react";
import { ArrowLeftRight, Download, RefreshCw } from "lucide-react";
import { apiRequest } from "./lib/api";
import type { ScanComparison, ScanHistoryItem } from "./types";
import "./ScanComparisonWorkspace.css";

type ComparisonEntry = ScanComparison["new"][number] | ScanComparison["resolved"][number] | ScanComparison["persistent"][number] | ScanComparison["changed"][number] | ScanComparison["reopened"][number] | ScanComparison["uncertain"][number];
type GroupKey = "new" | "resolved" | "persistent" | "changed" | "reopened" | "uncertain";

const GROUPS: { key: GroupKey; label: string; description: string }[] = [
  { key: "new", label: "New", description: "Findings present in the current scan and absent from a complete baseline." },
  { key: "resolved", label: "Resolved", description: "Findings absent from a crawl known to be complete. Review evidence before closing work." },
  { key: "persistent", label: "Persistent", description: "Findings present in both scans with no material evidence change." },
  { key: "changed", label: "Changed", description: "Findings present in both scans whose severity, confidence, validation state, evidence or impact changed." },
  { key: "reopened", label: "Reopened", description: "Previously resolved findings that have returned, when prior resolution history is available." },
  { key: "uncertain", label: "Uncertain", description: "Differences that cannot safely be classified because one of the crawls is incomplete or unknown." },
];

function scanLabel(item: ScanHistoryItem) {
  const host = (() => {
    try { return new URL(item.final_url).host; } catch { return item.final_url; }
  })();
  const date = new Date(item.scanned_at).toLocaleString();
  return `${host} · ${date} · ${item.id.slice(0, 8)}`;
}

function FindingCard({ entry, group }: { entry: ComparisonEntry; group: GroupKey }) {
  const finding = entry.finding;
  return (
    <article className="comparison-finding" data-testid={`comparison-${group}-finding`}>
      <div className="comparison-finding-main">
        <span className={`comparison-severity ${finding.severity}`}>{finding.severity}</span>
        <div>
          <b>{finding.title}</b>
          <small>{finding.source} · {finding.check_id} · {finding.validation_state} · {finding.confidence} confidence</small>
          <small>{finding.location.kind === "url" ? finding.location.value : `${finding.location.path}${finding.location.line ? `:${finding.location.line}` : ""}`}</small>
        </div>
      </div>
      {group === "uncertain" && "reason" in entry && entry.reason && <p className="comparison-reason">{entry.reason}</p>}
      {group === "changed" && "changes" in entry && (
        <ul className="comparison-changes">
          {entry.changes.map((change, index) => (
            <li key={index}><b>{change.attribute}</b>: {String(change.previous ?? "not recorded")} → {String(change.current ?? "not recorded")}</li>
          ))}
        </ul>
      )}
      <details>
        <summary>Evidence and remediation</summary>
        <p>{finding.evidence || "No evidence text was recorded."}</p>
        <p><b>Remediation:</b> {finding.remediation || "No remediation guidance was recorded."}</p>
      </details>
    </article>
  );
}

export default function ScanComparisonWorkspace() {
  const [scans, setScans] = useState<ScanHistoryItem[]>([]);
  const [baseline, setBaseline] = useState("");
  const [current, setCurrent] = useState("");
  const [comparison, setComparison] = useState<ScanComparison | null>(null);
  const [loadingScans, setLoadingScans] = useState(true);
  const [comparing, setComparing] = useState(false);
  const [error, setError] = useState("");

  async function refreshScans() {
    setLoadingScans(true);
    setError("");
    try {
      const response = await apiRequest<{ items: ScanHistoryItem[] }>("/api/scans?limit=50");
      const items = Array.isArray(response.items) ? response.items : [];
      setScans(items);
      setCurrent(items[0]?.id ?? "");
      setBaseline(items[1]?.id ?? "");
      setComparison(null);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load saved scans.");
    } finally {
      setLoadingScans(false);
    }
  }

  useEffect(() => { void refreshScans(); }, []);

  async function runComparison() {
    if (!baseline || !current || baseline === current) return;
    setComparing(true);
    setError("");
    setComparison(null);
    try {
      const query = new URLSearchParams({ baseline, current });
      const response = await apiRequest<ScanComparison>(`/api/scans/compare?${query.toString()}`);
      setComparison(response);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not compare the selected scans.");
    } finally {
      setComparing(false);
    }
  }

  const counts = useMemo(() => comparison ? [
    ["New", comparison.summary.new],
    ["Resolved", comparison.summary.resolved],
    ["Persistent", comparison.summary.persistent],
    ["Changed", comparison.summary.changed],
    ["Reopened", comparison.summary.reopened],
    ["Uncertain", comparison.summary.uncertain],
  ] as const : [], [comparison]);

  function entriesFor(key: GroupKey): ComparisonEntry[] {
    if (!comparison) return [];
    return comparison[key] as ComparisonEntry[];
  }

  return (
    <div className="comparison-workspace" data-testid="scan-comparison-workspace">
      <div className="comparison-heading">
        <div>
          <h2>Scan changes</h2>
          <p>Compare saved website scans. Missing findings are only called resolved when the newer crawl is known to be complete.</p>
        </div>
        <button type="button" className="download-code" onClick={() => void refreshScans()} disabled={loadingScans}>
          <RefreshCw size={14}/> {loadingScans ? "Refreshing…" : "Refresh scans"}
        </button>
      </div>

      <div className="comparison-selector panel">
        <label>Baseline scan
          <select aria-label="Baseline scan" value={baseline} onChange={event => { setBaseline(event.target.value); setComparison(null); }}>
            <option value="">Select baseline</option>
            {scans.map(item => <option key={item.id} value={item.id}>{scanLabel(item)}</option>)}
          </select>
        </label>
        <ArrowLeftRight className="comparison-arrow" size={17}/>
        <label>Current scan
          <select aria-label="Current scan" value={current} onChange={event => { setCurrent(event.target.value); setComparison(null); }}>
            <option value="">Select current scan</option>
            {scans.map(item => <option key={item.id} value={item.id}>{scanLabel(item)}</option>)}
          </select>
        </label>
        <button className="run" type="button" onClick={() => void runComparison()} disabled={comparing || !baseline || !current || baseline === current}>
          {comparing ? "Comparing…" : "Compare scans"}
        </button>
      </div>

      {error && <div className="comparison-error" role="alert">{error}</div>}
      {!loadingScans && scans.length === 0 && !error && (
        <div className="comparison-empty"><b>No saved website scans</b><p>Run at least two authorised website scans to compare changes over time.</p></div>
      )}
      {!loadingScans && scans.length === 1 && !error && (
        <div className="comparison-empty"><b>One scan saved</b><p>Run another scan of the same authorised target to see what changed.</p></div>
      )}
      {comparison && (
        <>
          <div className="comparison-completeness">
            <div><small>BASELINE CRAWL</small><b>{comparison.summary.baseline_complete ? "Complete" : "Incomplete or unknown"}</b><span>{comparison.baseline_scanned_at}</span></div>
            <div><small>CURRENT CRAWL</small><b>{comparison.summary.current_complete ? "Complete" : "Incomplete or unknown"}</b><span>{comparison.current_scanned_at}</span></div>
          </div>
          {(!comparison.summary.baseline_complete || !comparison.summary.current_complete) && (
            <p className="comparison-notice">At least one crawl is incomplete or predates crawl-completeness tracking. UnWeb will classify missing findings as uncertain rather than resolved or new.</p>
          )}
          <div className="comparison-counts">
            {counts.map(([label, count]) => <div key={label}><small>{label.toUpperCase()}</small><b>{count}</b></div>)}
          </div>
          <div className="comparison-toolbar">
            <h3>Comparison evidence</h3>
            <button className="download-code" type="button" onClick={() => {
              const blob = new Blob([JSON.stringify(comparison, null, 2)], { type: "application/json" });
              const url = URL.createObjectURL(blob);
              const anchor = document.createElement("a");
              anchor.href = url; anchor.download = "unweb-scan-comparison.json"; anchor.click();
              URL.revokeObjectURL(url);
            }}><Download size={14}/> Export comparison</button>
          </div>
          <div className="comparison-groups">
            {GROUPS.map(group => {
              const entries = entriesFor(group.key);
              return (
                <section className="comparison-group panel" key={group.key}>
                  <header><div><b>{group.label}</b><small>{group.description}</small></div><span>{entries.length}</span></header>
                  {entries.length ? entries.map((entry, index) => (
                    <FindingCard entry={entry} group={group.key} key={entry.fingerprint || `${entry.finding.finding_id}-${index}`}/>
                  )) : <p className="comparison-no-items">No {group.label.toLowerCase()} findings in this comparison.</p>}
                </section>
              );
            })}
          </div>
        </>
      )}
    </div>
  );
}
