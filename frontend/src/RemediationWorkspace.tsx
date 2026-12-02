import { useEffect, useMemo, useState } from "react";
import { ClipboardCheck, Download, RefreshCw, ShieldAlert } from "lucide-react";
import { apiRequest } from "./lib/api";
import type { FindingExplanation } from "./types";
import { buildRemediationHtmlReport } from "./lib/remediation-report";
import "./RemediationWorkspace.css";

type SourceFilter = "all" | "website" | "repository";
type SeverityFilter = "all" | "critical" | "high" | "medium" | "low" | "info";

function saveJson(items: FindingExplanation[]) {
  const blob = new Blob([JSON.stringify(items, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = "unweb-remediation-workspace.json";
  anchor.click();
  URL.revokeObjectURL(url);
}

function saveHtmlReport(items: FindingExplanation[]) {
  const blob = new Blob([buildRemediationHtmlReport(items)], { type: "text/html;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = "unweb-remediation-report.html";
  anchor.click();
  URL.revokeObjectURL(url);
}

export default function RemediationWorkspace() {
  const [items, setItems] = useState<FindingExplanation[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [source, setSource] = useState<SourceFilter>("all");
  const [severity, setSeverity] = useState<SeverityFilter>("all");
  const [retestAcknowledged, setRetestAcknowledged] = useState<Record<string, boolean>>({});
  const [retestingId, setRetestingId] = useState<string | null>(null);
  const [retestFeedback, setRetestFeedback] = useState<Record<string, { kind: "success" | "error"; message: string }>>({});

  async function refresh() {
    setLoading(true);
    setError("");
    try {
      const response = await apiRequest<{ generated_at: string; items: FindingExplanation[] }>(
        "/api/findings/explain?limit=100",
      );
      setItems(Array.isArray(response.items) ? response.items : []);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load remediation guidance.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  async function retestWebsite(item: FindingExplanation) {
    const scanId = item.scan_id;
    if (!scanId || !item.scan_requested_url) return;
    if (!retestAcknowledged[scanId]) return;

    setRetestingId(scanId);
    setRetestFeedback(current => {
      const next = { ...current };
      delete next[scanId];
      return next;
    });
    try {
      const body: {
        url: string;
        max_pages: number;
        authorised: boolean;
        scope_paths: string[];
        target_id?: string;
      } = {
        url: item.scan_requested_url,
        max_pages: item.scan_page_limit ?? 8,
        authorised: true,
        scope_paths: item.scan_scope_paths?.length ? item.scan_scope_paths : ["/"],
      };
      if (item.scan_target_id) body.target_id = item.scan_target_id;

      const result = await apiRequest<{ id: string; crawl_complete?: boolean | null }>(
        "/api/scans",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        },
      );
      setRetestFeedback(current => ({
        ...current,
        [scanId]: {
          kind: "success",
          message: `New scan ${result.id} saved. Compare it with the earlier scan in Changes. Crawl status: ${result.crawl_complete === true ? "complete" : result.crawl_complete === false ? "incomplete" : "unknown"}.`,
        },
      }));
    } catch (reason) {
      setRetestFeedback(current => ({
        ...current,
        [scanId]: {
          kind: "error",
          message: reason instanceof Error ? reason.message : "The retest could not be completed.",
        },
      }));
    } finally {
      setRetestingId(null);
    }
  }

  const visible = useMemo(() => items
    .filter((item) => source === "all" || item.source === source)
    .filter((item) => severity === "all" || item.severity === severity)
    .slice()
    .sort((a, b) => b.priority.priority_score - a.priority.priority_score),
  [items, source, severity]);

  return (
    <div className="remediation-workspace" data-testid="remediation-workspace">
      <div className="remediation-toolbar">
        <div>
          <h2>Remediation workspace</h2>
          <p>Prioritised, evidence-backed guidance from your saved website scans and repository assessments.</p>
        </div>
        <div className="remediation-actions">
          <button className="download-code" type="button" onClick={() => void refresh()} disabled={loading}>
            <RefreshCw size={14}/> {loading ? "Refreshing…" : "Refresh"}
          </button>
          <button className="download-code" type="button" onClick={() => saveHtmlReport(visible)} disabled={!visible.length}>
            <Download size={14}/> Printable HTML
          </button>
          <button className="download-code" type="button" onClick={() => saveJson(visible)} disabled={!visible.length}>
            <Download size={14}/> Export JSON
          </button>
        </div>
      </div>

      <div className="remediation-filters">
        <label>Source
          <select value={source} onChange={(event) => setSource(event.target.value as SourceFilter)}>
            <option value="all">All sources</option>
            <option value="website">Website scans</option>
            <option value="repository">Repository analysis</option>
          </select>
        </label>
        <label>Severity
          <select value={severity} onChange={(event) => setSeverity(event.target.value as SeverityFilter)}>
            <option value="all">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Informational</option>
          </select>
        </label>
        <span>{visible.length} of {items.length} findings</span>
      </div>

      {error && <div className="remediation-error" role="alert">{error}</div>}
      {loading && <p className="remediation-empty">Loading saved finding explanations…</p>}
      {!loading && !error && items.length === 0 && (
        <div className="remediation-empty">
          <ClipboardCheck size={22}/>
          <b>No saved findings yet</b>
          <p>Run an authorised website scan or repository assessment. Findings with stored evidence will appear here.</p>
        </div>
      )}
      {!loading && !error && items.length > 0 && visible.length === 0 && (
        <p className="remediation-empty">No findings match the selected filters.</p>
      )}

      <div className="remediation-list">
        {visible.map((item, index) => (
          <article className="remediation-card" key={item.finding_id || `${item.check_id}-${index}`}>
            <header className="remediation-card-header">
              <div className="remediation-title">
                <span className={`remediation-severity ${item.severity}`}>{item.severity}</span>
                <div>
                  <h3>{item.title}</h3>
                  <small>{item.source} · {item.category} · {item.where_detected}</small>
                </div>
              </div>
              <div className="remediation-priority">
                <b>{item.priority.priority_band}</b>
                <small>priority {item.priority.priority_score}</small>
              </div>
            </header>

            <div className="remediation-status">
              <ShieldAlert size={14}/>
              <span><b>{item.status}</b> · {item.status_detail}</span>
              <small>{item.confidence} confidence</small>
            </div>

            <div className="remediation-evidence-grid">
              <section>
                <h4>What was observed</h4>
                <p>{item.what_was_detected}</p>
                <blockquote>{item.evidence}</blockquote>
              </section>
              <section>
                <h4>Why it matters</h4>
                <p>{item.why_it_matters}</p>
                <p className="remediation-muted">{item.impact_established ? item.potential_impact : "Potential impact has not been established by the stored evidence."}</p>
              </section>
            </div>

            <div className="remediation-guidance">
              <section>
                <h4>Recommended remediation</h4>
                <p>{item.recommended_remediation}</p>
              </section>
              <section>
                <h4>Safe verification</h4>
                <p>{item.safe_reproduction}</p>
                <p>{item.how_to_verify_the_fix}</p>
              </section>
            </div>

            {item.source === "website" && item.scan_id && item.scan_requested_url && (
              <div className="remediation-retest">
                <label>
                  <input
                    type="checkbox"
                    checked={Boolean(retestAcknowledged[item.scan_id])}
                    onChange={event => setRetestAcknowledged(current => ({
                      ...current,
                      [item.scan_id as string]: event.target.checked,
                    }))}
                  />
                  I still have permission to rescan this target within the original scope.
                </label>
                <button
                  type="button"
                  className="download-code"
                  disabled={!retestAcknowledged[item.scan_id] || retestingId === item.scan_id}
                  onClick={() => void retestWebsite(item)}
                >
                  <RefreshCw size={13}/>
                  {retestingId === item.scan_id ? "Retesting…" : "Retest original scan"}
                </button>
                {retestFeedback[item.scan_id] && (
                  <p className={`remediation-retest-feedback ${retestFeedback[item.scan_id].kind}`} role="status">
                    {retestFeedback[item.scan_id].message}
                  </p>
                )}
              </div>
            )}
            <details className="remediation-priority-details">
              <summary>Why this priority?</summary>
              <ul>{item.priority.reasons.map((reason, reasonIndex) => <li key={reasonIndex}>{reason}</li>)}</ul>
            </details>
          </article>
        ))}
      </div>

      <p className="remediation-disclaimer">
        UnWeb does not automatically change target systems or claim that a finding is fixed. Apply changes through your normal deployment process, then run a new authorised scan and review the resulting evidence.
      </p>
    </div>
  );
}
