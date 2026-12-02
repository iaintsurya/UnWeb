import {ShieldCheck,TriangleAlert,Activity,Server,FileSearch,Clock3} from "lucide-react";
import type {SecurityPosture} from "./types";

const SEVERITY_ORDER=["critical","high","medium","low","info"] as const;
const SEVERITY_COLOURS:Record<string,string>={
  critical:"#f43f5e",
  high:"#fb7185",
  medium:"#fbbf24",
  low:"#4ade80",
  info:"#60a5fa",
};

export default function PostureDashboard({posture}:{posture:SecurityPosture}){
  const maxSeverity=Math.max(1,...SEVERITY_ORDER.map(key=>posture.findings_by_severity[key]??0));

  return (
    <div className="panel" data-testid="posture-dashboard">
      <h3>Security posture</h3>

      <div className="posture-metrics">
        <div className="posture-metric">
          <ShieldCheck size={16}/>
          <span className="posture-value">{posture.verified_assets}</span>
          <span className="posture-label">Verified assets</span>
        </div>
        <div className="posture-metric">
          <Activity size={16}/>
          <span className="posture-value">{posture.scanned_assets}</span>
          <span className="posture-label">Scanned assets</span>
        </div>
        <div className="posture-metric">
          <FileSearch size={16}/>
          <span className="posture-value">{posture.repository_analyses}</span>
          <span className="posture-label">Repository analyses</span>
        </div>
        <div className="posture-metric">
          <TriangleAlert size={16}/>
          <span className="posture-value">{posture.open_findings}</span>
          <span className="posture-label">Open findings</span>
        </div>
        <div className="posture-metric">
          <Server size={16}/>
          <span className="posture-value">{posture.scan_count}</span>
          <span className="posture-label">Scans recorded</span>
        </div>
      </div>

      <div className="posture-columns">
        <section className="posture-section">
          <h4>Findings by severity</h4>
          {posture.open_findings===0&&(
            <p className="muted">No findings are recorded yet.</p>
          )}
          <ul className="severity-bars">
            {SEVERITY_ORDER.map(severity=>{
              const count=posture.findings_by_severity[severity]??0;
              return (
                <li key={severity}>
                  <span className="severity-name" style={{color:SEVERITY_COLOURS[severity]}}>{severity}</span>
                  <span className="severity-track">
                    <span
                      className="severity-fill"
                      style={{
                        width:`${Math.round((count/maxSeverity)*100)}%`,
                        background:SEVERITY_COLOURS[severity],
                      }}
                    />
                  </span>
                  <span className="severity-count">{count}</span>
                </li>
              );
            })}
          </ul>
        </section>

        <section className="posture-section">
          <h4>Last successful scan</h4>
          {posture.last_successful_scan?(
            <p className="posture-timestamp"><Clock3 size={13}/> {posture.last_successful_scan}</p>
          ):(
            <p className="muted">No successful scan has been recorded yet.</p>
          )}

          <h4>High priority risks</h4>
          {posture.high_priority_risks.length===0&&(
            <p className="muted">No findings are currently prioritised as high or critical.</p>
          )}
          <ul className="risk-list">
            {posture.high_priority_risks.map(risk=>(
              <li key={risk.finding.finding_id}>
                <span className="risk-band" data-band={risk.priority_band}>{risk.priority_band}</span>
                <span className="risk-title">{risk.finding.title}</span>
                <span className="risk-score">{risk.priority_score}</span>
                <span className="risk-reason">{risk.reasons[0]}</span>
              </li>
            ))}
          </ul>
        </section>
      </div>

      <section className="posture-section posture-drift" data-testid="posture-drift">
        <h4>Comparable scan drift</h4>
        {posture.drift.available ? (
          <>
            <p className="muted">Latest comparable, known-complete scans: {posture.drift.baseline_scanned_at} → {posture.drift.current_scanned_at}</p>
            <div className="posture-metrics">
              <div className="posture-metric"><span className="posture-value">{posture.drift.new_findings}</span><span className="posture-label">New</span></div>
              <div className="posture-metric"><span className="posture-value">{posture.drift.resolved_findings}</span><span className="posture-label">Resolved</span></div>
              <div className="posture-metric"><span className="posture-value">{posture.drift.persistent_findings}</span><span className="posture-label">Persistent</span></div>
              <div className="posture-metric"><span className="posture-value">{posture.drift.changed_findings}</span><span className="posture-label">Changed</span></div>
            </div>
            <p className="muted">Compared only scans with the same requested URL, path scope and page budget. These counts describe evidence changes, not proof that a vulnerability was exploited or fixed.</p>
          </>
        ) : (
          <p className="muted" data-testid="posture-drift-unavailable">{posture.drift.reason || "Not enough comparable, known-complete scans are available yet."}</p>
        )}
      </section>
      {posture.unavailable_metrics.length>0&&(
        <p className="muted posture-unavailable" data-testid="posture-unavailable">
          Not evaluated: {posture.unavailable_metrics.join(", ")}. A metric is unavailable until its evidence prerequisites are met.
        </p>
      )}
    </div>
  );
}
