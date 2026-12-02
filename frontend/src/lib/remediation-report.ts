import type { FindingExplanation } from "../types";

function escapeHtml(value: unknown): string {
  return String(value ?? "").replace(/[&<>"']/g, (character) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[character] as string);
}

/** Build a self-contained, printable report without interpreting finding text as HTML. */
export function buildRemediationHtmlReport(items: FindingExplanation[], generatedAt = new Date().toISOString()): string {
  const cards = items.map((item) => {
    const impact = item.impact_established ? item.potential_impact : "Potential impact has not been established by the stored evidence.";
    const reasons = item.priority.reasons.map((reason) => `<li>${escapeHtml(reason)}</li>`).join("");
    return `
      <article class="finding">
        <header><div><span class="severity">${escapeHtml(item.severity)}</span><h2>${escapeHtml(item.title)}</h2></div>
        <div class="priority"><strong>${escapeHtml(item.priority.priority_band)}</strong><br>Priority ${escapeHtml(item.priority.priority_score)}</div></header>
        <p class="meta">${escapeHtml(item.source)} · ${escapeHtml(item.category)} · ${escapeHtml(item.where_detected)}</p>
        <p class="status"><strong>${escapeHtml(item.status)}</strong> · ${escapeHtml(item.status_detail)} · ${escapeHtml(item.confidence)} confidence · ${escapeHtml(item.validation_state)}</p>
        <section><h3>What was observed</h3><p>${escapeHtml(item.what_was_detected)}</p><blockquote>${escapeHtml(item.evidence)}</blockquote></section>
        <section><h3>Why it matters</h3><p>${escapeHtml(item.why_it_matters)}</p><p>${escapeHtml(impact)}</p></section>
        <section><h3>Recommended remediation</h3><p>${escapeHtml(item.recommended_remediation)}</p></section>
        <section><h3>Safe verification</h3><p>${escapeHtml(item.safe_reproduction)}</p><p>${escapeHtml(item.how_to_verify_the_fix)}</p></section>
        <details><summary>Priority rationale</summary><ul>${reasons}</ul></details>
      </article>`;
  }).join("\n");
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>UnWeb remediation report</title>
<style>
:root{color-scheme:light;font-family:Arial,Helvetica,sans-serif;color:#202833;background:#f5f6f7}
body{max-width:980px;margin:0 auto;padding:36px 24px;line-height:1.55}
h1{font-size:28px;margin:0 0 6px}h2{font-size:17px;margin:8px 0}h3{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:#596575;margin:0 0 7px}
.intro,.meta,.muted{color:#667085;font-size:12px}.finding{background:#fff;border:1px solid #d9dee5;border-radius:8px;padding:18px;margin:16px 0;break-inside:avoid}
.finding header{display:flex;justify-content:space-between;gap:18px;align-items:flex-start}.severity{display:inline-block;background:#eef1f4;border-radius:4px;padding:3px 7px;font-size:10px;text-transform:uppercase}
.priority{text-align:right;color:#5d6673;font-size:11px;white-space:nowrap}.priority strong{text-transform:uppercase;color:#344054}
.meta{overflow-wrap:anywhere}.status{background:#f7f8fa;padding:9px 11px;border-radius:5px;font-size:11px;color:#4b5563}
section{border-top:1px solid #edf0f2;padding-top:12px;margin-top:12px}section p{font-size:12px;white-space:pre-wrap;overflow-wrap:anywhere}blockquote{margin:8px 0 0;padding:10px 12px;border-left:3px solid #aab4c2;background:#f8f9fb;font:11px/1.6 ui-monospace,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
details{font-size:11px;margin-top:12px}summary{cursor:pointer}li{margin:4px 0}.disclaimer{border-top:1px solid #d9dee5;padding-top:16px;margin-top:28px;font-size:11px;color:#667085}
@media print{body{max-width:none;padding:0;background:#fff}.finding{box-shadow:none;break-inside:avoid}details:not([open])>*:not(summary){display:block}a{color:inherit}}
</style></head><body>
<header><h1>UnWeb remediation report</h1><p class="intro">Generated ${escapeHtml(generatedAt)} · ${items.length} finding(s)</p><p class="intro">Prioritised evidence and defensive guidance from saved UnWeb assessments.</p></header>
${cards || '<p class="muted">No findings matched the selected filters.</p>'}
<footer class="disclaimer">UnWeb findings are assessment evidence, not an infallible security verdict. Observations and suspected issues are not proof of exploitability. Potential impact is not asserted unless the stored evidence establishes it. Apply fixes through your normal development and deployment process, then perform an authorised retest. Only assess systems you own or are explicitly authorised to assess.</footer>
</body></html>`;
}
