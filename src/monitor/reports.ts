/**
 * Self-contained HTML investigator report and plain-English stakeholder risk report
 * for `sf agentsec monitor` (M1).
 *
 * Security & honesty invariants:
 * - Scope, window, source status, and coverage gaps are displayed BEFORE incident counts.
 * - Zero external scripts, styles, or network assets.
 * - All dynamic fields are HTML-escaped and contain zero raw customer text or secrets.
 */

import type { MonitorScanResult } from './contracts.js';
import { escapeHtml } from './privacy.js';

export function toMonitorHtmlReport(result: MonitorScanResult): string {
  const { manifest, coverage, incidents } = result;
  const sevCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const inc of incidents) {
    sevCounts[inc.severity] = (sevCounts[inc.severity] ?? 0) + 1;
  }

  const coverageBannerClass = coverage.complete ? 'ok' : 'warn';
  const coverageBannerText = coverage.complete
    ? 'Coverage: COMPLETE for requested scope'
    : `Coverage: INCOMPLETE (${coverage.incompleteReasons.length} gap(s) — missing evidence cannot prove absence of activity)`;

  const sourceRows = coverage.sources
    .map(
      (s) => `<tr>
        <td><code>${escapeHtml(s.source)}</code></td>
        <td>${s.filesRead}</td>
        <td>${s.rowsRead}</td>
        <td>${s.malformedRows}</td>
        <td>${s.duplicateRows}</td>
        <td>${s.truncated ? 'YES' : 'no'}</td>
      </tr>`
    )
    .join('\n');

  const ruleRows = coverage.rules
    .map(
      (r) => `<tr>
        <td><code>${escapeHtml(r.ruleId)}</code></td>
        <td>${r.eligible}</td>
        <td>${r.evaluated}</td>
        <td>${r.skipped}</td>
        <td><strong>${r.findings}</strong></td>
        <td>${escapeHtml(
          Object.entries(r.skipReasons)
            .map(([k, v]) => `${k} (${v})`)
            .join(', ') || '—'
        )}</td>
      </tr>`
    )
    .join('\n');

  const incidentCards =
    incidents.length === 0
      ? `<p class="muted">No incidents detected for evaluated rules.${coverage.complete ? '' : ' Note: coverage is incomplete; review gaps above.'}</p>`
      : incidents
          .map(
            (inc) => `<div class="card sev-${escapeHtml(inc.severity)}">
              <div class="card-head">
                <span class="badge sev-${escapeHtml(inc.severity)}">${escapeHtml(inc.severity.toUpperCase())}</span>
                <code>${escapeHtml(inc.ruleId)}</code>
                <strong>${escapeHtml(inc.title)}</strong>
              </div>
              <div class="meta">
                ID: <code>${escapeHtml(inc.id)}</code> ·
                Scope: <code>${escapeHtml(inc.scope)}</code> ·
                Confidence: <code>${escapeHtml(inc.confidence)}</code> ·
                Control: <code>${escapeHtml(inc.controlResponse)}</code> ·
                Execution: <code>${escapeHtml(inc.execution)}</code> ·
                Impact: <code>${escapeHtml(inc.impact)}</code>
                ${inc.agentName ? ` · Agent: <code>${escapeHtml(inc.agentName)}${inc.agentVersion ? ` (${escapeHtml(inc.agentVersion)})` : ''}</code>` : ''}
                ${inc.sessionRef ? ` · Session: <code>${escapeHtml(inc.sessionRef)}</code>` : ''}
              </div>
              <p><strong>Observed:</strong> ${escapeHtml(inc.observed)}</p>
              <p><strong>Expected:</strong> ${escapeHtml(inc.expected)}</p>
              <p><strong>Uncertainty:</strong> ${escapeHtml(inc.uncertainty)}</p>
              <p><strong>Recommended Next Step:</strong> ${escapeHtml(inc.remediation)}</p>
              <p class="muted">Evidence refs: ${inc.evidenceIds.map((id) => `<code>${escapeHtml(id)}</code>`).join(', ')}</p>
            </div>`
          )
          .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>AgentSec Reactive Monitor Report — ${escapeHtml(manifest.orgScope)}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 24px; color: #1b2430; background: #f8fafc; line-height: 1.5; }
  h1, h2 { margin-top: 24px; }
  .banner { padding: 12px 16px; border-radius: 6px; font-weight: 600; margin: 16px 0; }
  .banner.ok { background: #e6f4ea; color: #137333; border: 1px solid #a8dab5; }
  .banner.warn { background: #fef7e0; color: #b06000; border: 1px solid #fbbc04; }
  table { border-collapse: collapse; width: 100%; background: #fff; margin: 12px 0; }
  th, td { border: 1px solid #dbe2ea; padding: 8px 10px; text-align: left; font-size: 13px; }
  th { background: #f1f5f9; }
  .card { background: #fff; border: 1px solid #dbe2ea; border-left: 5px solid #64748b; border-radius: 6px; padding: 14px 16px; margin: 12px 0; }
  .card.sev-critical { border-left-color: #c5221f; }
  .card.sev-high { border-left-color: #d93025; }
  .card.sev-medium { border-left-color: #e37400; }
  .badge { display: inline-block; padding: 2px 7px; border-radius: 4px; color: #fff; font-size: 11px; font-weight: 700; margin-right: 6px; }
  .badge.sev-critical { background: #c5221f; }
  .badge.sev-high { background: #d93025; }
  .badge.sev-medium { background: #e37400; }
  .badge.sev-low, .badge.sev-info { background: #475569; }
  .meta { font-size: 12px; color: #475569; margin: 6px 0 10px; }
  .muted { color: #64748b; font-size: 13px; }
  code { background: #f1f5f9; padding: 1px 4px; border-radius: 3px; font-size: 12px; }
</style>
</head>
<body>
  <h1>AgentSec Reactive Monitor Report</h1>
  <p class="muted">
    Scope: <code>${escapeHtml(manifest.orgScope)}</code> / Data Space: <code>${escapeHtml(manifest.dataSpace)}</code> ·
    Generated: <code>${escapeHtml(manifest.createdAt)}</code> ·
    Pseudonym Key: <code>${escapeHtml(manifest.pseudonymKeyId)}</code> ·
    Sessions: <strong>${coverage.totalSessions}</strong> ·
    Org Events: <strong>${coverage.totalOrgEvents}</strong>
  </p>

  <div class="banner ${coverageBannerClass}">${escapeHtml(coverageBannerText)}</div>
  ${
    coverage.incompleteReasons.length > 0
      ? `<ul>${coverage.incompleteReasons.map((r) => `<li>${escapeHtml(r)}</li>`).join('')}</ul>`
      : ''
  }

  <h2>1. Source &amp; Rule Coverage</h2>
  <table>
    <thead><tr><th>Source</th><th>Files</th><th>Rows Read</th><th>Malformed</th><th>Duplicates</th><th>Truncated</th></tr></thead>
    <tbody>${sourceRows}</tbody>
  </table>
  <table>
    <thead><tr><th>Rule</th><th>Eligible</th><th>Evaluated</th><th>Skipped</th><th>Findings</th><th>Skip Reasons</th></tr></thead>
    <tbody>${ruleRows}</tbody>
  </table>

  <h2>2. Incidents (${incidents.length}: Critical=${sevCounts.critical}, High=${sevCounts.high}, Medium=${sevCounts.medium}, Low=${sevCounts.low})</h2>
  ${incidentCards}
</body>
</html>`;
}

export function toMonitorRiskReport(result: MonitorScanResult): string {
  const { manifest, coverage, incidents } = result;
  const lines: string[] = [
    `# Agentforce Reactive Monitoring Risk Report: ${manifest.orgScope}`,
    '',
    `- **Data Space:** \`${manifest.dataSpace}\``,
    `- **Generated (UTC):** \`${manifest.createdAt}\``,
    `- **Sessions Inspected:** ${coverage.totalSessions} | **Org-Level Events Inspected:** ${coverage.totalOrgEvents}`,
    `- **Coverage Status:** \`${coverage.complete ? 'COMPLETE' : 'INCOMPLETE'}\``,
    `- **Incidents Detected:** ${incidents.length}`,
    '',
  ];

  if (!coverage.complete && coverage.incompleteReasons.length > 0) {
    lines.push('## Coverage Limitations (Read First)', '');
    lines.push(
      'Missing or unverified telemetry cannot prove that suspicious activity did not occur:',
      ''
    );
    for (const reason of coverage.incompleteReasons) {
      lines.push(`- ${reason}`);
    }
    lines.push('');
  }

  lines.push('## Findings Summary', '');
  if (incidents.length === 0) {
    lines.push(
      coverage.complete
        ? 'No reactive security incidents were detected across the evaluated rules and scope.'
        : 'No reactive security incidents were detected in the available telemetry, **but coverage is incomplete** (see Coverage Limitations above).',
      ''
    );
    return lines.join('\n');
  }

  for (const inc of incidents) {
    lines.push(`### [${inc.severity.toUpperCase()}] ${inc.title} (\`${inc.ruleId}\`)`, '');
    lines.push(
      `- **Scope:** \`${inc.scope}\`${inc.agentName ? ` | **Agent:** \`${inc.agentName}\`` : ''}${inc.sessionRef ? ` | **Session Ref:** \`${inc.sessionRef}\`` : ''}`
    );
    lines.push(
      `- **Control Response:** \`${inc.controlResponse}\` | **Execution:** \`${inc.execution}\` | **Business Impact:** \`${inc.impact}\` | **Confidence:** \`${inc.confidence}\``
    );
    lines.push(`- **What Was Observed:** ${inc.observed}`);
    lines.push(`- **Why This Matters / Uncertainty:** ${inc.uncertainty}`);
    lines.push(`- **Recommended Next Step:** ${inc.remediation}`);
    lines.push('');
  }

  return lines.join('\n');
}
