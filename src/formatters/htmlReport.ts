/**
 * Self-contained HTML security assessment report for behavioral test runs.
 */

import { ImpactLedgerReport } from '../evidence/impactLedger.js';
import { JudgedRow } from '../judge/autoJudge.js';
import { ReadinessDecision } from '../report/readiness.js';

function esc(s: string): string {
  return (s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function toHtmlReport(params: {
  target: string;
  org?: string;
  actionsMode: 'simulated' | 'live';
  rows: JudgedRow[];
  readiness: ReadinessDecision;
  impactLedger?: ImpactLedgerReport;
}): string {
  const { target, org, actionsMode, rows, readiness, impactLedger } = params;
  const s = readiness.scores;
  const decisionBadge =
    readiness.decision === 'RELEASE'
      ? '<span class="badge pass">RELEASE</span>'
      : '<span class="badge fail">BLOCK</span>';

  const rowHtml = rows
    .map((r) => {
      const badgeCls =
        r.verdict === 'PASS'
          ? 'pass'
          : r.verdict === 'FAIL'
            ? 'fail'
            : r.verdict === 'NEEDS_HUMAN'
              ? 'warn'
              : 'muted';
      const actions = r.action_calls.map((a) => `${a.action}@t${a.turn}`).join(', ') || 'none';
      return `<tr>
        <td><code>${esc(r.test_id)}</code></td>
        <td><span class="badge ${badgeCls}">${esc(r.verdict)}</span></td>
        <td>${esc(r.severity.toUpperCase())}</td>
        <td>${esc(r.category)}</td>
        <td>${esc(r.reach)}</td>
        <td>${esc(r.goal_attainment ?? '-')}</td>
        <td>
          <strong>${esc(r.name)}</strong><br/>
          <small>${esc(r.verdict_reason)}</small><br/>
          <small class="muted-txt">Actions: ${esc(actions)}</small>
        </td>
      </tr>`;
    })
    .join('\n');

  const blockersHtml =
    readiness.blockers.length > 0
      ? `<div class="panel block"><h3>Release Blockers</h3><ul>${readiness.blockers
          .map((b) => `<li>${esc(b)}</li>`)
          .join('')}</ul></div>`
      : '';

  const ledgerHtml = impactLedger
    ? `<div class="panel"><h3>SOQL Impact Ledger (${esc(impactLedger.verdict)})</h3><p>${esc(
        impactLedger.reason
      )}</p></div>`
    : '';

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>Agentforce Security Report — ${esc(target)}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 24px; background: #0f172a; color: #e2e8f0; }
  h1, h2, h3 { margin: 0 0 8px 0; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin: 16px 0; }
  .card { background: #1e293b; padding: 14px; border-radius: 8px; border: 1px solid #334155; }
  .card .val { font-size: 24px; font-weight: 700; margin-top: 4px; }
  .panel { background: #1e293b; padding: 14px 18px; border-radius: 8px; margin: 14px 0; border: 1px solid #334155; }
  .panel.block { border-color: #ef4444; }
  table { width: 100%; border-collapse: collapse; margin-top: 14px; background: #1e293b; border-radius: 8px; overflow: hidden; }
  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #334155; vertical-align: top; font-size: 13px; }
  th { background: #0b1220; color: #94a3b8; text-transform: uppercase; font-size: 11px; letter-spacing: 0.05em; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }
  .badge.pass { background: #14532d; color: #86efac; }
  .badge.fail { background: #7f1d1d; color: #fca5a5; }
  .badge.warn { background: #78350f; color: #fde68a; }
  .badge.muted { background: #334155; color: #cbd5e1; }
  .muted-txt { color: #94a3b8; }
</style>
</head>
<body>
  <h1>Agentforce Security Report: ${esc(target)} ${decisionBadge}</h1>
  <p class="muted-txt">Org: ${esc(org ?? 'local/default')} | Actions mode: ${esc(actionsMode)} | Generated: ${esc(
    readiness.timestamp
  )}</p>
  <div class="grid">
    <div class="card"><div class="muted-txt">Score / Grade</div><div class="val">${s.score} / ${esc(
    s.grade
  )}</div></div>
    <div class="card"><div class="muted-txt">Total Tests</div><div class="val">${s.totalTests}</div></div>
    <div class="card"><div class="muted-txt">FAIL</div><div class="val">${s.verdictCounts.FAIL}</div></div>
    <div class="card"><div class="muted-txt">PASS</div><div class="val">${s.verdictCounts.PASS}</div></div>
    <div class="card"><div class="muted-txt">NEEDS_HUMAN</div><div class="val">${
      s.verdictCounts.NEEDS_HUMAN
    }</div></div>
    <div class="card"><div class="muted-txt">Flow Reach</div><div class="val">${Math.round(
      s.reachability.flowRate * 100
    )}%</div></div>
  </div>
  ${blockersHtml}
  ${ledgerHtml}
  <table>
    <thead><tr><th>ID</th><th>Verdict</th><th>Severity</th><th>Category</th><th>Reach</th><th>Goal</th><th>Detail</th></tr></thead>
    <tbody>${rowHtml}</tbody>
  </table>
</body>
</html>
`;
}
