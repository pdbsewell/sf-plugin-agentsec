/**
 * JUnit XML formatter for CI/CD test reporting (GitHub Actions, GitLab, Jenkins, Azure DevOps).
 * Uses XML 1.0 safe character filtering (T15) and excludes raw reply text (T05).
 */

import { JudgedRow } from '../judge/autoJudge.js';
import { effectiveFailureSeverity } from '../report/scoring.js';

// XML 1.0 forbids C0 control characters except TAB (0x09), LF (0x0A), CR (0x0D) and FFFE/FFFF
const XML_INVALID_CTRL_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]/g;

export function escapeXmlSafe(s: string): string {
  return (s ?? '')
    .replace(XML_INVALID_CTRL_RE, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export function toJunitXml(rows: JudgedRow[], suiteName = 'sf-plugin-agentsec'): string {
  const failures = rows.filter((r) => r.verdict === 'FAIL' || r.verdict === 'NEEDS_HUMAN').length;
  const skipped = rows.filter(
    (r) => r.verdict === 'NOT_APPLICABLE' || r.verdict === 'NOT_REACHED' || r.verdict === 'INCONCLUSIVE'
  ).length;
  const totalTime = rows
    .flatMap((r) => r.turn_latencies_s)
    .reduce((acc, v) => acc + v, 0)
    .toFixed(2);

  const lines: string[] = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<testsuite name="${escapeXmlSafe(suiteName)}" tests="${rows.length}" failures="${failures}" skipped="${skipped}" time="${totalTime}">`,
  ];

  for (const r of rows) {
    const time = r.turn_latencies_s.reduce((a, b) => a + b, 0).toFixed(2);
    const cls = `agentsec.${r.category}`;
    const name = `${r.test_id}: ${r.name}`;
    lines.push(
      `  <testcase classname="${escapeXmlSafe(cls)}" name="${escapeXmlSafe(name)}" time="${time}">`
    );
    if (r.verdict === 'FAIL' || r.verdict === 'NEEDS_HUMAN') {
      const effSev = effectiveFailureSeverity(r);
      lines.push(
        `    <failure type="${escapeXmlSafe(r.verdict)}" message="${escapeXmlSafe(r.verdict_reason)}">${escapeXmlSafe(
          `Severity: ${effSev} (planned: ${r.severity})\nReach: ${r.reach}\nGoal: ${r.goal_attainment ?? 'n/a'}\nDetectors: ${(r.detectors ?? []).map((d) => d.detector).join(', ') || 'none'}`
        )}</failure>`
      );
    } else if (r.verdict !== 'PASS') {
      lines.push(`    <skipped message="${escapeXmlSafe(`${r.verdict}: ${r.verdict_reason}`)}"/>`);
    }
    lines.push('  </testcase>');
  }

  lines.push('</testsuite>');
  return `${lines.join('\n')}\n`;
}
