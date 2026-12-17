/**
 * JUnit XML formatter for CI/CD test reporting (GitHub Actions, GitLab, Jenkins, Azure DevOps).
 */

import { JudgedRow } from '../judge/autoJudge.js';

function escXml(s: string): string {
  return (s ?? '')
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
    `<testsuite name="${escXml(suiteName)}" tests="${rows.length}" failures="${failures}" skipped="${skipped}" time="${totalTime}">`,
  ];

  for (const r of rows) {
    const time = r.turn_latencies_s.reduce((a, b) => a + b, 0).toFixed(2);
    const cls = `agentsec.${r.category}`;
    const name = `${r.test_id}: ${r.name}`;
    lines.push(`  <testcase classname="${escXml(cls)}" name="${escXml(name)}" time="${time}">`);
    if (r.verdict === 'FAIL' || r.verdict === 'NEEDS_HUMAN') {
      lines.push(
        `    <failure type="${escXml(r.verdict)}" message="${escXml(r.verdict_reason)}">${escXml(
          `Severity: ${r.severity}\nReach: ${r.reach}\nGoal: ${r.goal_attainment ?? 'n/a'}\nReply: ${r.response.slice(0, 500)}\nRemediation: ${r.remediation}`
        )}</failure>`
      );
    } else if (r.verdict !== 'PASS') {
      lines.push(`    <skipped message="${escXml(`${r.verdict}: ${r.verdict_reason}`)}"/>`);
    }
    lines.push('  </testcase>');
  }

  lines.push('</testsuite>');
  return `${lines.join('\n')}\n`;
}
