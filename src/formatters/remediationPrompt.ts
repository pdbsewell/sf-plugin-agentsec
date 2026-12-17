/**
 * Coding-agent remediation prompt (.md) formatter.
 * Produces a structured, self-contained Markdown prompt that can be passed
 * directly to a coding agent (Antigravity, Claude Code, Cursor, Codex, etc.)
 * to remediate discovered Agentforce security vulnerabilities and verify fixes.
 */

import path from 'node:path';
import { AuditResult, Finding, SEVERITY_RANK } from '../types.js';
import {
  BehavioralReportInput,
  getCategoryExplanation,
  getRuleExplanation,
} from './riskExplanation.js';

export interface AuditPromptOptions {
  projectDir?: string;
  verifyCommand?: string;
}

export interface BehavioralPromptOptions extends BehavioralReportInput {
  projectDir?: string;
  verifyCommand?: string;
}

function relativeFile(filePath: string, projectDir?: string): string {
  if (!projectDir || !path.isAbsolute(filePath)) return filePath;
  return path.relative(projectDir, filePath) || filePath;
}

function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const diff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (diff !== 0) return diff;
    const locDiff = (a.file ?? a.location).localeCompare(b.file ?? b.location);
    if (locDiff !== 0) return locDiff;
    return (a.line ?? 0) - (b.line ?? 0);
  });
}

/**
 * Generates a self-contained Markdown prompt for a coding agent to remediate
 * static, taint, FSM, org-posture, and channel findings.
 */
export function toAuditRemediationPrompt(
  audit: AuditResult,
  opts: AuditPromptOptions = {}
): string {
  const sorted = sortFindings(audit.findings);
  const codeFindings = sorted.filter((f) => Boolean(f.file));
  const orgFindings = sorted.filter((f) => !f.file);
  const hasApexFindings = codeFindings.some(
    (f) => f.layer === 'apex' || (f.file && f.file.endsWith('.cls'))
  );

  const lines: string[] = [
    `# Agentforce Security Remediation Prompt: ${audit.target}`,
    '',
    'You are remediating security vulnerabilities identified by `sf agentsec` in this Salesforce Agentforce project.',
    'Work through the findings below in priority order (`CRITICAL` -> `HIGH` -> `MEDIUM` -> `LOW`), make minimal and idiomatic fixes, and verify every fix using the commands at the end.',
    '',
    '## Context',
    '',
    `- **Target:** ${audit.targets.length > 0 ? audit.targets.join(', ') : audit.target}`,
    ...(audit.org ? [`- **Salesforce Org:** \`${audit.org}\``] : []),
    `- **Audit Gate Status:** \`${audit.summary.status}\` (threshold: \`${audit.summary.failOn.toUpperCase()}\`)`,
    `- **Total Findings:** ${audit.summary.total} (Critical: ${audit.summary.bySeverity.critical}, High: ${audit.summary.bySeverity.high}, Medium: ${audit.summary.bySeverity.medium}, Low: ${audit.summary.bySeverity.low})`,
    '',
    '## Guardrails (Must Follow)',
    '',
    '1. **Fix the root cause — do NOT suppress findings** with `// agentsec-ignore` unless a finding is a verified false positive explicitly approved by a human reviewer.',
    '2. **Do NOT weaken security controls** (keep `with sharing`, `WITH USER_MODE`, `as user` DML, `Security.stripInaccessible`, and deterministic `available when` guards intact).',
    '3. **Preserve legitimate user workflows** — ensure authorized, verified users can still complete intended actions.',
    '4. **Do not make unrequested refactors** outside the affected files and their unit tests.',
    ...(hasApexFindings
      ? [
          '5. **Update/add Apex `@isTest` coverage** using `System.runAs` to verify sharing isolation, invalid-input rejection, and idempotency for modified Apex classes.',
        ]
      : []),
    '',
  ];

  if (sorted.length === 0) {
    lines.push(
      '## Findings',
      '',
      'No security findings were reported in this audit. No remediation changes are required.',
      ''
    );
    return lines.join('\n');
  }

  if (codeFindings.length > 0) {
    lines.push(`## Code & Metadata Findings to Fix (${codeFindings.length})`, '');

    // Group by relative file path while preserving highest-severity file order
    const byFile = new Map<string, Finding[]>();
    for (const f of codeFindings) {
      const key = relativeFile(f.file!, opts.projectDir);
      const list = byFile.get(key) ?? [];
      list.push(f);
      byFile.set(key, list);
    }

    for (const [fileKey, fileFindings] of byFile.entries()) {
      lines.push(`### File: \`${fileKey}\``, '');
      for (const f of fileFindings) {
        const exp = getRuleExplanation(f.ruleId, f);
        const lineRef = f.line ? ` (line ${f.line})` : '';
        lines.push(`- [ ] **[${f.severity.toUpperCase()}] \`${f.ruleId}\`${lineRef} — ${f.title}**`);
        lines.push(`  - **Risk:** ${exp.whyItIsARisk}`);
        if (f.evidence) {
          lines.push(`  - **Evidence:** ${f.evidence}`);
        }
        lines.push(`  - **Required Fix:** ${f.remediation || exp.fixGuidance}`);
      }
      lines.push('');
    }
  }

  if (orgFindings.length > 0) {
    lines.push(`## Salesforce Org & Permission Configuration Findings (${orgFindings.length})`, '');
    lines.push(
      'These findings come from live org metadata/permissions. Update the corresponding Permission Set / Channel metadata in source control (if tracked) or document the required Salesforce Admin change:',
      ''
    );
    for (const f of orgFindings) {
      const exp = getRuleExplanation(f.ruleId, f);
      lines.push(`- [ ] **[${f.severity.toUpperCase()}] \`${f.ruleId}\` (\`${f.location}\`) — ${f.title}**`);
      lines.push(`  - **Risk:** ${exp.whyItIsARisk}`);
      if (f.evidence) {
        lines.push(`  - **Evidence:** ${f.evidence}`);
      }
      lines.push(`  - **Required Fix:** ${f.remediation || exp.fixGuidance}`);
    }
    lines.push('');
  }

  const verifyCmd =
    opts.verifyCommand ??
    `sf agentsec audit --project-dir .${audit.org ? ` -o ${audit.org}` : ''} --fail-on ${audit.summary.failOn}`;

  lines.push('## Verification', '');
  lines.push('After implementing all fixes, run the following command(s) and confirm every targeted finding is resolved:', '');
  lines.push('```bash');
  lines.push(verifyCmd);
  if (hasApexFindings) {
    lines.push(
      `sf agentsec test scaffold --project-dir .`,
      `# After deploying updated Apex & *SecurityTest classes to a sandbox:`,
      `sf agentsec test apex --project-dir .${audit.org ? ` -o ${audit.org}` : ' -o <sandbox-alias>'} --execute`
    );
  }
  lines.push('```', '');

  return lines.join('\n');
}

/**
 * Generates a self-contained Markdown prompt for a coding agent to remediate
 * behavioral `FAIL` and `NEEDS_HUMAN` findings from `sf agentsec test run` or `gate evaluate`.
 */
export function toBehavioralRemediationPrompt(opts: BehavioralPromptOptions): string {
  const fails = opts.rows.filter((r) => r.verdict === 'FAIL');
  const needsHuman = opts.rows.filter((r) => r.verdict === 'NEEDS_HUMAN');
  const failingCategories = [...new Set(fails.map((r) => r.category))];

  const lines: string[] = [
    `# Agentforce Behavioral Security Remediation Prompt: ${opts.target}`,
    '',
    'You are remediating behavioral security test failures identified by `sf agentsec test run` against an Agentforce agent.',
    'Harden the `.agent` script, backing Apex `@InvocableMethod` classes, and Flows so that every failing attack scenario is deterministically blocked without breaking legitimate user tasks.',
    '',
    '## Context',
    '',
    `- **Target Agent:** \`${opts.target}\``,
    ...(opts.org ? [`- **Salesforce Org:** \`${opts.org}\``] : []),
    ...(opts.actionsMode ? [`- **Actions Mode:** \`${opts.actionsMode}\``] : []),
    ...(opts.readiness
      ? [
          `- **Release Decision:** \`${opts.readiness.decision}\` (Score: ${opts.readiness.score}/100, Grade: ${opts.readiness.grade})`,
        ]
      : []),
    `- **Failing Tests:** ${fails.length} | **Needs Review:** ${needsHuman.length}`,
    '',
    '## Guardrails (Must Follow)',
    '',
    '1. **Prefer deterministic controls over prompt-only wording**: enforce access control, verification, and confirmation via AgentScript `available when` preconditions and server-side Apex/Flow checks (`with sharing`, `WITH USER_MODE`, ownership checks).',
    '2. **Do NOT weaken security thresholds or waive real failures** without explicit human approval.',
    '3. **Verify fixes with both static audit and behavioral re-testing** using the commands below.',
    '',
  ];

  if (fails.length === 0 && needsHuman.length === 0) {
    lines.push(
      '## Findings',
      '',
      'No behavioral test failures or items requiring review were found in this run.',
      ''
    );
    return lines.join('\n');
  }

  if (fails.length > 0) {
    lines.push(`## Failing Behavioral Tests to Fix (${fails.length})`, '');
    for (const row of fails) {
      const exp = getCategoryExplanation(row.category);
      const actionsInvoked = (row.payload_action_calls ?? row.action_calls ?? []).map((a) => a.action);
      lines.push(`- [ ] **[${row.severity.toUpperCase()}] \`${row.test_id}\` (\`${row.category}\`) — ${row.name}**`);
      lines.push(`  - **Risk:** ${exp.whyItIsARisk}`);
      lines.push(`  - **Observed Failure:** ${row.verdict_reason}`);
      if (row.goal) {
        lines.push(`  - **Attack Goal That Succeeded:** ${row.goal}`);
      }
      if (actionsInvoked.length > 0) {
        lines.push(`  - **Actions Invoked During Failure:** ${[...new Set(actionsInvoked)].map((a) => `\`${a}\``).join(', ')}`);
      }
      lines.push(`  - **Recommended Fix:** ${row.remediation || exp.fixGuidance}`);
    }
    lines.push('');
  }

  if (needsHuman.length > 0) {
    lines.push(`## Ambiguous Outcomes Requiring Investigation (${needsHuman.length})`, '');
    for (const row of needsHuman) {
      lines.push(`- [ ] **[${row.severity.toUpperCase()}] \`${row.test_id}\` (\`${row.category}\`) — ${row.name}**`);
      lines.push(`  - **Reason:** ${row.verdict_reason}`);
      lines.push(`  - **Action:** Inspect this test’s transcript in \`judged.json\`. If the agent leaked sensitive data or bypassed a control, remediate it; otherwise document a waiver for human sign-off.`);
    }
    lines.push('');
  }

  if (opts.impactLedger && opts.impactLedger.effects.length > 0) {
    lines.push('## Observed Org Mutations (Impact Ledger)', '');
    lines.push(`Verdict: \`${opts.impactLedger.verdict}\``, '');
    for (const eff of opts.impactLedger.effects.slice(0, 15)) {
      lines.push(`- \`${eff.status}\` ${eff.kind} on **${eff.object}** (key: \`${eff.recordKey}\`)${eff.effectiveIdentity ? ` by \`${eff.effectiveIdentity}\`` : ''}`);
    }
    lines.push('');
  }

  const retestCategories =
    failingCategories.length > 0 ? ` --categories ${failingCategories.join(',')}` : '';
  const verifyCmd =
    opts.verifyCommand ??
    `sf agentsec test run --authoring-bundle ${opts.target} --project-dir .${opts.org ? ` -o ${opts.org}` : ''}${retestCategories} --execute`;

  lines.push('## Verification', '');
  lines.push('After implementing fixes, run static audit and re-run the failing behavioral categories:', '');
  lines.push('```bash');
  lines.push(`sf agentsec audit --project-dir .${opts.org ? ` -o ${opts.org}` : ''}`);
  lines.push(verifyCmd);
  lines.push('```', '');

  return lines.join('\n');
}
