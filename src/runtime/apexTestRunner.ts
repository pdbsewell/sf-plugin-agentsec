/**
 * Org-scoped Apex security test runner wrapper over `sf apex run test`.
 * Runs *SecurityTest (or specified) Apex @isTest classes against a Salesforce org,
 * parses structured method outcomes, emits JUnit XML, and optionally folds failures
 * into an existing Agentforce `readiness.json` release decision.
 */

import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import { ReadinessDecision } from '../report/readiness.js';
import { resolveSfInvocation } from '../salesforce/sfCli.js';

const execFileAsync = promisify(execFile);

export interface ApexTestMethodResult {
  className: string;
  methodName: string;
  outcome: 'Pass' | 'Fail' | 'CompileFail' | 'Skip';
  runTimeMs: number;
  message?: string;
  stackTrace?: string;
}

export interface ApexSecurityTestReport {
  mode: 'dry-run' | 'executed';
  org?: string;
  classNames: string[];
  outcome: 'Passed' | 'Failed' | 'Skipped' | 'DryRun';
  testsRan: number;
  passing: number;
  failing: number;
  methods: ApexTestMethodResult[];
  mergedReadinessPath?: string;
  error?: string;
}

export function discoverSecurityTestClasses(rootDir: string, suffix = 'SecurityTest.cls'): string[] {
  const found: string[] = [];
  const walk = (dir: string): void => {
    if (!fs.existsSync(dir)) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === 'node_modules' || entry.name === '.git' || entry.name === '.sfdx') continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith(suffix)) {
        found.push(path.basename(entry.name, '.cls'));
      }
    }
  };
  walk(rootDir);
  return [...new Set(found)].sort();
}

export function parseSfApexTestJson(rawStdout: string, classNames: string[], org?: string): ApexSecurityTestReport {
  let parsed: Record<string, unknown>;
  try {
    const start = rawStdout.indexOf('{');
    const jsonText = start >= 0 ? rawStdout.slice(start) : rawStdout;
    parsed = JSON.parse(jsonText) as Record<string, unknown>;
  } catch (err) {
    return {
      mode: 'executed',
      org,
      classNames,
      outcome: 'Failed',
      testsRan: 0,
      passing: 0,
      failing: 0,
      methods: [],
      error: `Failed to parse sf apex run test JSON: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  const result = (parsed.result as Record<string, unknown> | undefined) ?? parsed;
  const summary = (result.summary as Record<string, unknown> | undefined) ?? {};
  const rawTests = Array.isArray(result.tests) ? (result.tests as Record<string, unknown>[]) : [];

  const methods: ApexTestMethodResult[] = rawTests.map((t) => {
    const apexClass = (t.ApexClass as Record<string, unknown> | undefined) ?? {};
    const rawOut = String(t.Outcome ?? 'Fail');
    const outcome: ApexTestMethodResult['outcome'] =
      rawOut === 'Pass' || rawOut === 'Fail' || rawOut === 'CompileFail' || rawOut === 'Skip'
        ? rawOut
        : 'Fail';
    return {
      className: String(apexClass.Name ?? t.FullName?.toString().split('.')[0] ?? 'Unknown'),
      methodName: String(t.MethodName ?? 'unknown'),
      outcome,
      runTimeMs: Number(t.RunTime ?? 0) || 0,
      ...(t.Message ? { message: String(t.Message) } : {}),
      ...(t.StackTrace ? { stackTrace: String(t.StackTrace) } : {}),
    };
  });

  const passing = Number(summary.passing ?? methods.filter((m) => m.outcome === 'Pass').length);
  const failing = Number(summary.failing ?? methods.filter((m) => m.outcome === 'Fail' || m.outcome === 'CompileFail').length);
  const testsRan = Number(summary.testsRan ?? methods.length);
  const rawSummaryOutcome = String(summary.outcome ?? (failing === 0 && testsRan > 0 ? 'Passed' : 'Failed'));
  const outcome: ApexSecurityTestReport['outcome'] =
    rawSummaryOutcome === 'Passed' && failing === 0 ? 'Passed' : testsRan === 0 ? 'Skipped' : 'Failed';

  return {
    mode: 'executed',
    org,
    classNames,
    outcome,
    testsRan,
    passing,
    failing,
    methods,
    ...(parsed.message && outcome === 'Failed' ? { error: String(parsed.message) } : {}),
  };
}

export async function runSfApexSecurityTests(
  classNames: string[],
  org: string,
  timeoutMs = 180_000
): Promise<ApexSecurityTestReport> {
  const args = [
    'apex',
    'run',
    'test',
    '--synchronous',
    '--result-format',
    'json',
    '--target-org',
    org,
  ];
  for (const cls of classNames) {
    args.push('--class-names', cls);
  }

  const inv = resolveSfInvocation(args);
  try {
    const { stdout } = await execFileAsync(inv.command, inv.args, {
      timeout: timeoutMs,
      maxBuffer: 10 * 1024 * 1024,
    });
    return parseSfApexTestJson(stdout, classNames, org);
  } catch (err: unknown) {
    // `sf apex run test` exits with code 100 when tests fail, while still printing valid JSON to stdout
    const execErr = err as { stdout?: string; stderr?: string; message?: string };
    if (execErr.stdout && execErr.stdout.includes('{')) {
      return parseSfApexTestJson(execErr.stdout, classNames, org);
    }
    return {
      mode: 'executed',
      org,
      classNames,
      outcome: 'Failed',
      testsRan: 0,
      passing: 0,
      failing: 0,
      methods: [],
      error: execErr.stderr || execErr.message || String(err),
    };
  }
}

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export function apexReportToJunitXml(report: ApexSecurityTestReport): string {
  const totalSec = (
    report.methods.reduce((acc, m) => acc + m.runTimeMs, 0) / 1000
  ).toFixed(3);
  const cases = report.methods
    .map((m) => {
      const sec = (m.runTimeMs / 1000).toFixed(3);
      if (m.outcome === 'Pass') {
        return `    <testcase classname="${escapeXml(m.className)}" name="${escapeXml(m.methodName)}" time="${sec}" />`;
      }
      if (m.outcome === 'Skip') {
        return `    <testcase classname="${escapeXml(m.className)}" name="${escapeXml(m.methodName)}" time="${sec}"><skipped /></testcase>`;
      }
      const msg = escapeXml(m.message ?? 'Apex security test failed');
      const body = escapeXml([m.message, m.stackTrace].filter(Boolean).join('\n'));
      return `    <testcase classname="${escapeXml(m.className)}" name="${escapeXml(m.methodName)}" time="${sec}"><failure message="${msg}">${body}</failure></testcase>`;
    })
    .join('\n');

  return `<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="agentsec.apex" tests="${report.testsRan}" failures="${report.failing}" time="${totalSec}">
${cases}
  </testsuite>
</testsuites>
`;
}

export function mergeApexTestsIntoReadiness(
  readinessPath: string,
  report: ApexSecurityTestReport
): ReadinessDecision {
  const existing = JSON.parse(fs.readFileSync(readinessPath, 'utf8')) as ReadinessDecision;
  const blockers = [...(existing.blockers ?? [])];
  const warnings = [...(existing.warnings ?? [])];

  if (report.failing > 0) {
    const failedNames = report.methods
      .filter((m) => m.outcome === 'Fail' || m.outcome === 'CompileFail')
      .slice(0, 5)
      .map((m) => `${m.className}.${m.methodName}`)
      .join(', ');
    blockers.push(
      `Apex security tests failed: ${report.failing}/${report.testsRan} failed (${failedNames})`
    );
  } else if (report.error) {
    blockers.push(`Apex security test execution error: ${report.error}`);
  } else if (report.testsRan === 0) {
    warnings.push('Apex security test runner executed 0 test methods.');
  }

  const updated: ReadinessDecision = {
    ...existing,
    decision: blockers.length > 0 ? 'BLOCK' : existing.decision,
    blockers,
    warnings,
  };
  fs.writeFileSync(readinessPath, JSON.stringify(updated, null, 2));
  return updated;
}
