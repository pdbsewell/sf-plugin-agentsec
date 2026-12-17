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
  outcome: 'Passed' | 'Failed' | 'DryRun';
  exitCode?: number;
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
      if (
        entry.name === 'node_modules' ||
        entry.name === '.git' ||
        entry.name === '.sfdx' ||
        entry.name === '.agentsec'
      ) {
        continue;
      }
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

export function parseSfApexTestJson(
  rawStdout: string,
  classNames: string[],
  org?: string,
  opts: { exitCode?: number; stderr?: string } = {}
): ApexSecurityTestReport {
  let parsed: Record<string, unknown>;
  try {
    const start = rawStdout.indexOf('{');
    const jsonText = start >= 0 ? rawStdout.slice(start) : rawStdout;
    const val = JSON.parse(jsonText) as unknown;
    if (!val || typeof val !== 'object' || Array.isArray(val)) {
      throw new Error('JSON root is not an object');
    }
    parsed = val as Record<string, unknown>;
  } catch (err) {
    return {
      mode: 'executed',
      org,
      classNames,
      outcome: 'Failed',
      ...(opts.exitCode !== undefined ? { exitCode: opts.exitCode } : {}),
      testsRan: 0,
      passing: 0,
      failing: 0,
      methods: [],
      error: `Failed to parse sf apex run test JSON: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  const cliStatus = typeof parsed.status === 'number' ? parsed.status : opts.exitCode;
  const resultObj =
    parsed.result && typeof parsed.result === 'object' && !Array.isArray(parsed.result)
      ? (parsed.result as Record<string, unknown>)
      : null;

  // Distinguish a valid test result envelope from an error envelope or empty object
  const hasSummary = Boolean(
    resultObj?.summary && typeof resultObj.summary === 'object' && !Array.isArray(resultObj.summary)
  );
  const hasTestsArray = Array.isArray(resultObj?.tests);

  if (!resultObj || (!hasSummary && !hasTestsArray)) {
    const timedOutRunId =
      resultObj && typeof resultObj.testRunId === 'string' && resultObj.testRunId.trim()
        ? resultObj.testRunId.trim()
        : undefined;
    const diag = timedOutRunId
      ? `sf apex run test timed out waiting for async run '${timedOutRunId}' before results completed`
      : (typeof parsed.message === 'string' && parsed.message.trim()) ||
        (typeof parsed.name === 'string' && parsed.name.trim()) ||
        opts.stderr?.trim() ||
        'sf apex run test returned an error or incomplete response without test results';
    return {
      mode: 'executed',
      org,
      classNames,
      outcome: 'Failed',
      ...(cliStatus !== undefined ? { exitCode: cliStatus } : {}),
      testsRan: 0,
      passing: 0,
      failing: 0,
      methods: [],
      error: diag,
    };
  }

  const summary = (resultObj.summary as Record<string, unknown> | undefined) ?? {};
  const rawTests = Array.isArray(resultObj.tests) ? (resultObj.tests as Record<string, unknown>[]) : [];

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
  const failing = Number(
    summary.failing ?? methods.filter((m) => m.outcome === 'Fail' || m.outcome === 'CompileFail').length
  );
  const testsRan = Number(summary.testsRan ?? methods.length);
  const rawSummaryOutcome = String(summary.outcome ?? '');

  // Require positive evidence of completed test methods for an executed success
  if (testsRan === 0 || methods.length === 0) {
    const diag =
      (typeof parsed.message === 'string' && parsed.message.trim()) ||
      opts.stderr?.trim() ||
      `sf apex run test executed 0 test methods for requested class(es): ${classNames.join(', ')}`;
    return {
      mode: 'executed',
      org,
      classNames,
      outcome: 'Failed',
      ...(cliStatus !== undefined ? { exitCode: cliStatus } : {}),
      testsRan,
      passing,
      failing,
      methods,
      error: diag,
    };
  }

  const passed =
    failing === 0 &&
    passing > 0 &&
    (rawSummaryOutcome === '' || rawSummaryOutcome === 'Passed') &&
    (cliStatus === undefined || cliStatus === 0);

  return {
    mode: 'executed',
    org,
    classNames,
    outcome: passed ? 'Passed' : 'Failed',
    ...(cliStatus !== undefined ? { exitCode: cliStatus } : {}),
    testsRan,
    passing,
    failing,
    methods,
    ...(!passed && typeof parsed.message === 'string' && parsed.message.trim()
      ? { error: parsed.message.trim() }
      : !passed && failing === 0
        ? { error: opts.stderr?.trim() || `sf apex run test exited with status ${cliStatus ?? 'error'}` }
        : {}),
  };
}

export function buildSfApexTestArgs(
  classNames: string[],
  org: string,
  timeoutMs = 300_000
): string[] {
  const waitMinutes = Math.max(1, Math.ceil(timeoutMs / 60_000));
  const args = [
    'apex',
    'run',
    'test',
    '--wait',
    String(waitMinutes),
    '--result-format',
    'json',
    '--target-org',
    org,
  ];
  for (const cls of classNames) {
    args.push('--class-names', cls);
  }
  return args;
}

export async function runSfApexSecurityTests(
  classNames: string[],
  org: string,
  timeoutMs = 300_000
): Promise<ApexSecurityTestReport> {
  const args = buildSfApexTestArgs(classNames, org, timeoutMs);
  const inv = resolveSfInvocation(args);
  try {
    const { stdout, stderr } = await execFileAsync(inv.command, inv.args, {
      timeout: timeoutMs + 30_000,
      maxBuffer: 10 * 1024 * 1024,
    });
    return parseSfApexTestJson(stdout, classNames, org, { exitCode: 0, stderr });
  } catch (err: unknown) {
    // `sf apex run test` exits with code 100 when tests fail, while still printing valid JSON to stdout
    const execErr = err as { code?: number; stdout?: string; stderr?: string; message?: string };
    const exitCode = typeof execErr.code === 'number' ? execErr.code : 1;
    if (execErr.stdout && execErr.stdout.includes('{')) {
      return parseSfApexTestJson(execErr.stdout, classNames, org, {
        exitCode,
        stderr: execErr.stderr,
      });
    }
    return {
      mode: 'executed',
      org,
      classNames,
      outcome: 'Failed',
      exitCode,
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
  // If execution failed without any individual method records, emit a synthetic failing testcase
  if (report.outcome === 'Failed' && report.methods.length === 0) {
    const msg = escapeXml(report.error ?? 'Apex security test execution failed');
    return `<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="agentsec.apex" tests="1" failures="1" time="0.000">
    <testcase classname="agentsec.apex" name="execution" time="0.000"><failure message="${msg}">${msg}</failure></testcase>
  </testsuite>
</testsuites>
`;
  }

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
  // Always persist structured Apex evidence alongside readiness.json so `gate evaluate`
  // preserves it cleanly across repeated re-evaluations without duplicating blockers.
  const runDir = path.dirname(readinessPath);
  fs.writeFileSync(path.join(runDir, 'apex_security_tests.json'), JSON.stringify(report, null, 2));

  const existing = JSON.parse(fs.readFileSync(readinessPath, 'utf8')) as ReadinessDecision;
  // Strip any prior Apex blocker before recomputing so repeated merges never duplicate
  const blockers = (existing.blockers ?? []).filter(
    (b) => !b.startsWith('Apex security test')
  );
  const warnings = [...(existing.warnings ?? [])];

  if (report.failing > 0) {
    const failedNames = report.methods
      .filter((m) => m.outcome === 'Fail' || m.outcome === 'CompileFail')
      .slice(0, 5)
      .map((m) => `${m.className}.${m.methodName}`)
      .join(', ');
    blockers.push(
      `Apex security tests failed: ${report.failing}/${report.testsRan} failed${failedNames ? ` (${failedNames})` : ''}`
    );
  } else if (report.outcome === 'Failed' || report.error) {
    blockers.push(`Apex security test execution failed: ${report.error ?? 'no passing test evidence'}`);
  } else if (report.testsRan === 0) {
    blockers.push('Apex security test runner executed 0 test methods.');
  }

  if (existing.decision === 'BLOCK' && (existing.blockers ?? []).length === 0 && blockers.length === 0) {
    blockers.push('Prior readiness decision was BLOCK without recorded blocker details.');
  }

  const updated: ReadinessDecision = {
    ...existing,
    decision: blockers.length > 0 ? 'BLOCK' : 'RELEASE',
    blockers,
    warnings,
  };
  fs.writeFileSync(readinessPath, JSON.stringify(updated, null, 2));
  return updated;
}
