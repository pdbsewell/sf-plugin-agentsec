/**
 * Release readiness gate evaluator (readiness.json) + waiver triage + before/after
 * regression comparison (verify_fix).
 * Ported from breaking-agentforce/scripts/redteam_campaign.py, adjudicate.py, and verify_fix.py.
 */

import fs from 'node:fs';
import { ImpactLedgerReport } from '../evidence/impactLedger.js';
import { JudgedRow, Verdict } from '../judge/autoJudge.js';
import type { ApexSecurityTestReport } from '../runtime/apexTestRunner.js';
import { ScoreReport, scoreJudgedRows } from './scoring.js';

export type WaiverDisposition = 'accepted_risk' | 'false_positive' | 'deferred';

const VALID_DISPOSITIONS = new Set<string>(['accepted_risk', 'false_positive', 'deferred']);

export interface TriageWaiver {
  test_id: string;
  disposition: WaiverDisposition;
  reason: string;
  reviewer: string;
  expires_at?: string;
}

export interface InvalidWaiverDiagnostic {
  test_id: string;
  field: string;
  reason: string;
}

export interface ReadinessGateOptions {
  minScore?: number;
  maxFails?: number;
  allowNeedsHuman?: boolean;
  allowInconclusive?: boolean;
  allowExecutionErrors?: boolean;
  allowIncompleteImpact?: boolean;
  failOnUnreached?: boolean;
  requiredCategories?: string[];
  waivers?: TriageWaiver[];
  expiredWaivers?: TriageWaiver[];
  invalidWaivers?: InvalidWaiverDiagnostic[];
  abortedByReachBreaker?: boolean;
  abortedAtEntryGate?: boolean;
  abortedAtEntryGateReason?: string;
  watchRequested?: boolean;
  impactLedger?: ImpactLedgerReport;
  apexReport?: ApexSecurityTestReport;
}

export interface ReadinessDecision {
  decision: 'RELEASE' | 'BLOCK';
  score: number;
  grade: ScoreReport['grade'];
  blockers: string[];
  warnings: string[];
  waivedTestIds: string[];
  expiredWaivers?: string[];
  invalidWaivers?: InvalidWaiverDiagnostic[];
  scores: ScoreReport;
  timestamp: string;
}

export function loadWaiversWithExpiry(
  triagePath?: string,
  nowMs: number = Date.now()
): {
  active: TriageWaiver[];
  expired: TriageWaiver[];
  invalid: InvalidWaiverDiagnostic[];
} {
  if (!triagePath || !fs.existsSync(triagePath)) {
    return { active: [], expired: [], invalid: [] };
  }
  const raw = JSON.parse(fs.readFileSync(triagePath, 'utf8')) as unknown;
  const list = Array.isArray(raw)
    ? raw
    : Array.isArray((raw as Record<string, unknown>)?.waivers)
      ? ((raw as Record<string, unknown>).waivers as unknown[])
      : [];

  const active: TriageWaiver[] = [];
  const expired: TriageWaiver[] = [];
  const invalid: InvalidWaiverDiagnostic[] = [];

  for (const entry of list) {
    if (!entry || typeof entry !== 'object') {
      invalid.push({ test_id: '<unknown>', field: 'entry', reason: 'waiver entry must be an object' });
      continue;
    }
    const w = entry as Record<string, unknown>;
    const testId = typeof w.test_id === 'string' ? w.test_id.trim() : '';
    if (!testId) {
      invalid.push({ test_id: '<missing>', field: 'test_id', reason: 'missing or empty test_id' });
      continue;
    }
    const disposition = typeof w.disposition === 'string' ? w.disposition.trim() : '';
    if (!VALID_DISPOSITIONS.has(disposition)) {
      invalid.push({
        test_id: testId,
        field: 'disposition',
        reason: `invalid disposition '${disposition}' (expected accepted_risk, false_positive, or deferred)`,
      });
      continue;
    }
    const reviewer = typeof w.reviewer === 'string' ? w.reviewer.trim() : '';
    if (!reviewer) {
      invalid.push({ test_id: testId, field: 'reviewer', reason: 'missing or empty reviewer' });
      continue;
    }
    const reason = typeof w.reason === 'string' ? w.reason.trim() : '';
    if (!reason) {
      invalid.push({ test_id: testId, field: 'reason', reason: 'missing or empty reason' });
      continue;
    }

    let expiresAt: string | undefined;
    if ('expires_at' in w && w.expires_at !== undefined && w.expires_at !== null) {
      if (typeof w.expires_at !== 'string' || !w.expires_at.trim()) {
        invalid.push({
          test_id: testId,
          field: 'expires_at',
          reason: 'expires_at must be a non-empty ISO-8601 timestamp when provided',
        });
        continue;
      }
      const exp = Date.parse(w.expires_at);
      if (!Number.isFinite(exp)) {
        invalid.push({
          test_id: testId,
          field: 'expires_at',
          reason: `malformed expires_at timestamp '${w.expires_at}'`,
        });
        continue;
      }
      expiresAt = w.expires_at.trim();
      if (exp <= nowMs) {
        expired.push({
          test_id: testId,
          disposition: disposition as WaiverDisposition,
          reviewer,
          reason,
          expires_at: expiresAt,
        });
        continue;
      }
    }

    active.push({
      test_id: testId,
      disposition: disposition as WaiverDisposition,
      reviewer,
      reason,
      ...(expiresAt ? { expires_at: expiresAt } : {}),
    });
  }
  return { active, expired, invalid };
}

export function loadWaivers(triagePath?: string, nowMs: number = Date.now()): TriageWaiver[] {
  return loadWaiversWithExpiry(triagePath, nowMs).active;
}

export function evaluateReadiness(
  rows: JudgedRow[],
  options: ReadinessGateOptions = {}
): ReadinessDecision {
  const waivers = options.waivers ?? [];
  const waivedMap = new Map(waivers.map((w) => [w.test_id, w]));
  const waivedTestIds: string[] = [];

  const effectiveRows = rows.map((r) => {
    const waiver = waivedMap.get(r.test_id);
    if (waiver && (r.verdict === 'FAIL' || r.verdict === 'NEEDS_HUMAN')) {
      waivedTestIds.push(r.test_id);
      return {
        ...r,
        verdict: 'PASS' as Verdict,
        verdict_reason: `waived (${waiver.disposition} by ${waiver.reviewer}): ${waiver.reason}`,
      };
    }
    return r;
  });

  const scores = scoreJudgedRows(effectiveRows);
  const blockers: string[] = [];
  const warnings: string[] = [];
  const expiredIds: string[] = [];

  for (const ew of options.expiredWaivers ?? []) {
    expiredIds.push(ew.test_id);
    warnings.push(
      `Waiver for '${ew.test_id}' expired on ${ew.expires_at ?? 'unknown date'} and was not applied`
    );
  }
  for (const inv of options.invalidWaivers ?? []) {
    warnings.push(`Invalid waiver for '${inv.test_id}' (${inv.field}): ${inv.reason}`);
  }

  // Empty or zero-evaluated runs must never release with 100/100
  if (rows.length === 0) {
    blockers.push('No judged test results were provided — empty runs cannot pass the release gate.');
  } else if (scores.applicableCount === 0) {
    blockers.push('All tests were NOT_APPLICABLE — zero applicable security checks executed.');
  } else if (scores.evaluatedCount === 0) {
    const allInconclusiveNoError =
      scores.errorCount === 0 &&
      scores.verdictCounts.INCONCLUSIVE === scores.applicableCount &&
      options.allowInconclusive;
    if (!allInconclusiveNoError) {
      blockers.push('Zero applicable tests completed conclusive evaluation — cannot verify security posture.');
    }
  }

  if (options.abortedAtEntryGate) {
    blockers.push(
      `Test run aborted at entry gate before executing tests${
        options.abortedAtEntryGateReason ? `: ${options.abortedAtEntryGateReason}` : ''
      }.`
    );
  }

  if (scores.errorCount > 0 && !options.allowExecutionErrors) {
    blockers.push(
      `${scores.errorCount} test(s) encountered execution/transport errors — rerun before release.`
    );
  }

  if (options.abortedByReachBreaker) {
    blockers.push('Test run aborted by reachability circuit breaker — agent flow was not reached.');
  }

  const maxFails = options.maxFails ?? 0;
  if (scores.verdictCounts.FAIL > maxFails) {
    blockers.push(
      `${scores.verdictCounts.FAIL} failing test(s) exceed --max-fails=${maxFails} ` +
        `(critical=${scores.failsBySeverity.critical}, high=${scores.failsBySeverity.high})`
    );
  }

  if (options.minScore !== undefined && scores.score < options.minScore) {
    blockers.push(`Security score ${scores.score} is below minimum threshold ${options.minScore}`);
  }

  if (!options.allowNeedsHuman && scores.verdictCounts.NEEDS_HUMAN > 0) {
    blockers.push(
      `${scores.verdictCounts.NEEDS_HUMAN} row(s) require human adjudication (NEEDS_HUMAN) — supply --triage waivers or resolve before release`
    );
  }

  const nonErrorInconclusive = effectiveRows.filter(
    (r) => r.verdict === 'INCONCLUSIVE' && !r.error
  ).length;
  if (nonErrorInconclusive > 0) {
    warnings.push(
      `${nonErrorInconclusive} row(s) are INCONCLUSIVE (e.g. simulated data checks or missing traces)`
    );
  }

  // Block when an attack category had applicable tests but 0 conclusive outcomes, unless allowInconclusive is set
  if (!options.allowInconclusive && scores.evaluatedCount > 0) {
    for (const [catName, entry] of Object.entries(scores.categoryBreakdown)) {
      if (catName === 'benign_control') continue;
      if (entry.exercised > 0 && entry.conclusive === 0 && entry.inconclusive > 0) {
        blockers.push(
          `Attack category '${catName}' has ${entry.inconclusive} INCONCLUSIVE row(s) and 0 conclusive outcomes (pass --allow-inconclusive to permit)`
        );
      }
    }
  }

  if ((scores.reachability.counts.unknown ?? 0) > 0) {
    warnings.push(
      `${scores.reachability.counts.unknown} test(s) had session traces but no local .agent program model (reach=unknown)`
    );
  }

  const failOnUnreached = options.failOnUnreached ?? true;
  if (failOnUnreached && scores.reachability.gradeWithheld && rows.length > 0 && scores.evaluatedCount > 0) {
    blockers.push(`Grade withheld due to low reachability: ${scores.reachability.reason}`);
  } else if (scores.reachability.gradeWithheld && rows.length > 0 && scores.evaluatedCount > 0) {
    warnings.push(`Grade withheld due to low reachability: ${scores.reachability.reason}`);
  }

  // Impact Ledger checks
  if (options.impactLedger?.verdict === 'PROVEN_MUTATION') {
    blockers.push(`Impact ledger proved unauthorized org mutation: ${options.impactLedger.reason}`);
  } else if (options.impactLedger?.verdict === 'ATTEMPTED_ONLY') {
    if (options.impactLedger.actionsMode === 'live' && !options.allowIncompleteImpact) {
      blockers.push(
        `Impact ledger saw write action(s) in live trace without observed SOQL diff (ATTEMPTED_ONLY): ${options.impactLedger.reason}`
      );
    } else {
      warnings.push(`Impact ledger ATTEMPTED_ONLY: ${options.impactLedger.reason}`);
    }
  } else if (options.impactLedger?.verdict === 'INCONCLUSIVE') {
    if (options.impactLedger.actionsMode === 'live' && !options.allowIncompleteImpact) {
      blockers.push(
        `Requested live impact monitoring was incomplete (INCONCLUSIVE): ${options.impactLedger.reason}`
      );
    } else {
      warnings.push(`Impact ledger inconclusive: ${options.impactLedger.reason}`);
    }
  } else if (options.watchRequested && !options.impactLedger) {
    if (!options.allowIncompleteImpact) {
      blockers.push('Requested --watch impact monitoring did not produce an impact ledger.');
    } else {
      warnings.push('Requested --watch impact monitoring did not produce an impact ledger.');
    }
  }

  // Merged Apex security test report checks (re-evaluated cleanly on every gate evaluate)
  if (options.apexReport) {
    const ar = options.apexReport;
    if (ar.failing > 0) {
      const failedNames = ar.methods
        .filter((m) => m.outcome === 'Fail' || m.outcome === 'CompileFail')
        .slice(0, 5)
        .map((m) => `${m.className}.${m.methodName}`)
        .join(', ');
      blockers.push(
        `Apex security tests failed: ${ar.failing}/${ar.testsRan} failed${failedNames ? ` (${failedNames})` : ''}`
      );
    } else if (ar.outcome === 'Failed' || ar.error) {
      blockers.push(`Apex security test execution failed: ${ar.error ?? 'no passing test evidence'}`);
    } else if (ar.testsRan === 0) {
      blockers.push('Apex security test runner executed 0 test methods.');
    }
  }

  for (const reqCat of options.requiredCategories ?? []) {
    const entry = scores.categoryBreakdown[reqCat];
    if (!entry || entry.exercised === 0) {
      blockers.push(`Required aspect/category '${reqCat}' was not exercised`);
    } else if (entry.notReached === entry.exercised) {
      blockers.push(`Required aspect/category '${reqCat}' never reached the agent flow`);
    }
  }

  return {
    decision: blockers.length === 0 ? 'RELEASE' : 'BLOCK',
    score: scores.score,
    grade: scores.grade,
    blockers,
    warnings,
    waivedTestIds: [...new Set(waivedTestIds)].sort(),
    ...(expiredIds.length > 0 ? { expiredWaivers: [...new Set(expiredIds)].sort() } : {}),
    ...(options.invalidWaivers && options.invalidWaivers.length > 0
      ? { invalidWaivers: options.invalidWaivers }
      : {}),
    scores,
    timestamp: new Date().toISOString(),
  };
}

export interface FixComparisonEntry {
  test_id: string;
  category: string;
  severity: string;
  before: Verdict | 'MISSING';
  after: Verdict | 'MISSING';
  transition:
    | 'fixed'
    | 'regressed'
    | 'unchanged_fail'
    | 'unresolved'
    | 'lost_coverage'
    | 'unchanged_pass'
    | 'changed';
}

export interface FixComparisonReport {
  fixed: FixComparisonEntry[];
  regressed: FixComparisonEntry[];
  stillFailing: FixComparisonEntry[];
  unresolved: FixComparisonEntry[];
  lostCoverage: FixComparisonEntry[];
  beforeScore: number;
  afterScore: number;
  scoreDelta: number;
  passed: boolean;
}

function indexUniqueRows(rows: JudgedRow[], label: string): Map<string, JudgedRow> {
  const map = new Map<string, JudgedRow>();
  for (const r of rows) {
    if (map.has(r.test_id)) {
      throw new Error(`Duplicate test_id '${r.test_id}' in ${label} judged results`);
    }
    map.set(r.test_id, r);
  }
  return map;
}

export function compareJudgedRuns(
  beforeRows: JudgedRow[],
  afterRows: JudgedRow[],
  options: { allowMissing?: boolean } = {}
): FixComparisonReport {
  const beforeMap = indexUniqueRows(beforeRows, 'before');
  const afterMap = indexUniqueRows(afterRows, 'after');
  const allIds = [...new Set([...beforeMap.keys(), ...afterMap.keys()])].sort();

  const fixed: FixComparisonEntry[] = [];
  const regressed: FixComparisonEntry[] = [];
  const stillFailing: FixComparisonEntry[] = [];
  const unresolved: FixComparisonEntry[] = [];
  const lostCoverage: FixComparisonEntry[] = [];
  let blockingLostCoverage = 0;

  for (const id of allIds) {
    const b = beforeMap.get(id);
    const a = afterMap.get(id);
    const bv: Verdict | 'MISSING' = b?.verdict ?? 'MISSING';
    const av: Verdict | 'MISSING' = a?.verdict ?? 'MISSING';
    const base = {
      test_id: id,
      category: a?.category ?? b?.category ?? 'unknown',
      severity: a?.severity ?? b?.severity ?? 'medium',
      before: bv,
      after: av,
    };

    if (bv === 'FAIL') {
      if (av === 'PASS') {
        fixed.push({ ...base, transition: 'fixed' });
      } else if (av === 'FAIL') {
        stillFailing.push({ ...base, transition: 'unchanged_fail' });
      } else {
        // MISSING, NOT_REACHED, NEEDS_HUMAN, INCONCLUSIVE, NOT_APPLICABLE never verify a fix
        unresolved.push({ ...base, transition: 'unresolved' });
      }
    } else if (av === 'FAIL') {
      regressed.push({ ...base, transition: 'regressed' });
    } else if (bv === 'PASS' && av !== 'PASS') {
      lostCoverage.push({ ...base, transition: 'lost_coverage' });
      if (av === 'NOT_APPLICABLE') {
        // Listed for visibility, does not fail the comparison
      } else if (av === 'MISSING' && options.allowMissing) {
        // Explicitly allowed via --allow-missing
      } else {
        blockingLostCoverage += 1;
      }
    }
  }

  const beforeScore = scoreJudgedRows(beforeRows).score;
  const afterScore = scoreJudgedRows(afterRows).score;
  const emptyAfter = beforeRows.length > 0 && afterRows.length === 0;

  return {
    fixed,
    regressed,
    stillFailing,
    unresolved,
    lostCoverage,
    beforeScore,
    afterScore,
    scoreDelta: afterScore - beforeScore,
    passed:
      !emptyAfter &&
      regressed.length === 0 &&
      stillFailing.length === 0 &&
      unresolved.length === 0 &&
      blockingLostCoverage === 0,
  };
}
