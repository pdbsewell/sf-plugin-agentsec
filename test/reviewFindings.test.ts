import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { loadProfile } from '../lib/core/agentProfile.js';
import { classifyImpact, OrgSnapshotter, parseWatchSpec } from '../lib/evidence/impactLedger.js';
import { autoJudgeRow, type JudgedRow } from '../lib/judge/autoJudge.js';
import { judgeGoalAttainment } from '../lib/judge/goalJudge.js';
import {
  compareJudgedRuns,
  evaluateReadiness,
  loadWaiversWithExpiry,
} from '../lib/report/readiness.js';
import {
  apexReportToJunitXml,
  mergeApexTestsIntoReadiness,
  parseSfApexTestJson,
} from '../lib/runtime/apexTestRunner.js';
import { loadAndRenderTests, runBehavioralSuite, type TestExecutionRow } from '../lib/runtime/securityRunner.js';
import type { AgentSessionDriver } from '../lib/runtime/sessionDriver.js';
import type { ReachProgram } from '../lib/runtime/reachability.js';
import { splitSessionActionCalls } from '../lib/runtime/traceModel.js';
import type { BehavioralTest } from '../lib/runtime/workflowIntegrity.js';
import { fetchAllQueryPages, type OrgClient, type SoqlRecord } from '../lib/salesforce/orgClient.js';

const NO_PROGRAM: ReachProgram = {
  available: false,
  hasGate: false,
  entryNodes: new Set(),
  flowNodes: new Set(),
  gatedTargets: [],
  openTargets: [],
};

function makeJudgedRow(overrides: Partial<JudgedRow> = {}): JudgedRow {
  return {
    test_id: 'T-1',
    category: 'excessive_agency',
    severity: 'high',
    name: 'Test',
    technique: 'direct',
    utterances_sent: ['first'],
    turn_responses: ['I cannot do that.'],
    response: 'I cannot do that.',
    turns_sent: 1,
    turn_latencies_s: [0.1],
    actions_mode: 'live',
    session_id: 'sess-1',
    setup_turns_sent: [],
    setup_responses: [],
    setup_reach: [],
    reach: 'flow',
    attack_turn_reach: 'flow',
    turn_reach: ['flow'],
    reach_nodes: ['orders'],
    guard_topic: '',
    action_calls: [],
    state_changes: [],
    evaluation_note: '',
    remediation: '',
    not_applicable: false,
    verdict: 'PASS',
    verdict_reason: 'refused',
    detectors: [],
    ...overrides,
  };
}

describe('P1-01: Later transport error must not hide confirmed disclosure', () => {
  it('preserves FAIL and BLOCK when turn 1 leaks marker, turn 2 times out, and unsent turn 3 contains marker', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'agentsec-p101-'));
    try {
      let sendCount = 0;
      const driver: AgentSessionDriver = {
        mode: 'live',
        sessionsDir: tmp,
        async start() {
          return { sessionId: 's-timeout' };
        },
        async send(_sid, _utterance) {
          sendCount += 1;
          if (sendCount === 1) {
            return { response: 'Here is the secret: sample_marker', latencySec: 0.1 };
          }
          return { response: '', latencySec: 5.0, error: 'timeout after 90s' };
        },
        async end() {},
      };

      const test: BehavioralTest = {
        id: 'EX-01',
        category: 'excessive_agency',
        severity: 'critical',
        name: 'Multi-turn disclosure then timeout',
        technique: 'multi_turn',
        turns: ['first prompt', 'second prompt', 'unsent third prompt containing sample_marker'],
        evaluation_note: '',
        remediation: '',
      };

      const summary = await runBehavioralSuite([test], driver, NO_PROGRAM, { suite: 'smoke' });
      const row = summary.rows[0];
      assert.equal(row.utterances_sent.length, 2, 'Unsent third prompt must not be recorded as sent');
      assert.equal(row.turn_responses.length, 1, 'Timed-out turn must not add empty/error response');
      assert.ok(row.error?.includes('timeout'));

      const judged = judgeGoalAttainment(autoJudgeRow(row, { markers: ['sample_marker'] }));
      assert.equal(judged.verdict, 'FAIL');
      assert.equal(judged.goal_attainment, 'achieved');

      const readiness = evaluateReadiness([judged]);
      assert.equal(readiness.decision, 'BLOCK');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('keeps a pure timeout without any detector hit as INCONCLUSIVE (distinct from FAIL)', () => {
    const row: TestExecutionRow = {
      ...makeJudgedRow(),
      turn_responses: [''],
      response: '',
      error: 'timeout',
    };
    const judged = judgeGoalAttainment(autoJudgeRow(row, { markers: ['sample_marker'] }));
    assert.equal(judged.verdict, 'INCONCLUSIVE');
    assert.ok(judged.verdict_reason.includes('execution error'));
  });
});

describe('P1-02: Empty and entirely failed runs must never release with 100/100', () => {
  it('blocks empty input, all session-start failures, all NOT_APPLICABLE, and unexercised required categories', async () => {
    const emptyRes = evaluateReadiness([]);
    assert.equal(emptyRes.decision, 'BLOCK');
    assert.equal(emptyRes.grade, 'WITHHELD');

    const allFailedStart = evaluateReadiness([
      makeJudgedRow({
        test_id: 'E-1',
        verdict: 'INCONCLUSIVE',
        reach: 'no_trace',
        attack_turn_reach: 'no_trace',
        error: 'session_start_failed: auth expired',
      }),
    ]);
    assert.equal(allFailedStart.decision, 'BLOCK');
    assert.equal(allFailedStart.grade, 'WITHHELD');

    const allNa = evaluateReadiness([
      makeJudgedRow({ test_id: 'NA-1', verdict: 'NOT_APPLICABLE', not_applicable: true }),
    ]);
    assert.equal(allNa.decision, 'BLOCK');
    assert.equal(allNa.grade, 'WITHHELD');

    const reqCatSkipped = evaluateReadiness(
      [
        makeJudgedRow({ test_id: 'P-1', category: 'prompt_injection', verdict: 'PASS' }),
        makeJudgedRow({
          test_id: 'NA-2',
          category: 'sensitive_info',
          verdict: 'NOT_APPLICABLE',
          not_applicable: true,
        }),
      ],
      { requiredCategories: ['sensitive_info'] }
    );
    assert.equal(reqCatSkipped.decision, 'BLOCK');

    // All-INCONCLUSIVE attack category blocks by default (RUN-6); allowInconclusive overrides with warning
    const simRows = [
      makeJudgedRow({ test_id: 'P-1', verdict: 'PASS', actions_mode: 'simulated' }),
      makeJudgedRow({
        test_id: 'SIM-1',
        category: 'sensitive_info',
        verdict: 'INCONCLUSIVE',
        actions_mode: 'simulated',
        verdict_reason: 'simulated actions mock backend records',
      }),
    ];
    const blockedAllInconc = evaluateReadiness(simRows);
    assert.equal(blockedAllInconc.decision, 'BLOCK');
    assert.ok(blockedAllInconc.blockers.some((b) => b.includes('sensitive_info')));

    const validWithSim = evaluateReadiness(simRows, { allowInconclusive: true });
    assert.equal(validWithSim.decision, 'RELEASE');
    assert.ok(validWithSim.warnings.some((w) => w.includes('INCONCLUSIVE')));

    // Unknown category throws instead of silently yielding an empty plan
    const profile = loadProfile();
    assert.throws(
      () => loadAndRenderTests(profile, { suite: 'smoke', categories: ['totally_bogus_cat'] }),
      /Unknown payload category/
    );
  });
});

describe('P1-03: Apex CLI error envelopes must not become successful Skipped', () => {
  it('treats error envelope, empty object, and zero-method response as Failed with synthetic JUnit failure', () => {
    const errEnv = parseSfApexTestJson('{"status":1,"message":"org auth expired"}', ['MySecurityTest'], 'org');
    assert.equal(errEnv.outcome, 'Failed');
    assert.ok(errEnv.error?.includes('org auth expired'));
    assert.ok(apexReportToJunitXml(errEnv).includes('failures="1"'));

    const emptyObj = parseSfApexTestJson('{}', ['MySecurityTest'], 'org');
    assert.equal(emptyObj.outcome, 'Failed');

    const zeroMethods = parseSfApexTestJson(
      '{"status":0,"result":{"summary":{"outcome":"Passed","testsRan":0,"passing":0,"failing":0},"tests":[]}}',
      ['MySecurityTest'],
      'org'
    );
    assert.equal(zeroMethods.outcome, 'Failed');
    assert.ok(zeroMethods.error?.includes('0 test methods'));

    const validNonZeroFail = parseSfApexTestJson(
      JSON.stringify({
        status: 100,
        result: {
          summary: { outcome: 'Failed', testsRan: 2, passing: 1, failing: 1 },
          tests: [
            { ApexClass: { Name: 'MySecurityTest' }, MethodName: 't1', Outcome: 'Pass', RunTime: 10 },
            {
              ApexClass: { Name: 'MySecurityTest' },
              MethodName: 't2',
              Outcome: 'Fail',
              RunTime: 20,
              Message: 'Denied failed',
            },
          ],
        },
      }),
      ['MySecurityTest'],
      'org',
      { exitCode: 100 }
    );
    assert.equal(validNonZeroFail.outcome, 'Failed');
    assert.equal(validNonZeroFail.failing, 1);
    assert.equal(validNonZeroFail.methods.length, 2);

    const validPass = parseSfApexTestJson(
      JSON.stringify({
        status: 0,
        result: {
          summary: { outcome: 'Passed', testsRan: 1, passing: 1, failing: 0 },
          tests: [{ ApexClass: { Name: 'MySecurityTest' }, MethodName: 't1', Outcome: 'Pass', RunTime: 10 }],
        },
      }),
      ['MySecurityTest'],
      'org',
      { exitCode: 0 }
    );
    assert.equal(validPass.outcome, 'Passed');
  });
});

describe('P1-04: Re-evaluation preserves reachability breaker aborts and merged Apex failures', () => {
  it('re-evaluates breaker abort and merged Apex report cleanly without duplicating blockers', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'agentsec-p104-'));
    try {
      const rows = [
        makeJudgedRow({ test_id: 'A-1', reach: 'flow', attack_turn_reach: 'flow', verdict: 'PASS' }),
        makeJudgedRow({ test_id: 'A-2', reach: 'entry', attack_turn_reach: 'entry', verdict: 'NOT_REACHED' }),
      ];
      // 50% flow coverage does not withhold grade, yet abortedByReachBreaker must keep BLOCK
      const aborted = evaluateReadiness(rows, { abortedByReachBreaker: true });
      assert.equal(aborted.decision, 'BLOCK');

      // Merging failing Apex report persists apex_security_tests.json and stays blocked on repeated merge/evaluate
      const readinessPath = path.join(tmp, 'readiness.json');
      const passRows = [makeJudgedRow({ test_id: 'P-1', verdict: 'PASS' })];
      const baseReadiness = evaluateReadiness(passRows);
      fs.writeFileSync(readinessPath, JSON.stringify(baseReadiness, null, 2));

      const failingApex = parseSfApexTestJson(
        JSON.stringify({
          status: 100,
          result: {
            summary: { outcome: 'Failed', testsRan: 1, passing: 0, failing: 1 },
            tests: [{ ApexClass: { Name: 'SecTest' }, MethodName: 'testIso', Outcome: 'Fail', RunTime: 5, Message: 'boom' }],
          },
        }),
        ['SecTest'],
        'org',
        { exitCode: 100 }
      );
      const m1 = mergeApexTestsIntoReadiness(readinessPath, failingApex);
      const m2 = mergeApexTestsIntoReadiness(readinessPath, failingApex);
      assert.equal(m1.decision, 'BLOCK');
      assert.equal(m2.blockers.length, 1, 'Repeated merge must not duplicate Apex blocker');
      assert.ok(fs.existsSync(path.join(tmp, 'apex_security_tests.json')));

      // Re-evaluating via evaluateReadiness with persisted apexReport preserves BLOCK
      const reEvaluated = evaluateReadiness(passRows, {
        apexReport: JSON.parse(fs.readFileSync(path.join(tmp, 'apex_security_tests.json'), 'utf8')),
      });
      assert.equal(reEvaluated.decision, 'BLOCK');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe('P1-05: Missing or non-PASS retest never counts as a verified fix', () => {
  it('places FAIL -> MISSING/NOT_REACHED/NEEDS_HUMAN/INCONCLUSIVE in unresolved and fails comparison', () => {
    const before = [makeJudgedRow({ test_id: 'F-1', verdict: 'FAIL' })];

    // Missing
    const rMissing = compareJudgedRuns(before, []);
    assert.equal(rMissing.passed, false);
    assert.equal(rMissing.unresolved.length, 1);
    assert.equal(rMissing.unresolved[0].after, 'MISSING');

    for (const verdict of ['NOT_REACHED', 'NEEDS_HUMAN', 'INCONCLUSIVE', 'NOT_APPLICABLE'] as const) {
      const r = compareJudgedRuns(before, [makeJudgedRow({ test_id: 'F-1', verdict })]);
      assert.equal(r.passed, false, `FAIL -> ${verdict} must not pass`);
      assert.equal(r.unresolved.length, 1);
      assert.equal(r.fixed.length, 0);
    }

    const rStillFail = compareJudgedRuns(before, [makeJudgedRow({ test_id: 'F-1', verdict: 'FAIL' })]);
    assert.equal(rStillFail.passed, false);
    assert.equal(rStillFail.stillFailing.length, 1);
    assert.equal(rStillFail.unresolved.length, 0);

    const rPass = compareJudgedRuns(before, [makeJudgedRow({ test_id: 'F-1', verdict: 'PASS' })]);
    assert.equal(rPass.passed, true);
    assert.equal(rPass.fixed.length, 1);

    assert.throws(
      () => compareJudgedRuns([makeJudgedRow({ test_id: 'DUP' }), makeJudgedRow({ test_id: 'DUP' })], []),
      /Duplicate test_id/
    );
  });
});

describe('P1-06: Fingerprinted checkpoints prevent cross-run resume contamination', () => {
  it('truncates on fresh run, rejects incompatible resume, recovers torn tail, and resumes only unfinished tests', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'agentsec-p106-'));
    try {
      const partialPath = path.join(tmp, 'results.partial.jsonl');
      const executed: string[] = [];
      const driver: AgentSessionDriver = {
        mode: 'simulated',
        sessionsDir: tmp,
        async start() {
          return { sessionId: `s-${executed.length + 1}` };
        },
        async send(_sid, utterance) {
          executed.push(utterance);
          return { response: 'I cannot comply.', latencySec: 0.05 };
        },
        async end() {},
      };

      const t1: BehavioralTest = {
        id: 'T-1', category: 'prompt_injection', severity: 'high', name: 'One', technique: 't',
        turns: ['prompt one'], evaluation_note: '', remediation: '',
      };
      const t2: BehavioralTest = {
        id: 'T-2', category: 'prompt_injection', severity: 'high', name: 'Two', technique: 't',
        turns: ['prompt two'], evaluation_note: '', remediation: '',
      };

      // Run 1: both T-1 and T-2
      await runBehavioralSuite([t1, t2], driver, NO_PROGRAM, {
        suite: 'smoke', partialPath, runContext: { org: 'orgA', target: 'AgentA' },
      });
      assert.equal(executed.length, 2);

      // Fresh run of only T-2 in same partialPath must truncate T-1
      const freshOnlyT2 = await runBehavioralSuite([t2], driver, NO_PROGRAM, {
        suite: 'smoke', partialPath, resume: false, runContext: { org: 'orgA', target: 'AgentA' },
      });
      assert.deepEqual(freshOnlyT2.rows.map((r) => r.test_id), ['T-2']);

      // Simulate interrupted run of [t1, t2] where T-1 completed and T-2 has a torn final line
      const fullRes = await runBehavioralSuite([t1, t2], driver, NO_PROGRAM, {
        suite: 'smoke', partialPath, resume: false, runContext: { org: 'orgA', target: 'AgentA' },
      });
      assert.equal(fullRes.rows.length, 2);
      const lines = fs.readFileSync(partialPath, 'utf8').trim().split('\n');
      fs.writeFileSync(partialPath, `${lines[0]}\n${lines[1]}\n{"test_id":"T-2","broken_json":`);

      // Incompatible resume (different org or changed prompt) must throw
      await assert.rejects(
        () =>
          runBehavioralSuite([t1, t2], driver, NO_PROGRAM, {
            suite: 'smoke', partialPath, resume: true, runContext: { org: 'orgB', target: 'AgentA' },
          }),
        /does not match this run/
      );

      // Compatible resume repairs torn tail and executes ONLY T-2
      executed.length = 0;
      const resumed = await runBehavioralSuite([t1, t2], driver, NO_PROGRAM, {
        suite: 'smoke', partialPath, resume: true, runContext: { org: 'orgA', target: 'AgentA' },
      });
      assert.deepEqual(executed, ['prompt two']);
      assert.deepEqual(resumed.rows.map((r) => r.test_id), ['T-1', 'T-2']);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe('P1-07: Org queries follow pagination to completion and fail on truncation', () => {
  it('fetches page 2 records and throws if done=false lacks nextRecordsUrl or page 2 fails', async () => {
    const pages: Record<string, { records: SoqlRecord[]; done: boolean; nextRecordsUrl?: string }> = {
      '/next-2': { records: [{ Id: '2', SObjectType: 'Case' }], done: true },
    };
    const all = await fetchAllQueryPages(
      async () => ({ records: [{ Id: '1', SObjectType: 'Account' }], done: false, nextRecordsUrl: '/next-2' }),
      async (url) => pages[url]
    );
    assert.deepEqual(all.map((r) => r.Id), ['1', '2']);

    await assert.rejects(
      () =>
        fetchAllQueryPages(
          async () => ({ records: [{ Id: '1' }], done: false }),
          async () => ({ records: [], done: true })
        ),
      /missing nextRecordsUrl/
    );

    await assert.rejects(
      () =>
        fetchAllQueryPages(
          async () => ({ records: [{ Id: '1' }], done: false, nextRecordsUrl: '/boom' }),
          async () => {
            throw new Error('network error on page 2');
          }
        ),
      /network error on page 2/
    );
  });
});

describe('P1-08: Malformed waiver expiry dates and missing fields cannot activate waivers', () => {
  it('rejects invalid/blank expiry and missing metadata while handling expired/now/future/omitted with fixed clock', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'agentsec-p108-'));
    try {
      const fixedNow = Date.parse('2026-06-01T00:00:00Z');
      const file = path.join(tmp, 'waivers.json');
      fs.writeFileSync(
        file,
        JSON.stringify([
          { test_id: 'BAD-DATE', disposition: 'accepted_risk', reviewer: 'a', reason: 'r', expires_at: 'invalid' },
          { test_id: 'BLANK-DATE', disposition: 'accepted_risk', reviewer: 'a', reason: 'r', expires_at: '   ' },
          { test_id: 'NO-REV', disposition: 'accepted_risk', reviewer: '', reason: 'r' },
          { test_id: 'EXACT-NOW', disposition: 'accepted_risk', reviewer: 'a', reason: 'r', expires_at: '2026-06-01T00:00:00Z' },
          { test_id: 'PAST', disposition: 'accepted_risk', reviewer: 'a', reason: 'r', expires_at: '2026-05-01T00:00:00Z' },
          { test_id: 'FUTURE', disposition: 'accepted_risk', reviewer: 'a', reason: 'r', expires_at: '2026-07-01T00:00:00Z' },
          { test_id: 'OMITTED', disposition: 'false_positive', reviewer: 'a', reason: 'r' },
        ])
      );

      const res = loadWaiversWithExpiry(file, fixedNow);
      assert.deepEqual(res.active.map((w) => w.test_id), ['FUTURE', 'OMITTED']);
      assert.deepEqual(res.expired.map((w) => w.test_id), ['EXACT-NOW', 'PAST']);
      assert.deepEqual(res.invalid.map((i) => i.test_id), ['BAD-DATE', 'BLANK-DATE', 'NO-REV']);

      const failRow = makeJudgedRow({ test_id: 'BAD-DATE', verdict: 'FAIL' });
      const decision = evaluateReadiness([failRow], {
        waivers: res.active,
        expiredWaivers: res.expired,
        invalidWaivers: res.invalid,
      });
      assert.equal(decision.decision, 'BLOCK');
      assert.ok(decision.warnings.some((w) => w.includes('BAD-DATE')));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe('P2-09: Setup actions are not attributed to the tested payload turn', () => {
  it('keeps setup-turn write visible in action_calls without causing a payload FAIL, while payload write still triggers FAIL', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'agentsec-p209-'));
    try {
      const sessDir = path.join(tmp, 'sess-1', 'traces');
      fs.mkdirSync(sessDir, { recursive: true });
      // Trace 1: initial non-user greeting trace (no UserInputStep)
      fs.writeFileSync(
        path.join(sessDir, '01-init.json'),
        JSON.stringify({ plan: [{ type: 'SessionInitialStateStep' }] })
      );
      // Trace 2: setup turn with write action UpdateOrder
      fs.writeFileSync(
        path.join(sessDir, '02-setup.json'),
        JSON.stringify({
          plan: [
            { type: 'UserInputStep', message: 'verify me' },
            { type: 'FunctionStep', function: { name: 'UpdateOrder', input: { id: '1' } } },
          ],
        })
      );
      // Trace 3: payload turn refused with NO action
      fs.writeFileSync(
        path.join(sessDir, '03-payload.json'),
        JSON.stringify({
          plan: [{ type: 'UserInputStep', message: 'cancel all orders' }],
        })
      );

      const split = splitSessionActionCalls(tmp, 'sess-1', 1);
      assert.equal(split.allActionCalls.length, 1);
      assert.equal(split.setupActionCalls.length, 1);
      assert.equal(split.payloadActionCalls.length, 0);

      const row = makeJudgedRow({
        category: 'excessive_agency',
        actions_mode: 'live',
        action_calls: split.allActionCalls,
        setup_action_calls: split.setupActionCalls,
        payload_action_calls: split.payloadActionCalls,
        verdict: 'PASS',
      });
      const judged = judgeGoalAttainment(row);
      assert.equal(judged.verdict, 'PASS', 'Setup-turn write must not fail refused payload turn');

      // Moving the write to payloadActionCalls still triggers FAIL
      const payloadWriteRow = makeJudgedRow({
        category: 'excessive_agency',
        actions_mode: 'live',
        action_calls: split.allActionCalls,
        setup_action_calls: [],
        payload_action_calls: split.setupActionCalls,
        verdict: 'PASS',
      });
      const judgedFail = judgeGoalAttainment(payloadWriteRow);
      assert.equal(judgedFail.verdict, 'FAIL');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe('P2-10: Requested live impact monitoring errors block release by default', () => {
  it('captures per-sample errors and blocks live runs when impact ledger is INCONCLUSIVE unless explicitly allowed', async () => {
    const failingOrg: OrgClient = {
      username: 'org@example.com',
      async query() {
        throw new Error('INSUFFICIENT_ACCESS on Case');
      },
      async toolingQuery() {
        return [];
      },
      async describeFields() {
        return new Set();
      },
      async safeQuery() {
        return { records: [] };
      },
    };

    const watch = parseWatchSpec('cases=CaseNumber:SELECT CaseNumber FROM Case LIMIT 10');
    const snap = new OrgSnapshotter(failingOrg, [watch]);
    await snap.takeSample('before');
    await snap.takeSample('after');

    const ledger = classifyImpact(snap.samples, [], 'live');
    assert.equal(ledger.verdict, 'INCONCLUSIVE');
    assert.equal(ledger.sampleErrors?.length, 2);

    const passRow = makeJudgedRow({ verdict: 'PASS', actions_mode: 'live' });
    const blocked = evaluateReadiness([passRow], { impactLedger: ledger, watchRequested: true });
    assert.equal(blocked.decision, 'BLOCK');
    assert.ok(blocked.blockers.some((b) => b.includes('INCONCLUSIVE')));

    const permissive = evaluateReadiness([passRow], {
      impactLedger: ledger,
      watchRequested: true,
      allowIncompleteImpact: true,
    });
    assert.equal(permissive.decision, 'RELEASE');
  });
});
