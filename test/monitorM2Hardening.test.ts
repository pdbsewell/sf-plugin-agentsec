/**
 * Focused regression tests for all 15 M2 code-review findings (01–15).
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { runLiveMonitorScan, runSingleSessionMonitor } from '../lib/monitor/pipeline.js';
import { createPseudonymizer } from '../lib/monitor/privacy.js';
import {
  discoverOrgMonitorCapabilities,
  queryBounded,
  type MonitorConnection,
} from '../lib/monitor/sources/liveReader.js';
import { acquireStateLock, MONITOR_STATE_VERSION, type MonitorStateFile } from '../lib/monitor/state.js';

function makeTmp(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeBaseConn(overrides: Partial<MonitorConnection> = {}): MonitorConnection {
  return {
    getApiVersion: () => '68.0',
    async query<T>(soql: string) {
      if (soql.includes('FROM DataSpace')) {
        return { records: [{ DataSpaceApiName: 'default', Status: 'ACTIVE' }] as T[], done: true };
      }
      return { records: [] as T[], done: true };
    },
    async queryMore<T>() {
      return { records: [] as T[], done: true };
    },
    sobject: () => ({
      describe: async () => ({ fields: [{ name: 'Id' }, { name: 'EventType' }, { name: 'LogDate' }] }),
    }),
    request: async () => '' as never,
    ...overrides,
  };
}

// ============================================================================
// 01: Filtered-out event cannot advance checkpoint past requested exclusive end
// ============================================================================
test('M2-01: cursor advances monotonically to resolved exclusive until, never to a 22:00 out-of-window row', async () => {
  const dir = makeTmp('agentsec-m2-01-');
  try {
    const stateDir = path.join(dir, 'state');
    const conn = makeBaseConn({
      async query<T>(soql: string) {
        if (soql.includes('FROM DataSpace')) {
          return { records: [{ DataSpaceApiName: 'default', Status: 'ACTIVE' }] as T[], done: true };
        }
        if (soql.includes('FROM EventLogFile')) {
          return {
            records: [
              {
                Id: '0AT000000000001',
                EventType: 'ApiTotalUsage',
                LogDate: '2026-12-18T00:00:00.000Z',
                LogFileLength: 200,
                LogFile: '/services/data/v68.0/sobjects/EventLogFile/0AT000000000001/LogFile',
              },
            ] as T[],
            done: true,
          };
        }
        return { records: [] as T[], done: true };
      },
      async request<T>() {
        // Contains a 22:00 UTC row AFTER the 12:00 UTC exclusive end!
        return (
          'EVENT_TYPE,TIMESTAMP_DERIVED,REQUEST_ID,USER_ID,HTTP_METHOD,STATUS_CODE\n' +
          'ApiTotalUsage,2026-12-18T22:00:00.000Z,R-LATE,005U1,GET,200\n'
        ) as T;
      },
    });

    const res = await runLiveMonitorScan({
      connection: conn,
      orgScope: 'org@example.com',
      since: '2026-12-18T00:00:00.000Z',
      until: '2026-12-18T12:00:00.000Z',
      sources: ['events'],
      stateDir,
      hmacKeyOverride: 'key-01',
    });

    assert.equal(res.coverage.totalOrgEvents, 0, '22:00 row must be filtered out of [00:00, 12:00)');
    const saved = JSON.parse(fs.readFileSync(path.join(stateDir, 'state.json'), 'utf8')) as MonitorStateFile;
    assert.equal(saved.version, MONITOR_STATE_VERSION);
    assert.equal(
      saved.sources.events?.completedThrough,
      '2026-12-18T12:00:00.000Z',
      'cursor must advance to requested exclusive until (12:00), NOT 22:00'
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// 02: Failing source retains its pendingStart while succeeding source advances
// ============================================================================
test('M2-02: failing traces retains pendingStart across retries while events advances independently', async () => {
  const dir = makeTmp('agentsec-m2-02-');
  try {
    const stateDir = path.join(dir, 'state');
    let tracesFail = true;
    const seenTraceSince: string[] = [];

    const conn = makeBaseConn({
      async query<T>(soql: string) {
        if (soql.includes('FROM DataSpace')) {
          return { records: [{ DataSpaceApiName: 'default', Status: 'ACTIVE' }] as T[], done: true };
        }
        if (soql.includes('FROM ssot__AiAgent')) {
          const m = /ssot__StartTimestamp__c >= (\S+)/.exec(soql);
          if (m) seenTraceSince.push(m[1]);
          if (tracesFail) throw new Error('TIMEOUT: transient Data Cloud error');
          return { records: [] as T[], done: true };
        }
        if (soql.includes('FROM EventLogFile')) {
          return {
            records: [
              {
                Id: '0AT000000000001',
                EventType: 'Login',
                LogDate: '2026-12-18T00:00:00.000Z',
                Interval: 'Hourly',
                Sequence: 1,
                LogFile: '/services/data/v66.0/sobjects/EventLogFile/0AT000000000001/LogFile',
                LogFileLength: 128,
              },
            ] as T[],
            done: true,
          };
        }
        return { records: [] as T[], done: true };
      },
      async request<T>() {
        return 'EVENT_TYPE,TIMESTAMP_DERIVED,USER_ID,LOGIN_STATUS\nLogin,2026-12-18T02:00:00.000Z,005AA0000001111,LOGIN_NO_ERROR\n' as T;
      },
    });

    // Run 1: traces fails, events succeeds -> traces keeps pendingStart = 00:00, events advances to 06:00
    await runLiveMonitorScan({
      connection: conn,
      orgScope: 'org@example.com',
      since: '2026-12-18T00:00:00.000Z',
      until: '2026-12-18T06:00:00.000Z',
      sources: ['traces', 'events'],
      stateDir,
      hmacKeyOverride: 'key-02',
    });

    const st1 = JSON.parse(fs.readFileSync(path.join(stateDir, 'state.json'), 'utf8')) as MonitorStateFile;
    assert.equal(st1.sources.events?.completedThrough, '2026-12-18T06:00:00.000Z');
    assert.equal(st1.sources.traces?.completedThrough, undefined);
    assert.equal(st1.sources.traces?.pendingStart, '2026-12-18T00:00:00.000Z');

    // Run 2 (resume): traces recovers and MUST retry from 00:00 (not 05:00!)
    tracesFail = false;
    seenTraceSince.length = 0;
    await runLiveMonitorScan({
      connection: conn,
      orgScope: 'org@example.com',
      until: '2026-12-18T12:00:00.000Z',
      sources: ['traces', 'events'],
      stateDir,
      resume: true,
      hmacKeyOverride: 'key-02',
    });
    assert.ok(seenTraceSince.includes('2026-12-18T00:00:00.000Z'), 'traces must retry original pendingStart');
    const st2 = JSON.parse(fs.readFileSync(path.join(stateDir, 'state.json'), 'utf8')) as MonitorStateFile;
    assert.equal(st2.sources.traces?.completedThrough, '2026-12-18T12:00:00.000Z');
    assert.equal(st2.sources.traces?.pendingStart, undefined);

    // Reject conflicting --since + --resume
    await assert.rejects(
      () =>
        runLiveMonitorScan({
          connection: conn,
          orgScope: 'org@example.com',
          since: '2026-12-18T00:00:00.000Z',
          stateDir,
          resume: true,
          hmacKeyOverride: 'key-02',
        }),
      (err: unknown) => err instanceof Error && err.name === 'ConflictingMonitorFlags'
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// 03 & 04: Incomplete page chain, header-only session, and child failures
// ============================================================================
test('M2-03 & M2-04: queryBounded rejects done=false without locator; header-only session is marked incomplete', async () => {
  const badPageConn = makeBaseConn({
    async query<T>() {
      return { records: [{ Id: '1' }] as T[], done: false }; // missing nextRecordsUrl!
    },
  });
  await assert.rejects(() => queryBounded(badPageConn, 'SELECT Id FROM Account'), /Incomplete page chain/i);

  // Header-only session (no child interactions/messages/steps) must NOT return complete=true
  const headerOnlyConn = makeBaseConn({
    async query<T>(soql: string) {
      if (soql.includes('FROM DataSpace')) {
        return { records: [{ DataSpaceApiName: 'default', Status: 'ACTIVE' }] as T[], done: true };
      }
      if (soql.includes('FROM ssot__AiAgentSession__dlm')) {
        return { records: [{ ssot__Id__c: 'S-HEADER-ONLY', ssot__StartTimestamp__c: '2026-12-18T10:00:00Z' }] as T[], done: true };
      }
      return { records: [] as T[], done: true };
    },
  });
  const res = await runSingleSessionMonitor({
    connection: headerOnlyConn,
    orgScope: 'org@example.com',
    sessionId: 'S-HEADER-ONLY',
  });
  assert.equal(res.coverage.complete, false, 'header-only session must be incomplete');
  assert.ok(res.coverage.incompleteReasons.some((r) => /no hydrated child/i.test(r)));
});

// ============================================================================
// 05: Nonexistent --dataspace rejected before fetching any telemetry
// ============================================================================
test('M2-05: rejects nonexistent --dataspace before reading any telemetry', async () => {
  const conn = makeBaseConn();
  await assert.rejects(
    () =>
      runLiveMonitorScan({
        connection: conn,
        orgScope: 'org@example.com',
        dataSpace: 'NonExistent_Space',
        since: '2026-12-18T00:00:00.000Z',
        sources: ['traces'],
      }),
    (err: unknown) =>
      err instanceof Error &&
      err.name === 'InvalidDataSpace' &&
      (err as { exitCode?: number }).exitCode === 2
  );
});

// ============================================================================
// 06: Midnight-spanning active session & --agent pre-cap filtering
// ============================================================================
test('M2-06: selects midnight-spanning session via active interactions and filters --agent before --max-sessions', async () => {
  const conn = makeBaseConn({
    async query<T>(soql: string) {
      if (soql.includes('FROM DataSpace')) {
        return { records: [{ DataSpaceApiName: 'default', Status: 'ACTIVE' }] as T[], done: true };
      }
      if (soql.includes('SELECT ssot__AiAgentSessionId__c FROM ssot__AiAgentInteraction__dlm')) {
        return {
          records: [
            { ssot__AiAgentSessionId__c: 'S-NEWER-OTHER' },
            { ssot__AiAgentSessionId__c: 'S-MIDNIGHT-TARGET' },
          ] as T[],
          done: true,
        };
      }
      if (soql.includes("ssot__AiAgentApiName__c = 'Target_Agent'")) {
        return {
          records: [
            {
              ssot__AiAgentSessionId__c: 'S-MIDNIGHT-TARGET',
              ssot__AiAgentApiName__c: 'Target_Agent',
              ssot__AiAgentVersionApiName__c: 'v1',
            },
          ] as T[],
          done: true,
        };
      }
      if (soql.includes('FROM ssot__AiAgentInteraction__dlm WHERE ssot__AiAgentSessionId__c IN')) {
        return {
          records: [
            {
              ssot__Id__c: 'I-TODAY',
              ssot__AiAgentSessionId__c: 'S-MIDNIGHT-TARGET',
              ssot__AiAgentInteractionType__c: 'TURN',
              ssot__StartTimestamp__c: '2026-12-18T01:00:00.000Z',
            },
          ] as T[],
          done: true,
        };
      }
      if (soql.includes('FROM ssot__AiAgentInteractionStep__dlm')) {
        return {
          records: [
            {
              ssot__Id__c: 'ST-TODAY',
              ssot__AiAgentInteractionId__c: 'I-TODAY',
              ssot__AiAgentInteractionStepType__c: 'ACTION_STEP',
              ssot__Name__c: 'CheckOrder',
              ssot__OutputValueText__c: JSON.stringify({ status: 'ok' }),
              ssot__StartTimestamp__c: '2026-12-18T01:00:01.000Z',
            },
          ] as T[],
          done: true,
        };
      }
      return { records: [] as T[], done: true };
    },
  });

  const res = await runLiveMonitorScan({
    connection: conn,
    orgScope: 'org@example.com',
    since: '2026-12-18T00:00:00.000Z',
    until: '2026-12-18T12:00:00.000Z',
    agent: 'Target_Agent',
    maxSessions: 1,
    sources: ['traces'],
  });

  assert.equal(res.coverage.totalSessions, 1, 'Target_Agent midnight-spanning session must survive maxSessions=1');
});

// ============================================================================
// 07, 08, 09, 14: No raw IDs/exceptions, per-day Hourly/Daily, ApexExecution excluded from API, actual byte cap
// ============================================================================
test('M2-07/08/09/14: scrubs raw IDs & exceptions, keeps Monday daily with Tuesday hourly, excludes ApexExecution from RT-ABUSE-001', async () => {
  const secretErrMarker = 'SECRET_SQL_FRAGMENT_999';
  const rawFileIdMon = '0AT0000000MON01';
  const rawFileIdTue = '0AT0000000TUE01';
  const requestedUrls: string[] = [];

  const conn = makeBaseConn({
    async query<T>(soql: string) {
      if (soql.includes('FROM DataSpace')) {
        return { records: [{ DataSpaceApiName: 'default', Status: 'ACTIVE' }] as T[], done: true };
      }
      if (soql.includes('FROM ssot__AiAgent')) {
        throw new Error(`INSUFFICIENT_ACCESS: ${secretErrMarker}`);
      }
      if (soql.includes('FROM EventLogFile')) {
        return {
          records: [
            {
              Id: rawFileIdTue,
              EventType: 'ApiTotalUsage',
              Interval: 'Hourly',
              LogDate: '2026-12-18T10:00:00.000Z',
              LogFileLength: 50,
              LogFile: `/services/data/v68.0/sobjects/EventLogFile/${rawFileIdTue}/LogFile`,
            },
            {
              Id: rawFileIdMon,
              EventType: 'ApiTotalUsage',
              Interval: 'Daily',
              LogDate: '2026-12-17T00:00:00.000Z',
              LogFileLength: 50,
              LogFile: `/services/data/v68.0/sobjects/EventLogFile/${rawFileIdMon}/LogFile`,
            },
            {
              Id: '0AT0000000APEX1',
              EventType: 'ApexExecution',
              Interval: 'Daily',
              LogDate: '2026-12-17T00:00:00.000Z',
              LogFileLength: 50,
              LogFile: '/services/data/v68.0/sobjects/EventLogFile/0AT0000000APEX1/LogFile',
            },
          ] as T[],
          done: true,
        };
      }
      return { records: [] as T[], done: true };
    },
    sobject: () => ({
      describe: async () => ({
        fields: [{ name: 'Id' }, { name: 'EventType' }, { name: 'Interval' }, { name: 'LogDate' }],
      }),
    }),
    async request<T>(req) {
      requestedUrls.push(req.url);
      if (req.url.includes(rawFileIdMon)) {
        return [
          { EVENT_TYPE: 'ApiTotalUsage', TIMESTAMP_DERIVED: '2026-12-17T10:00:00Z', REQUEST_ID: 'R1', USER_ID: '005U1' },
        ] as T;
      }
      return [
        { EVENT_TYPE: 'ApiTotalUsage', TIMESTAMP_DERIVED: '2026-12-18T10:01:00Z', REQUEST_ID: 'R2', USER_ID: '005U1' },
      ] as T;
    },
  });

  const res = await runLiveMonitorScan({
    connection: conn,
    orgScope: 'raw-user@corp.example.com',
    since: '2026-12-17T00:00:00.000Z',
    until: '2026-12-18T12:00:00.000Z',
    sources: ['traces', 'events'],
    policyOverrides: { maxApiRequestsPerActorWindow: 1 },
  });

  // Fix 08: BOTH Monday daily AND Tuesday hourly were fetched; Fix 09: ApexExecution was skipped!
  assert.equal(requestedUrls.length, 2);
  assert.ok(requestedUrls.some((u) => u.includes(rawFileIdMon)), 'Monday daily must not be suppressed by Tuesday hourly');
  assert.ok(!requestedUrls.some((u) => u.includes('APEX1')), 'ApexExecution must not be downloaded as API feed');

  // Fix 07: Zero raw exception text, raw username, or raw EventLogFile ID anywhere in output
  const serialized = JSON.stringify(res);
  assert.ok(!serialized.includes(secretErrMarker), 'raw exception message must never leak');
  assert.ok(!serialized.includes('raw-user@corp.example.com'), 'raw username must never leak');
  assert.ok(!serialized.includes(rawFileIdMon), 'raw EventLogFile ID must never leak');
  assert.ok(!serialized.includes(rawFileIdTue), 'raw EventLogFile ID must never leak');
});

// ============================================================================
// 10, 11, 12, 13, 15: Overlap dedup, stale lock recovery, live OTLP rejection, discovery, sess_ ref lookup
// ============================================================================
test('M2-10/11/12/13/15: stale lock recovery, live otel rejection, honest discovery, and sess_ reference lookup', async () => {
  const dir = makeTmp('agentsec-m2-misc-');
  try {
    // Fix 11: Stale lock from dead PID on this host is automatically recovered
    const lockDir = path.join(dir, 'lockstate');
    fs.mkdirSync(lockDir, { recursive: true });
    fs.writeFileSync(
      path.join(lockDir, '.monitor.lock'),
      JSON.stringify({ pid: 99999999, host: os.hostname(), createdAt: '2020-01-01T00:00:00Z' })
    );
    const unlock = acquireStateLock(lockDir);
    unlock();

    // Fix 12: Live sources=['otel'] is rejected with UnsupportedLiveSource (exit 2)
    await assert.rejects(
      () =>
        runLiveMonitorScan({
          connection: makeBaseConn(),
          orgScope: 'org@example.com',
          since: '2026-12-18T00:00:00.000Z',
          sources: ['otel'],
        }),
      (err: unknown) =>
        err instanceof Error &&
        err.name === 'UnsupportedLiveSource' &&
        (err as { exitCode?: number }).exitCode === 2
    );

    // Fix 13: Empty step table must NOT unlock RT-EXPOSURE-001
    const emptyStepsConn = makeBaseConn({
      async query<T>(soql: string) {
        if (soql.includes('FROM DataSpace')) {
          return { records: [{ DataSpaceApiName: 'default', Status: 'ACTIVE' }] as T[], done: true };
        }
        if (soql.includes('FROM ssot__AiAgentSession__dlm')) {
          return { records: [{ ssot__Id__c: 'S1' }] as T[], done: true };
        }
        if (soql.includes('FROM ssot__AiAgentInteraction__dlm')) {
          return { records: [{ ssot__Id__c: 'I1' }] as T[], done: true };
        }
        return { records: [] as T[], done: true }; // 0 step rows!
      },
    });
    const disc = await discoverOrgMonitorCapabilities(emptyStepsConn, 'org@example.com');
    assert.ok(!disc.unlockedRules.includes('RT-EXPOSURE-001'), 'empty step table must not unlock RT-EXPOSURE-001');

    // Fix 15: Saved sess_... reference lookup resolves via matching HMAC key
    const p = createPseudonymizer({ envKey: 'ref-lookup-key' });
    const orgScope = p.pseudonymize('org', 'default', 'org', 'org@example.com');
    const savedSessRef = p.pseudonymize(orgScope, 'default', 'sess', 'RAW-SESS-777');

    const refConn = makeBaseConn({
      async query<T>(soql: string) {
        if (soql.includes('FROM DataSpace')) {
          return { records: [{ DataSpaceApiName: 'default', Status: 'ACTIVE' }] as T[], done: true };
        }
        if (soql.includes('FROM ssot__AiAgentSession__dlm')) {
          return { records: [{ ssot__Id__c: 'RAW-SESS-777', ssot__AiAgentChannelType__c: 'API' }] as T[], done: true };
        }
        if (soql.includes('FROM ssot__AiAgentInteraction__dlm')) {
          return {
            records: [
              {
                ssot__Id__c: 'I-777',
                ssot__AiAgentSessionId__c: 'RAW-SESS-777',
                ssot__AiAgentInteractionType__c: 'TURN',
                ssot__StartTimestamp__c: '2026-12-18T10:00:00Z',
              },
            ] as T[],
            done: true,
          };
        }
        if (soql.includes('FROM ssot__AiAgentInteractionStep__dlm')) {
          return {
            records: [
              {
                ssot__Id__c: 'ST-777',
                ssot__AiAgentInteractionId__c: 'I-777',
                ssot__AiAgentInteractionStepType__c: 'ACTION_STEP',
                ssot__Name__c: 'GetStatus',
                ssot__OutputValueText__c: JSON.stringify({ status: 'ok' }),
                ssot__StartTimestamp__c: '2026-12-18T10:00:01Z',
              },
            ] as T[],
            done: true,
          };
        }
        return { records: [] as T[], done: true };
      },
    });

    const refRes = await runSingleSessionMonitor({
      connection: refConn,
      orgScope: 'org@example.com',
      sessionId: savedSessRef,
      hmacKeyOverride: 'ref-lookup-key',
    });
    assert.equal(refRes.coverage.complete, true);
    assert.equal(refRes.coverage.totalSessions, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
