import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { runLiveMonitorScan, runOfflineMonitorScan } from '../lib/monitor/pipeline.js';
import { resolveMonitorPolicy } from '../lib/monitor/policy.js';
import { toMonitorHtmlReport, toMonitorRiskReport } from '../lib/monitor/reports.js';
import {
  canonicalizeActorIdentifier,
  classifyLoginStatus,
} from '../lib/monitor/sources/eventRegistry.js';
import {
  discoverOrgMonitorCapabilities,
  type MonitorConnection,
} from '../lib/monitor/sources/liveReader.js';

function makeTmp(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('classifyLoginStatus & canonicalizeActorIdentifier: allowlisted outcomes, zero raw-text leak, 15/18-char User ID parity', () => {
  assert.deepEqual(classifyLoginStatus('LOGIN_NO_ERROR', 'Login'), {
    outcome: 'success',
    normalizedStatus: 'LOGIN_NO_ERROR',
  });
  assert.deepEqual(classifyLoginStatus('LOGIN_ERROR_INVALID_PASSWORD', 'Login'), {
    outcome: 'failure',
    normalizedStatus: 'LOGIN_ERROR_INVALID_PASSWORD',
  });
  assert.deepEqual(classifyLoginStatus('LOGIN_OAUTH_INVALID_CODE_CHALLENGE', 'Login'), {
    outcome: 'failure',
    normalizedStatus: 'LOGIN_OAUTH_INVALID_CODE_CHALLENGE',
  });
  assert.deepEqual(classifyLoginStatus('LOGIN_LIGHTNING_LOGIN', 'Login'), {
    outcome: 'other',
    normalizedStatus: 'LOGIN_LIGHTNING_LOGIN',
  });
  assert.deepEqual(classifyLoginStatus('LOGIN_CHALLENGE_ISSUED', 'Login'), {
    outcome: 'challenge',
    normalizedStatus: 'LOGIN_CHALLENGE_ISSUED',
  });
  assert.deepEqual(classifyLoginStatus(undefined, 'Logout'), {
    outcome: 'other',
    normalizedStatus: 'LOGOUT',
  });
  // Synthetic sensitive marker in status must NEVER be persisted
  assert.deepEqual(classifyLoginStatus('secret.user@example.com', 'Login'), {
    outcome: 'unknown',
    normalizedStatus: 'UNKNOWN',
  });
  assert.deepEqual(classifyLoginStatus('ARBITRARY_UNRECOGNIZED_STATUS', 'Login'), {
    outcome: 'unknown',
    normalizedStatus: 'UNKNOWN',
  });

  // 15-char and 18-char Salesforce User IDs canonicalize identically
  assert.equal(
    canonicalizeActorIdentifier('005AA0000001111AAA'),
    canonicalizeActorIdentifier('005AA0000001111')
  );
  assert.equal(canonicalizeActorIdentifier('  Alice@Example.COM  '), 'alice@example.com');
});

test('RT-LOGIN-001 boundaries: exact threshold (5 vs 4), exact window (15m vs 15m+1ms), repeated bursts, and 15/18-char ID correlation', () => {
  const dir = makeTmp('agentsec-login-bounds-');
  try {
    const csv = [
      'EVENT_TYPE,TIMESTAMP_DERIVED,REQUEST_ID,USER_ID,LOGIN_STATUS',
      // Actor 1 (mixed 15/18-char ID): 5 failures (first at 10:00:00.000Z) + success at 10:15:00.000Z (exact 15m inclusive -> 1 incident)
      'Login,2026-12-20T10:00:00.000Z,R1,005AA0000001111,LOGIN_ERROR_INVALID_PASSWORD',
      'Login,2026-12-20T10:01:00.000Z,R2,005AA0000001111AAA,LOGIN_ERROR_INVALID_PASSWORD',
      'Login,2026-12-20T10:02:00.000Z,R3,005AA0000001111,LOGIN_OAUTH_INVALID_CODE_CHALLENGE',
      'Login,2026-12-20T10:03:00.000Z,R4,005AA0000001111AAA,LOGIN_ERROR_PASSWORD_LOCKOUT',
      'Login,2026-12-20T10:04:00.000Z,R5,005AA0000001111,LOGIN_ERROR_INVALID_PASSWORD',
      'Login,2026-12-20T10:15:00.000Z,R6,005AA0000001111AAA,LOGIN_NO_ERROR',
      // Second independent burst for Actor 1 after intervening success -> 2nd incident
      'Login,2026-12-20T11:00:00.000Z,R7,005AA0000001111,LOGIN_ERROR_INVALID_PASSWORD',
      'Login,2026-12-20T11:01:00.000Z,R8,005AA0000001111,LOGIN_ERROR_INVALID_PASSWORD',
      'Login,2026-12-20T11:02:00.000Z,R9,005AA0000001111,LOGIN_ERROR_INVALID_PASSWORD',
      'Login,2026-12-20T11:03:00.000Z,R10,005AA0000001111,LOGIN_ERROR_INVALID_PASSWORD',
      'Login,2026-12-20T11:04:00.000Z,R11,005AA0000001111,LOGIN_ERROR_INVALID_PASSWORD',
      'Login,2026-12-20T11:05:00.000Z,R12,005AA0000001111,LOGIN_NO_ERROR',
      // Actor 2: 4 failures + success (below default threshold 5 -> 0 incidents)
      'Login,2026-12-20T10:00:00.000Z,B1,005BB0000002222,LOGIN_ERROR_INVALID_PASSWORD',
      'Login,2026-12-20T10:01:00.000Z,B2,005BB0000002222,LOGIN_ERROR_INVALID_PASSWORD',
      'Login,2026-12-20T10:02:00.000Z,B3,005BB0000002222,LOGIN_ERROR_INVALID_PASSWORD',
      'Login,2026-12-20T10:03:00.000Z,B4,005BB0000002222,LOGIN_ERROR_INVALID_PASSWORD',
      'Login,2026-12-20T10:04:00.000Z,B5,005BB0000002222,LOGIN_NO_ERROR',
      // Actor 3: 1st failure at 10:00:00.000Z, success at 10:15:00.001Z (1ms past 15m window -> only 4 in window -> 0 incidents)
      'Login,2026-12-20T10:00:00.000Z,C1,005CC0000003333,LOGIN_ERROR_INVALID_PASSWORD',
      'Login,2026-12-20T10:01:00.000Z,C2,005CC0000003333,LOGIN_ERROR_INVALID_PASSWORD',
      'Login,2026-12-20T10:02:00.000Z,C3,005CC0000003333,LOGIN_ERROR_INVALID_PASSWORD',
      'Login,2026-12-20T10:03:00.000Z,C4,005CC0000003333,LOGIN_ERROR_INVALID_PASSWORD',
      'Login,2026-12-20T10:04:00.000Z,C5,005CC0000003333,LOGIN_ERROR_INVALID_PASSWORD',
      'Login,2026-12-20T10:15:00.001Z,C6,005CC0000003333,LOGIN_NO_ERROR',
    ].join('\n');

    fs.writeFileSync(path.join(dir, 'login.csv'), csv);
    const res = runOfflineMonitorScan({ inputPath: dir, sources: ['events'] });
    const loginIncidents = res.incidents.filter((i) => i.ruleId === 'RT-LOGIN-001');
    assert.equal(loginIncidents.length, 2, 'expected 2 incidents for Actor 1 only');

    // Risk report should display incident UTC timestamps and login-specific control wording
    const riskMd = toMonitorRiskReport(res);
    assert.ok(riskMd.includes('2026-12-20T10:00:00.000Z'));
    assert.ok(riskMd.includes('2026-12-20T10:15:00.000Z'));
    assert.ok(riskMd.includes('login succeeded after repeated authentication failures'));

    // pluginVersion should come from package.json, never hardcoded 0.1.2
    const pkg = JSON.parse(fs.readFileSync(path.resolve('package.json'), 'utf8')) as { version: string };
    assert.equal(res.manifest.pluginVersion, pkg.version);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('RT-LOGIN-001 hardening: identical timestamps never manufacture order, unknown statuses never leak PII, and renamed exports without REQUEST_ID deduplicate', () => {
  const dir = makeTmp('agentsec-login-hard-');
  try {
    const secretMarker = 'leaked.status.marker@example.com';
    const csv1 = [
      'EVENT_TYPE,TIMESTAMP_DERIVED,REQUEST_ID,USER_ID,LOGIN_STATUS',
      // Identical timestamps: success + 5 failures at exact same ms -> must NOT trigger
      'Login,2026-12-20T12:00:00.000Z,T0,005EE0000005555,LOGIN_NO_ERROR',
      'Login,2026-12-20T12:00:00.000Z,T1,005EE0000005555,LOGIN_ERROR_INVALID_PASSWORD',
      'Login,2026-12-20T12:00:00.000Z,T2,005EE0000005555,LOGIN_ERROR_INVALID_PASSWORD',
      'Login,2026-12-20T12:00:00.000Z,T3,005EE0000005555,LOGIN_ERROR_INVALID_PASSWORD',
      'Login,2026-12-20T12:00:00.000Z,T4,005EE0000005555,LOGIN_ERROR_INVALID_PASSWORD',
      'Login,2026-12-20T12:00:00.000Z,T5,005EE0000005555,LOGIN_ERROR_INVALID_PASSWORD',
      // Synthetic sensitive marker in LOGIN_STATUS + LOGIN_LIGHTNING_LOGIN -> must NOT trigger or leak
      `Login,2026-12-20T12:01:00.000Z,S1,005FF0000006666,${secretMarker}`,
      `Login,2026-12-20T12:02:00.000Z,S2,005FF0000006666,${secretMarker}`,
      `Login,2026-12-20T12:03:00.000Z,S3,005FF0000006666,${secretMarker}`,
      'Login,2026-12-20T12:04:00.000Z,S4,005FF0000006666,LOGIN_LIGHTNING_LOGIN',
      'Login,2026-12-20T12:05:00.000Z,S5,005FF0000006666,LOGIN_NO_ERROR',
      // Actor G: 2 failures WITHOUT REQUEST_ID in file 1 (duplicated in renamed file 2) + success -> deduped to 2 < 3
      'Login,2026-12-20T12:01:00.000Z,,005GG0000007777,LOGIN_ERROR_INVALID_PASSWORD',
      'Login,2026-12-20T12:02:00.000Z,,005GG0000007777,LOGIN_ERROR_INVALID_PASSWORD',
      'Login,2026-12-20T12:03:00.000Z,,005GG0000007777,LOGIN_NO_ERROR',
    ].join('\n');

    const csv2 = [
      'EVENT_TYPE,TIMESTAMP_DERIVED,REQUEST_ID,USER_ID,LOGIN_STATUS',
      'Login,2026-12-20T12:01:00.000Z,,005GG0000007777,LOGIN_ERROR_INVALID_PASSWORD',
      'Login,2026-12-20T12:02:00.000Z,,005GG0000007777,LOGIN_ERROR_INVALID_PASSWORD',
    ].join('\n');

    fs.writeFileSync(path.join(dir, 'login-part-a.csv'), csv1);
    fs.writeFileSync(path.join(dir, 'login-part-b-renamed.csv'), csv2);

    const res = runOfflineMonitorScan({
      inputPath: dir,
      sources: ['events'],
      policyOverrides: { maxFailedLoginsBeforeSuccess: 3, loginWindowMinutes: 15 },
    });

    assert.equal(res.incidents.filter((i) => i.ruleId === 'RT-LOGIN-001').length, 0);
    const loginCov = res.coverage.rules.find((r) => r.ruleId === 'RT-LOGIN-001');
    assert.ok(loginCov);
    assert.equal(loginCov.skipReasons['unknown_status'], 3);
    assert.equal(loginCov.skipReasons['other_status_excluded'], 1);
    assert.equal(loginCov.skipReasons['duplicate_delivery'], 2);

    // Zero-leak verification across JSON, HTML, and risk report
    const allOut = JSON.stringify(res) + toMonitorHtmlReport(res) + toMonitorRiskReport(res);
    assert.ok(!allOut.includes(secretMarker), 'raw unknown status marker must never appear in any output');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('RT-LOGIN-001 policy validation rejects invalid thresholds and O(n) sliding window handles 10,000 concentrated failures quickly', () => {
  for (const bad of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
    assert.throws(
      () => resolveMonitorPolicy({}, { maxFailedLoginsBeforeSuccess: bad }),
      /InvalidMonitorPolicy|Invalid monitor policy/
    );
    assert.throws(
      () => resolveMonitorPolicy({}, { loginWindowMinutes: bad }),
      /InvalidMonitorPolicy|Invalid monitor policy/
    );
  }

  // High-volume concentrated burst: 10,000 failures + 1 success
  const dir = makeTmp('agentsec-login-perf-');
  try {
    const lines = ['EVENT_TYPE,TIMESTAMP_DERIVED,REQUEST_ID,USER_ID,LOGIN_STATUS'];
    const baseMs = Date.parse('2026-12-20T10:00:00.000Z');
    for (let i = 0; i < 10_000; i++) {
      const ts = new Date(baseMs + i * 50).toISOString();
      lines.push(`Login,${ts},REQ-${i},005HH0000008888,LOGIN_ERROR_INVALID_PASSWORD`);
    }
    lines.push(
      `Login,${new Date(baseMs + 10_000 * 50 + 1000).toISOString()},REQ-OK,005HH0000008888,LOGIN_NO_ERROR`
    );
    fs.writeFileSync(path.join(dir, 'burst.csv'), lines.join('\n'));

    const start = Date.now();
    const res = runOfflineMonitorScan({ inputPath: dir, sources: ['events'] });
    const elapsedMs = Date.now() - start;

    assert.equal(res.incidents.filter((i) => i.ruleId === 'RT-LOGIN-001').length, 1);
    assert.ok(elapsedMs < 3000, `expected bounded O(n log n) execution (<3000ms), took ${elapsedMs}ms`);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('M2 live discovery & checkpoint: Logout-only does NOT unlock RT-LOGIN-001, Login DOES unlock it, and 0-file EventLogFile preserves pendingStart', async () => {
  const makeDiscoveryConn = (eventTypes: string[]): MonitorConnection => ({
    getApiVersion: () => '66.0',
    sobject: () => ({
      describe: async () => ({
        queryable: true,
        fields: [
          { name: 'EventType' },
          { name: 'LogDate' },
          { name: 'Interval' },
          { name: 'Sequence' },
          { name: 'LogFile' },
          { name: 'LogFileLength' },
        ],
      }),
    }),
    query: async (soql: string) => {
      if (soql.includes('FROM DataSpace')) return { records: [{ Name: 'default' }], done: true };
      if (soql.includes('FROM EventLogFile') && soql.includes('GROUP BY EventType')) {
        return {
          records: eventTypes.map((et) => ({
            EventType: et,
            earliest: '2026-12-20T00:00:00.000Z',
            latest: '2026-12-20T12:00:00.000Z',
          })),
          done: true,
        };
      }
      return { records: [], done: true };
    },
    queryMore: async () => ({ records: [], done: true }),
    request: async () => ({}),
  });

  const logoutOnly = await discoverOrgMonitorCapabilities(
    makeDiscoveryConn(['Logout']),
    '00D000000000001AAA'
  );
  assert.ok(
    !logoutOnly.unlockedRules.includes('RT-LOGIN-001'),
    'Logout-only EventLogFile must NOT unlock RT-LOGIN-001'
  );

  const withLogin = await discoverOrgMonitorCapabilities(
    makeDiscoveryConn(['Login', 'Logout']),
    '00D000000000001AAA'
  );
  assert.ok(
    withLogin.unlockedRules.includes('RT-LOGIN-001'),
    'Observed Login EventLogFile must unlock RT-LOGIN-001'
  );

  // Zero-file EventLogFile scan must NOT advance the events cursor (preserves pendingStart for delayed publication)
  const dir = makeTmp('agentsec-login-state-');
  try {
    const stateDir = path.join(dir, 'state');
    const res = await runLiveMonitorScan({
      connection: makeDiscoveryConn([]),
      orgScope: '00D000000000001AAA',
      principal: 'monitor@example.com',
      sources: ['events'],
      since: '2026-12-20T08:00:00.000Z',
      until: '2026-12-20T12:00:00.000Z',
      stateDir,
      hmacKeyOverride: 'test-persistent-hmac-key-for-delayed-events',
    });
    assert.equal(res.coverage.complete, false);
    const savedState = JSON.parse(fs.readFileSync(path.join(stateDir, 'state.json'), 'utf8')) as {
      sources: { events?: { completedThrough?: string; pendingStart?: string } };
    };
    assert.equal(
      savedState.sources.events?.completedThrough,
      undefined,
      '0-file EventLogFile window must not advance completedThrough'
    );
    assert.equal(
      savedState.sources.events?.pendingStart,
      '2026-12-20T08:00:00.000Z',
      '0-file EventLogFile window must retain pendingStart for retry'
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('templates/ci/monitor-scheduled.sh: validates env/args, switches --since vs --resume, and distinguishes CLI exit 1 from alert exit 1', () => {
  const scriptPath = path.resolve('templates/ci/monitor-scheduled.sh');
  execFileSync('bash', ['-n', scriptPath]);

  const dir = makeTmp('agentsec-sched-');
  try {
    const binDir = path.join(dir, 'bin');
    const stateDir = path.join(dir, 'state');
    const outRoot = path.join(dir, 'runs');
    const logFile = path.join(dir, 'sf.args.log');
    fs.mkdirSync(binDir, { recursive: true });

    // Mock `sf` executable controlled via MOCK_SF_EXIT and MOCK_WRITE_MANIFEST
    const mockSf = path.join(binDir, 'sf');
    fs.writeFileSync(
      mockSf,
      `#!/usr/bin/env bash
printf '%s\\n' "$*" > "${logFile}"
OUT_DIR=""
prev=""
for arg in "$@"; do
  if [[ "$prev" == "--output-dir" ]]; then OUT_DIR="$arg"; fi
  prev="$arg"
done
if [[ "\${MOCK_WRITE_MANIFEST:-0}" == "1" && -n "$OUT_DIR" ]]; then
  mkdir -p "$OUT_DIR"
  printf '{\n  "alertThresholdReached": %s\n}\\n' "\${MOCK_ALERT:-false}" > "$OUT_DIR/manifest.json"
fi
exit "\${MOCK_SF_EXIT:-0}"
`,
      { mode: 0o755 }
    );

    const baseEnv = {
      ...process.env,
      PATH: `${binDir}:${process.env.PATH ?? ''}`,
      STATE_DIR: stateDir,
      OUT_ROOT: outRoot,
    };

    // 1. Missing org alias -> exit 2
    const noArg = spawnSync('bash', [scriptPath], { env: { ...baseEnv, AGENTSEC_MONITOR_HMAC_KEY: 'k' } });
    assert.equal(noArg.status, 2);

    // 2. Missing HMAC key -> exit 2
    const noKeyEnv = { ...baseEnv };
    delete noKeyEnv.AGENTSEC_MONITOR_HMAC_KEY;
    const noKey = spawnSync('bash', [scriptPath, 'my-org'], { env: noKeyEnv });
    assert.equal(noKey.status, 2);

    // 3. Initial run uses --since
    const initRun = spawnSync('bash', [scriptPath, 'my-org'], {
      env: { ...baseEnv, AGENTSEC_MONITOR_HMAC_KEY: 'test-key-32-bytes-long-value', MOCK_SF_EXIT: '0' },
    });
    assert.equal(initRun.status, 0);
    assert.ok(fs.readFileSync(logFile, 'utf8').includes('--since 24h'));

    // 4. Existing state.json switches to --resume
    fs.writeFileSync(path.join(stateDir, 'state.json'), '{}');
    const resumeRun = spawnSync('bash', [scriptPath, 'my-org'], {
      env: { ...baseEnv, AGENTSEC_MONITOR_HMAC_KEY: 'test-key-32-bytes-long-value', MOCK_SF_EXIT: '0' },
    });
    assert.equal(resumeRun.status, 0);
    assert.ok(fs.readFileSync(logFile, 'utf8').includes('--resume'));

    assert.ok(!fs.readFileSync(logFile, 'utf8').includes('--config'));

    // 4b. CONFIG_FILE is passed through as --config, and a missing file fails closed before calling sf
    const configFile = path.join(dir, 'agentsec config.yaml');
    const configEnv = { ...baseEnv, AGENTSEC_MONITOR_HMAC_KEY: 'test-key-32-bytes-long-value', CONFIG_FILE: configFile };
    fs.rmSync(logFile);
    assert.equal(spawnSync('bash', [scriptPath, 'my-org'], { env: configEnv }).status, 2);
    assert.ok(!fs.existsSync(logFile));
    fs.writeFileSync(configFile, 'monitor: {}\n');
    assert.equal(spawnSync('bash', [scriptPath, 'my-org'], { env: configEnv }).status, 0);
    assert.ok(fs.readFileSync(logFile, 'utf8').includes(`--config ${configFile}`));

    // 5. CLI startup failure (exit 1 WITHOUT manifest.json) -> converted to exit 2
    const startupFail = spawnSync('bash', [scriptPath, 'my-org'], {
      env: {
        ...baseEnv,
        AGENTSEC_MONITOR_HMAC_KEY: 'test-key-32-bytes-long-value',
        MOCK_SF_EXIT: '1',
        MOCK_WRITE_MANIFEST: '0',
      },
    });
    assert.equal(startupFail.status, 2);

    // 6. Real monitor alert (exit 1 WITH manifest.json) -> stays exit 1
    const alertRun = spawnSync('bash', [scriptPath, 'my-org'], {
      env: {
        ...baseEnv,
        AGENTSEC_MONITOR_HMAC_KEY: 'test-key-32-bytes-long-value',
        MOCK_SF_EXIT: '1',
        MOCK_WRITE_MANIFEST: '1',
      },
    });
    assert.equal(alertRun.status, 1);

    // 7. Incomplete coverage (exit 3) must not hide an alert raised by the same scan
    for (const alert of ['true', 'false']) {
      const incomplete = spawnSync('bash', [scriptPath, 'my-org'], {
        encoding: 'utf8',
        env: {
          ...baseEnv,
          AGENTSEC_MONITOR_HMAC_KEY: 'test-key-32-bytes-long-value',
          MOCK_SF_EXIT: '3',
          MOCK_WRITE_MANIFEST: '1',
          MOCK_ALERT: alert,
        },
      });
      assert.equal(incomplete.status, 3);
      assert.equal(incomplete.stderr.includes('ALERT:'), alert === 'true');
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
