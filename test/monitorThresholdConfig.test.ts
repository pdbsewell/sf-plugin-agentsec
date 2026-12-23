import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import yaml from 'js-yaml';
import { loadProjectConfig, parseAgentsecConfig } from '../lib/core/config.js';
import { MONITOR_THRESHOLD_KEYS, MONITOR_THRESHOLD_SPECS } from '../lib/core/monitorThresholds.js';
import { runLiveMonitorScan, runOfflineMonitorScan } from '../lib/monitor/pipeline.js';
import { computePolicyDigest, DEFAULT_MONITOR_POLICY, resolveMonitorPolicy } from '../lib/monitor/policy.js';

const DEFAULTS = {
  maxActionsPerSession: 25,
  maxSameActionPerSession: 5,
  maxApiRequestsPerActorWindow: 500,
  apiWindowMinutes: 60,
  maxFailedLoginsBeforeSuccess: 5,
  loginWindowMinutes: 15,
};

function withTmp(fn: (dir: string) => void): void {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentsec-thresholds-'));
  try {
    fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function hasUsageError(name: string, pattern: RegExp) {
  return (err: unknown) =>
    err instanceof Error &&
    err.name === name &&
    (err as { exitCode?: number }).exitCode === 2 &&
    pattern.test(err.message);
}

/** Loads a candidate config under a protected policy stored outside the candidate checkout. */
function loadProtected(dir: string, protectedYaml: string, candidateYaml: string) {
  const project = path.join(dir, 'candidate');
  fs.mkdirSync(project, { recursive: true });
  const policy = path.join(dir, 'policy.yaml');
  fs.writeFileSync(policy, protectedYaml);
  fs.writeFileSync(path.join(project, '.agentsecrc.yaml'), candidateYaml);
  return loadProjectConfig(project, undefined, policy).config;
}

test('monitor thresholds parse in camelCase and kebab-case, and overrides beat config beats defaults', () => {
  const camel = parseAgentsecConfig({ monitor: { maxFailedLoginsBeforeSuccess: 3, apiWindowMinutes: 120 } });
  assert.deepEqual(camel.warnings, []);
  const kebab = parseAgentsecConfig({
    monitor: { 'max-failed-logins-before-success': 3, 'api-window-minutes': 120 },
  });
  assert.deepEqual(kebab.config, camel.config);

  const policy = resolveMonitorPolicy(camel.config, { apiWindowMinutes: 30 });
  assert.equal(policy.maxFailedLoginsBeforeSuccess, 3);
  assert.equal(policy.apiWindowMinutes, 30);
  assert.equal(policy.maxActionsPerSession, 25);
});

test('monitor thresholds reject invalid values, unknown keys, alias conflicts, and non-object blocks', () => {
  for (const key of MONITOR_THRESHOLD_KEYS) {
    const { max } = MONITOR_THRESHOLD_SPECS[key];
    for (const bad of [0, -1, 1.5, NaN, Infinity, '5', null, true, [5], max + 1]) {
      assert.throws(
        () => parseAgentsecConfig({ monitor: { [key]: bad } }),
        hasUsageError('InvalidConfig', new RegExp(`monitor\\.${key}`)),
        `${key}=${String(bad)}`
      );
    }
    assert.equal(parseAgentsecConfig({ monitor: { [key]: max } }).config.monitor?.[key], max);
  }
  assert.throws(
    () => parseAgentsecConfig({ monitor: { retryThreshold: 3 } }),
    hasUsageError('InvalidConfig', /unknown key 'monitor\.retryThreshold'/)
  );
  assert.throws(
    () => parseAgentsecConfig({ monitor: { apiWindowMinutes: 60, 'api-window-minutes': 60 } }),
    hasUsageError('InvalidConfig', /conflicting aliases/)
  );
  for (const bad of [null, [], 5, 'x']) {
    assert.throws(() => parseAgentsecConfig({ monitor: bad }), hasUsageError('InvalidConfig', /'monitor' must be an object/));
  }
});

test('protected policy rejects weaker monitor thresholds in either direction, including against omitted defaults', () => {
  withTmp((dir) => {
    for (const key of MONITOR_THRESHOLD_KEYS) {
      const weaker = MONITOR_THRESHOLD_SPECS[key].weakerWhen === 'higher' ? 1 : -1;
      const reject = hasUsageError('ProtectedPolicyViolation', new RegExp(`monitor\\.${key}`));
      const protectedValue = DEFAULTS[key] + weaker * 2;

      assert.throws(
        () => loadProtected(dir, `monitor:\n  ${key}: ${protectedValue}\n`, `monitor:\n  ${key}: ${protectedValue + weaker}\n`),
        reject
      );
      assert.throws(
        () => loadProtected(dir, 'failOn: high\n', `monitor:\n  ${key}: ${DEFAULTS[key] + weaker}\n`),
        reject
      );

      const same = loadProtected(dir, `monitor:\n  ${key}: ${protectedValue}\n`, `monitor:\n  ${key}: ${protectedValue}\n`);
      assert.equal(same.monitor?.[key], protectedValue);
      const tighter = loadProtected(dir, `monitor:\n  ${key}: ${protectedValue}\n`, `monitor:\n  ${key}: ${protectedValue - weaker}\n`);
      assert.equal(tighter.monitor?.[key], protectedValue - weaker);
    }

    const merged = loadProtected(dir, 'monitor:\n  maxActionsPerSession: 40\n', 'monitor:\n  loginWindowMinutes: 30\n');
    assert.deepEqual(merged.monitor, { maxActionsPerSession: 40, loginWindowMinutes: 30 });
    const candidateSilent = loadProtected(dir, 'monitor:\n  maxActionsPerSession: 40\n', 'failOn: high\n');
    assert.deepEqual(candidateSilent.monitor, { maxActionsPerSession: 40 });
  });
});

test('threshold config changes the policy digest while explicit defaults keep existing state resumable', () => {
  const base = computePolicyDigest(resolveMonitorPolicy());
  // Pinned v0.2.6 digest: a change here would make every existing --state-dir unresumable.
  assert.equal(base, '063af72b268643ba');
  assert.equal(computePolicyDigest(resolveMonitorPolicy({ monitor: DEFAULTS })), base);
  for (const key of MONITOR_THRESHOLD_KEYS) {
    assert.equal(DEFAULT_MONITOR_POLICY[key], DEFAULTS[key]);
    assert.notEqual(computePolicyDigest(resolveMonitorPolicy({ monitor: { [key]: DEFAULTS[key] + 1 } })), base);
  }
});

test('offline scan applies thresholds loaded from .agentsecrc.yaml', () => {
  withTmp((dir) => {
    const input = path.join(dir, 'input');
    fs.mkdirSync(input);
    fs.writeFileSync(
      path.join(input, 'login.csv'),
      [
        'EVENT_TYPE,TIMESTAMP_DERIVED,REQUEST_ID,USER_ID,LOGIN_STATUS',
        'Login,2026-12-20T12:00:00.000Z,R1,005GG0000007777,LOGIN_ERROR_INVALID_PASSWORD',
        'Login,2026-12-20T12:01:00.000Z,R2,005GG0000007777,LOGIN_ERROR_INVALID_PASSWORD',
        'Login,2026-12-20T12:02:00.000Z,R3,005GG0000007777,LOGIN_NO_ERROR',
      ].join('\n')
    );
    const loginIncidents = (yamlText: string): number => {
      fs.writeFileSync(path.join(dir, '.agentsecrc.yaml'), yamlText);
      const { config } = loadProjectConfig(dir);
      const res = runOfflineMonitorScan({ inputPath: input, sources: ['events'], projectConfig: config });
      return res.incidents.filter((i) => i.ruleId === 'RT-LOGIN-001').length;
    };
    assert.equal(loginIncidents('failOn: high\n'), 0);
    assert.equal(loginIncidents('monitor:\n  maxFailedLoginsBeforeSuccess: 2\n'), 1);
    assert.equal(loginIncidents('monitor:\n  maxFailedLoginsBeforeSuccess: 2\n  loginWindowMinutes: 1\n'), 0);
  });
});

test('the commented monitor block in the config template is valid and matches the defaults', () => {
  const text = fs.readFileSync(new URL('../templates/.agentsecrc.yaml', import.meta.url), 'utf8');
  const block = text.slice(text.indexOf('# monitor:')).replace(/^# ?/gm, '');
  assert.deepEqual(parseAgentsecConfig(yaml.load(block)).config.monitor, DEFAULTS);
});

const GAP = 'scan_window_shorter_than_rule_window';

test('a scan window shorter than a rule window is reported as a coverage gap, not clean', () => {
  withTmp((dir) => {
    fs.writeFileSync(path.join(dir, 'export-manifest.json'), JSON.stringify({ complete: true }));
    fs.writeFileSync(
      path.join(dir, 'login.csv'),
      [
        'EVENT_TYPE,TIMESTAMP_DERIVED,REQUEST_ID,USER_ID,LOGIN_STATUS',
        ...[1, 3, 5, 7, 9].map(
          (h) => `Login,2026-12-20T0${h}:00:00.000Z,R${h},005GG0000007777,LOGIN_ERROR_INVALID_PASSWORD`
        ),
        'Login,2026-12-20T11:00:00.000Z,R11,005GG0000007777,LOGIN_NO_ERROR',
      ].join('\n')
    );
    const scan = (monitor: Record<string, number>, since?: string, until?: string) => {
      const res = runOfflineMonitorScan({
        inputPath: dir,
        sources: ['events'],
        since,
        until,
        projectConfig: { monitor },
        now: () => new Date('2026-12-20T12:00:00.000Z'),
      });
      const skips = (id: string) => res.coverage.rules.find((r) => r.ruleId === id)?.skipReasons[GAP];
      return {
        fired: res.incidents.some((i) => i.ruleId === 'RT-LOGIN-001'),
        gaps: res.coverage.incompleteReasons.filter((r) => r.includes('scanned event window is shorter')).length,
        complete: res.coverage.complete,
        login: skips('RT-LOGIN-001'),
        abuse: skips('RT-ABUSE-001'),
      };
    };
    const until = '2026-12-20T12:00:00.000Z';
    const none = { gaps: 0, login: undefined, abuse: undefined };
    const loginGap = { fired: false, gaps: 1, complete: false, login: 1, abuse: undefined };
    const day = { loginWindowMinutes: 1440 };

    // Unbounded start and a window exactly as long as the rule window are both covered.
    assert.deepEqual(scan(day), { fired: true, complete: true, ...none });
    assert.deepEqual(scan(day, '2026-12-19T12:00:00.000Z', until), { fired: true, complete: true, ...none });
    // The truncated scan misses the burst, so it must not read as clean, with or without an explicit end.
    assert.deepEqual(scan(day, '2026-12-20T06:00:00.000Z', until), loginGap);
    assert.deepEqual(scan(day, '2026-12-20T06:00:00.000Z'), loginGap);
    assert.deepEqual(scan({ apiWindowMinutes: 1440 }, '2026-12-20T06:00:00.000Z', until), {
      fired: false, gaps: 1, complete: false, login: undefined, abuse: 1,
    });
  });
});

test('live scans report short event windows only when events are requested', async () => {
  const connection = {
    instanceUrl: 'https://example.my.salesforce.com',
    getApiVersion: () => '62.0',
    query: async <T>() => ({ records: [] as T[], done: true }),
    request: async <T>() => ({ data: [], done: true }) as T,
  };
  for (const [source, expected] of [['events', 2], ['traces', 0]] as const) {
    const res = await runLiveMonitorScan({
      connection: connection as unknown as Parameters<typeof runLiveMonitorScan>[0]['connection'],
      orgScope: '00D000000000001',
      since: '2026-12-20T06:00:00.000Z',
      until: '2026-12-20T12:00:00.000Z',
      sources: [source],
      projectConfig: { monitor: { apiWindowMinutes: 720, loginWindowMinutes: 720 } },
    });
    assert.equal(res.coverage.rules.filter((r) => r.skipReasons[GAP] === 1).length, expected, source);
    assert.equal(
      res.coverage.incompleteReasons.filter((r) => r.includes('scanned event window is shorter')).length,
      expected
    );
  }
});
