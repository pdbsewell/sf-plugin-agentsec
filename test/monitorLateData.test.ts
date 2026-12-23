/**
 * Issue 5: `--resume` must never skip telemetry that Salesforce publishes after a scan has run.
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { runLiveMonitorScan, type LiveMonitorScanOptions } from '../lib/monitor/pipeline.js';
import type { MonitorConnection } from '../lib/monitor/sources/liveReader.js';
import type { MonitorStateFile } from '../lib/monitor/state.js';

type Row = Record<string, unknown>;

interface LogFile {
  id: string;
  logDate: string;
  interval: 'Hourly' | 'Daily';
  publishedAt: string;
  rows: string[];
}

const HEADER = 'EVENT_TYPE,TIMESTAMP_DERIVED,USER_ID,LOGIN_STATUS\n';
const login = (time: string, status = 'LOGIN_NO_ERROR'): string => `Login,${time},005AA0000001111,${status}`;
const loginBurst = (hour: string): string[] => [
  ...[1, 2, 3, 4, 5].map((m) => login(`${hour}:0${m}:00.000Z`, 'LOGIN_ERROR_INVALID_PASSWORD')),
  login(`${hour}:06:00.000Z`),
];

/** Mock org whose log files and trace rows appear only once the clock passes their publication time. */
class FakeOrg {
  public clock = '';
  public files: LogFile[] = [];
  public interactions: Array<{ id: string; time: string; publishedAt: string }> = [];
  public failEvents = false;
  public eventQueries: string[] = [];

  public connection(): MonitorConnection {
    const bound = (soql: string, field: string, op: string): string | undefined =>
      new RegExp(`${field} ${op} (\\S+)`).exec(soql)?.[1];
    const query = async (soql: string): Promise<{ records: Row[]; done: boolean }> => {
      const done = (records: Row[]): { records: Row[]; done: boolean } => ({ records, done: true });
      if (soql.includes('FROM DataSpace')) return done([{ DataSpaceApiName: 'default', Status: 'ACTIVE' }]);
      if (soql.includes('FROM EventLogFile')) {
        if (this.failEvents) throw new Error('TIMEOUT: transient error');
        this.eventQueries.push(soql);
        const since = bound(soql, 'LogDate', '>=')!;
        const until = bound(soql, 'LogDate', '<=')!;
        return done(
          this.files
            .filter(
              (f) =>
                soql.includes(`Interval = '${f.interval}'`) &&
                f.publishedAt <= this.clock &&
                f.logDate >= since &&
                f.logDate <= until
            )
            .map((f) => ({
              Id: f.id,
              EventType: 'Login',
              LogDate: f.logDate,
              Interval: f.interval,
              Sequence: 1,
              LogFileLength: 100,
              LogFile: `/services/data/v66.0/sobjects/EventLogFile/${f.id}/LogFile`,
            }))
        );
      }
      const published = this.interactions.filter((i) => i.publishedAt <= this.clock);
      if (soql.includes('FROM ssot__AiAgentInteraction__dlm')) {
        const since = bound(soql, 'ssot__StartTimestamp__c', '>=');
        const until = bound(soql, 'ssot__StartTimestamp__c', '<');
        return done(
          published
            .filter((i) => (!since || i.time >= since) && (!until || i.time < until))
            .map((i) => ({
              ssot__Id__c: i.id,
              ssot__AiAgentSessionId__c: 'SESSION-1',
              ssot__AiAgentInteractionType__c: 'TURN',
              ssot__StartTimestamp__c: i.time,
            }))
        );
      }
      if (soql.includes('FROM ssot__AiAgentInteractionStep__dlm')) {
        return done(
          published.map((i) => ({
            ssot__Id__c: `STEP-${i.id}`,
            ssot__AiAgentInteractionId__c: i.id,
            ssot__AiAgentInteractionStepType__c: 'ACTION_STEP',
            ssot__Name__c: 'Lookup_Order',
            ssot__StartTimestamp__c: i.time,
          }))
        );
      }
      return done([]);
    };
    return {
      getApiVersion: () => '66.0',
      sobject: () => ({
        describe: async () => ({ fields: [{ name: 'Interval' }, { name: 'Sequence' }] }),
      }),
      query,
      queryMore: async () => ({ records: [], done: true }),
      request: async ({ url }: { url: string }) =>
        HEADER + this.files.find((f) => url.includes(`/${f.id}/`))!.rows.join('\n') + '\n',
    } as unknown as MonitorConnection;
  }
}

async function withOrg(
  source: 'events' | 'traces',
  body: (ctx: {
    org: FakeOrg;
    scan: (
      at: string,
      opts: Partial<LiveMonitorScanOptions>
    ) => ReturnType<typeof runLiveMonitorScan>;
    readState: () => MonitorStateFile;
    writeState: (st: MonitorStateFile) => void;
  }) => Promise<void>
): Promise<void> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentsec-late-'));
  const stateFile = path.join(dir, 'state', 'state.json');
  const org = new FakeOrg();
  try {
    await body({
      org,
      scan: (at, opts) => {
        org.clock = at;
        return runLiveMonitorScan({
          connection: org.connection(),
          orgScope: 'org@example.com',
          sources: [source],
          stateDir: path.join(dir, 'state'),
          hmacKeyOverride: 'late-data-key',
          now: () => new Date(at),
          ...opts,
        });
      },
      readState: () => JSON.parse(fs.readFileSync(stateFile, 'utf8')) as MonitorStateFile,
      writeState: (st) => fs.writeFileSync(stateFile, JSON.stringify(st)),
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const hourly = (day: string, hour: string, publishedAt: string, rows?: string[]): LogFile => ({
  id: `0AT${day.replace(/-/g, '')}${hour}`,
  logDate: `${day}T${hour}:00:00.000Z`,
  interval: 'Hourly',
  publishedAt,
  rows: rows ?? [login(`${day}T${hour}:30:00.000Z`)],
});

describe('issue 5: late-published telemetry and --resume', () => {
  it('finds a login burst whose hourly file was published after the first scan', async () => {
    await withOrg('events', async ({ org, scan, readState }) => {
      org.files = [
        hourly('2026-12-18', '05', '2026-12-18T09:00:00.000Z'),
        hourly('2026-12-18', '08', '2026-12-18T14:00:00.000Z', loginBurst('2026-12-18T08')),
      ];
      const first = await scan('2026-12-18T12:00:00.000Z', { since: '2026-12-18T04:00:00.000Z' });
      assert.equal(first.incidents.length, 0);
      assert.equal(first.coverage.complete, false);
      assert.ok(
        first.coverage.incompleteReasons.some(
          (r) => r.includes('Event logs from 2026-12-18T04:00:00.000Z onward') && r.includes('--resume')
        ),
        'the unpublished tail must be reported'
      );
      assert.equal(readState().sources.events?.completedThrough, '2026-12-18T04:00:00.000Z');

      const second = await scan('2026-12-18T18:00:00.000Z', { resume: true });
      assert.deepEqual(second.incidents.map((i) => i.ruleId), ['RT-LOGIN-001']);
      assert.equal(second.manifest.alertThresholdReached, true);

      const third = await scan('2026-12-18T20:00:00.000Z', { resume: true });
      assert.equal(third.incidents.length, 1);
      assert.equal(third.manifest.alertThresholdReached, false, 're-reading must not repeat the alert');
    });
  });

  it('holds the cursor 24h back for hourly logs, 48h for daily logs, and completes older windows', async () => {
    await withOrg('events', async ({ org, scan, readState }) => {
      org.files = [hourly('2026-12-18', '05', '2026-12-18T09:00:00.000Z')];
      await scan('2026-12-20T00:00:00.000Z', { since: '2026-12-18T04:00:00.000Z' });
      assert.equal(readState().sources.events?.completedThrough, '2026-12-19T00:00:00.000Z');
      assert.ok(
        org.eventQueries[0].includes('LogDate >= 2026-12-18T03:00:00.000Z'),
        'hourly files need only one hour of look-back'
      );
    });
    await withOrg('events', async ({ org, scan, readState }) => {
      org.files = [
        { ...hourly('2026-12-18', '00', '2026-12-19T15:00:00.000Z'), interval: 'Daily' },
      ];
      await scan('2026-12-20T12:00:00.000Z', { since: '2026-12-18T04:00:00.000Z' });
      assert.equal(readState().sources.events?.completedThrough, '2026-12-18T12:00:00.000Z');
    });
    await withOrg('events', async ({ org, scan }) => {
      org.files = [hourly('2026-12-18', '05', '2026-12-18T09:00:00.000Z')];
      const settled = await scan('2026-12-21T00:00:00.000Z', {
        since: '2026-12-18T04:00:00.000Z',
        until: '2026-12-18T12:00:00.000Z',
        stateDir: undefined,
      });
      assert.deepEqual(settled.coverage.incompleteReasons, []);
      assert.equal(settled.coverage.complete, true);
    });
  });

  it('rewinds a cursor saved by an earlier version and reports what it does not re-read', async () => {
    await withOrg('events', async ({ org, scan, readState, writeState }) => {
      org.files = [
        hourly('2026-12-10', '05', '2026-12-10T09:00:00.000Z'),
        hourly('2026-12-17', '08', '2026-12-17T20:00:00.000Z', loginBurst('2026-12-17T08')),
      ];
      await scan('2026-12-10T12:00:00.000Z', { since: '2026-12-10T04:00:00.000Z' });
      const legacy = readState();
      legacy.sources.events = {
        completedThrough: '2026-12-18T12:00:00.000Z',
        lastCollectedAt: '2026-12-18T12:00:00.000Z',
      };
      writeState(legacy);

      // A failed first resume must still remember the rewound start.
      org.failEvents = true;
      const failed = await scan('2026-12-18T18:00:00.000Z', { resume: true });
      assert.ok(failed.coverage.incompleteReasons.some((r) => r.includes('earlier plugin version')));
      assert.deepEqual(readState().sources.events, {
        pendingStart: '2026-12-16T11:00:00.000Z',
        lateDataSafe: true,
      });

      org.failEvents = false;
      const recovered = await scan('2026-12-18T19:00:00.000Z', { resume: true });
      assert.deepEqual(recovered.incidents.map((i) => i.ruleId), ['RT-LOGIN-001']);
      assert.equal(readState().sources.events?.completedThrough, '2026-12-17T19:00:00.000Z');
      assert.equal(readState().sources.events?.pendingStart, undefined);
    });
  });

  it('re-reads trace turns that arrive late', async () => {
    await withOrg('traces', async ({ org, scan, readState }) => {
      const turn = (n: number, publishedAt: string) => ({
        id: `INT-${n}`,
        time: `2026-12-18T08:0${n}:00.000Z`,
        publishedAt,
      });
      org.interactions = [1, 2, 3, 4, 5, 6].map((n) => turn(n, '2026-12-18T15:00:00.000Z'));
      const first = await scan('2026-12-18T12:00:00.000Z', { since: '2026-12-18T04:00:00.000Z' });
      assert.equal(first.coverage.complete, false);
      assert.equal(readState().sources.traces?.completedThrough, '2026-12-18T04:00:00.000Z');
      const second = await scan('2026-12-18T18:00:00.000Z', { resume: true });
      assert.deepEqual(second.incidents.map((i) => i.ruleId), ['RT-RETRY-001']);
    });
  });

  it('judges a session that spans two resumed scans as a whole', async () => {
    await withOrg('traces', async ({ org, scan }) => {
      // Six calls to one action (limit 5), half of them two days before the rest.
      org.interactions = ['15T08:01', '15T08:02', '15T08:03', '18T08:01', '18T08:02', '18T08:03'].map(
        (t, n) => ({ id: `INT-${n}`, time: `2026-12-${t}:00.000Z`, publishedAt: `2026-12-${t}:00.000Z` })
      );
      const first = await scan('2026-12-17T12:00:00.000Z', { since: '2026-12-15T00:00:00.000Z' });
      assert.equal(first.incidents.length, 0);
      const second = await scan('2026-12-18T12:00:00.000Z', { resume: true });
      assert.deepEqual(second.incidents.map((i) => i.ruleId), ['RT-RETRY-001']);
    });
  });
});
