/**
 * Regression tests for event log counting and scan limits found wrong on a real org (issues 43 and 44).
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { runLiveMonitorScan, runOfflineMonitorScan } from '../lib/monitor/pipeline.js';
import { describeCoverageGap } from '../lib/monitor/reports.js';
import type { MonitorConnection } from '../lib/monitor/sources/liveReader.js';

type Row = Record<string, string>;

const ACTOR = '005000000000001AAA';
const call = (type: string, id: string, time: string, user = ACTOR): Row => ({
  EVENT_TYPE: type,
  TIMESTAMP_DERIVED: `2026-12-18T10:${time}Z`,
  REQUEST_ID: id,
  USER_ID_DERIVED: user,
});
const login = (time: string): Row => ({
  EVENT_TYPE: 'Login',
  TIMESTAMP_DERIVED: `2026-12-18T10:${time}Z`,
  USER_ID_DERIVED: ACTOR,
  LOGIN_STATUS: 'LOGIN_NO_ERROR',
});
const toCsv = (rows: Row[]): string => {
  const headers = Object.keys(rows[0]);
  return [headers, ...rows.map((r) => headers.map((h) => r[h]))].map((c) => c.join(',')).join('\n') + '\n';
};

interface LogFile {
  type: string;
  hour: number;
  rows: Row[];
  length?: number;
}

function eventConn(files: LogFile[], downloads: string[] = []): MonitorConnection {
  const id = (i: number): string => `0AT${String(i).padStart(15, '0')}`;
  return {
    getApiVersion: () => '68.0',
    async query<T>(soql: string) {
      if (soql.includes('FROM DataSpace')) return { records: [{ DataSpaceApiName: 'default' }] as T[], done: true };
      if (!soql.includes("Interval = 'Hourly'")) return { records: [] as T[], done: true };
      const records = files.map((f, i) => ({
        Id: id(i),
        EventType: f.type,
        LogDate: `2026-12-18T${String(f.hour).padStart(2, '0')}:00:00.000Z`,
        LogFileLength: f.length ?? 0,
        LogFile: `/services/data/v68.0/sobjects/EventLogFile/${id(i)}/LogFile`,
        Interval: 'Hourly',
      }));
      return { records: records as T[], done: true };
    },
    async queryMore<T>() {
      return { records: [] as T[], done: true };
    },
    sobject: () => ({ describe: async () => ({ fields: [{ name: 'Id' }, { name: 'Interval' }] }) }),
    // jsforce hands CSV back as decoded records
    async request<T>({ url }: { url: string }) {
      const file = files.findIndex((_, i) => url.includes(id(i)));
      downloads.push(files[file].type);
      return files[file].rows as T;
    },
  };
}

const scan = (files: LogFile[], options: { maxEventBytes?: number; maxRequests?: number } = {}, downloads?: string[]) =>
  runLiveMonitorScan({
    connection: eventConn(files, downloads),
    orgScope: 'org@example.com',
    since: '2026-12-18T00:00:00.000Z',
    until: '2026-12-18T12:00:00.000Z',
    sources: ['events'],
    policyOverrides: { maxApiRequestsPerActorWindow: 2 },
    ...options,
  });

const TOTAL = ['A', 'B', 'C'].map((id, i) => call('ApiTotalUsage', id, `0${i}:00.000`));
const REST = ['A', 'B', 'C'].map((id, i) => call('RestApi', id, `0${i}:00.002`));

test('a call logged in two event types counts once, whichever is read first', async () => {
  const total = { type: 'ApiTotalUsage', hour: 10, rows: TOTAL };
  const rest = { type: 'RestApi', hour: 10, rows: REST };
  const results = [await scan([total, rest]), await scan([rest, total])];
  for (const res of results) {
    assert.equal(res.coverage.totalOrgEvents, 3);
    assert.equal(res.coverage.sources[0].duplicateRows, 3);
    assert.match(res.incidents[0].title, /burst: 3 requests/);
  }
  assert.equal(results[0].incidents[0].firstSeen, results[1].incidents[0].firstSeen);
});

test('a call seen in only one type still counts, and separate rows sharing an ID in one type are kept', async () => {
  const res = await scan([
    { type: 'ApiTotalUsage', hour: 10, rows: [...TOTAL, call('ApiTotalUsage', 'A', '05:00.000')] },
    { type: 'RestApi', hour: 10, rows: [...REST, call('RestApi', 'ONLY-REST', '06:00.000')] },
  ]);
  assert.equal(res.coverage.totalOrgEvents, 5);
});

test('calls by different actors are never merged, and the row that names its actor is kept', async () => {
  const other = '005000000000002AAA';
  const shared = await scan([
    { type: 'ApiTotalUsage', hour: 10, rows: [call('ApiTotalUsage', 'A', '00:00.000')] },
    { type: 'RestApi', hour: 10, rows: [call('RestApi', 'A', '00:00.002', other)] },
  ]);
  assert.equal(shared.coverage.totalOrgEvents, 2);

  const anonymous = TOTAL.map((r) => ({ ...r, USER_ID_DERIVED: '' }));
  const attributed = await scan([
    { type: 'ApiTotalUsage', hour: 10, rows: anonymous },
    { type: 'RestApi', hour: 10, rows: REST },
  ]);
  assert.equal(attributed.coverage.totalOrgEvents, 3);
  assert.match(attributed.incidents[0].title, /burst: 3 requests/);
});

test('offline import counts a call once across types and overlapping files', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentsec-dup-'));
  try {
    fs.writeFileSync(path.join(dir, 'ApiTotalUsage.csv'), toCsv(TOTAL));
    fs.writeFileSync(path.join(dir, 'ApiTotalUsage-copy.csv'), toCsv(TOTAL.slice(1)));
    fs.writeFileSync(path.join(dir, 'RestApi.csv'), toCsv(REST));
    const res = runOfflineMonitorScan({ inputPath: dir, policyOverrides: { maxApiRequestsPerActorWindow: 2 } });
    assert.equal(res.coverage.totalOrgEvents, 3);
    assert.match(res.incidents[0].title, /burst: 3 requests/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('decoded CSV is measured at about its download size, not as JSON', async () => {
  const rows = Array.from({ length: 200 }, (_, i) => call('RestApi', `R${i}`, '00:00.000'));
  const csvBytes = Buffer.byteLength(toCsv(rows));
  assert.ok(Buffer.byteLength(JSON.stringify(rows)) > csvBytes * 1.5, 'fixture must show the JSON inflation');
  const res = await scan([{ type: 'RestApi', hour: 10, rows, length: csvBytes }], { maxEventBytes: csvBytes * 1.3 });
  assert.equal(res.coverage.sources[0].filesRead, 1);
  assert.equal(res.coverage.complete, true);
});

test('hitting a limit reads logins first and reports what was left unread', async () => {
  const api = [10, 9, 8].map((hour) => ({ type: 'RestApi', hour, rows: REST, length: 1_000 }));
  const files = [...api, { type: 'Login', hour: 7, rows: [login('01:00.000')], length: 100 }];
  const cases = { bytes: { maxEventBytes: 1_500 }, requests: { maxRequests: 5 } };
  for (const [name, limits] of Object.entries(cases)) {
    const downloads: string[] = [];
    const { coverage } = await scan(files, limits, downloads);
    assert.equal(downloads[0], 'Login', name);
    assert.ok(coverage.sources[0].truncated, name);
    const unread = coverage.sources[0].unreadEventFiles;
    const count = 4 - downloads.length;
    assert.ok(count > 0, name);
    assert.deepEqual(unread, { RestApi: count }, name);
    const gap = coverage.incompleteReasons.find((r) => r.includes('not read'));
    assert.ok(gap?.startsWith(`${count} EventLogFile file(s) not read (RestApi ${count}), covering 2026-12-18T08:00`), gap);
    assert.match(describeCoverageGap(gap!).howToClose, /shorter periods/);
    const skips = (rule: string) => coverage.rules.find((r) => r.ruleId === rule)?.skipReasons.event_log_files_not_read;
    assert.equal(skips('RT-ABUSE-001'), count, name);
    assert.equal(skips('RT-LOGIN-001'), undefined, name);
  }
});
