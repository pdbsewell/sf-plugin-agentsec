/**
 * Generic, read-only, bounded live Salesforce telemetry readers for `sf agentsec monitor` (M2 hardened).
 *
 * Addresses review findings 01, 03, 05, 06, 07, 08, 09, 13, 14, 15:
 * - Fail-closed bounded SOQL pagination (missing continuation locator, invalid route, loop detection, shared ScanBudget).
 * - Verified DataSpace binding (rejects nonexistent spaces; routes non-default spaces through Data 360 SQL with explicit dataspace).
 * - Active session discovery via bounded interactions + sessions, with `--agent` filtering BEFORE `--max-sessions`.
 * - Per-(EventType, UTC day) EventLogFile planning, sequence preservation, verified download URL, actual byte accounting, and shared eventRegistry.
 * - Scoped HMAC pseudonymization for ALL source/parent/file/org identifiers and allowlisted safe error codes.
 * - Single-session drill-down supporting both raw session IDs and saved `sess_<hex>` pseudonymous references.
 */

import { refundReference } from '../correlation/pilot.js';
import type { Connection } from '@salesforce/core';
import { usageError } from '../../core/cliFlags.js';
import {
  ActionInvocationObservation,
  ApiEventObservation,
  EvidenceClass,
  GuardrailObservation,
  LlmStepObservation,
  LoginEventObservation,
  MessageObservation,
  MonitorObservation,
  MonitorSourceKind,
  normalizeSentinel,
  normalizeTimestamp,
  recordUnevaluatedStep,
  SessionEndObservation,
  SourceCapability,
  SourceCoverage,
  VariableUpdateObservation,
} from '../contracts.js';
import {
  assertBoundedJsonDepth,
  classifySafeMonitorError,
  Pseudonymizer,
  pseudonymizeSourceRef,
  sanitizeDisplayText,
  sha256Hex,
} from '../privacy.js';
import { dropDuplicateApiRows } from './apiDuplicates.js';
import {
  canonicalizeActorIdentifier,
  classifyEventLogType,
  classifyLoginStatus,
  type EventLogCategory,
  evidenceClassForEventLogType,
  MONITORED_EVENT_LOG_TYPES,
  validateEventLogHeaders,
} from './eventRegistry.js';
import { parseRfc4180Csv } from './exportReader.js';
import { readGuardrailStep } from './guardrailStep.js';

export const DEFAULT_MAX_SESSIONS = 200;
export const DEFAULT_MAX_SOQL_PAGES = 25;
/** Leaves room for one request per event log file (see DEFAULT_MAX_EVENT_FILES) besides the trace queries. */
export const DEFAULT_MAX_REQUESTS = 400;
export const DEFAULT_MAX_EVENT_FILES = 300;
export const DEFAULT_MAX_EVENT_BYTES = 20 * 1024 * 1024; // 20 MiB total CSV budget
/** Action steps sampled by discovery to find one with an output; some actions return none. */
const ACTION_PROBE_ROWS = 25;
export const DEFAULT_DEADLINE_MS = 120_000;

type AnyRecord = Record<string, unknown>;

export interface MonitorConnection {
  readonly instanceUrl?: string;
  getApiVersion(): string;
  query<T = AnyRecord>(
    soql: string
  ): Promise<{ records: T[]; done?: boolean; nextRecordsUrl?: string; totalSize?: number }>;
  queryMore<T = AnyRecord>(
    locator: string
  ): Promise<{ records: T[]; done?: boolean; nextRecordsUrl?: string; totalSize?: number }>;
  sobject(name: string): {
    describe(): Promise<{ queryable?: boolean; fields: Array<{ name: string; type?: string }> }>;
  };
  request<T = unknown>(req: {
    method: string;
    url: string;
    headers?: Record<string, string>;
    body?: string;
  }): Promise<T>;
}

export interface ScanBudget {
  maxRequests: number;
  requestsUsed: number;
  maxBytes: number;
  bytesUsed: number;
  deadlineEpochMs: number;
  exceededReason?: string;
}

export function createScanBudget(options: {
  maxRequests?: number;
  maxBytes?: number;
  deadlineMs?: number;
  nowMs?: number;
} = {}): ScanBudget {
  return {
    maxRequests: options.maxRequests ?? DEFAULT_MAX_REQUESTS,
    requestsUsed: 0,
    maxBytes: options.maxBytes ?? DEFAULT_MAX_EVENT_BYTES,
    bytesUsed: 0,
    deadlineEpochMs: (options.nowMs ?? Date.now()) + (options.deadlineMs ?? DEFAULT_DEADLINE_MS),
  };
}

function consumeRequest(budget?: ScanBudget): boolean {
  if (!budget) return true;
  if (Date.now() > budget.deadlineEpochMs) {
    budget.exceededReason = 'BUDGET_EXCEEDED: scan wall-clock deadline reached';
    return false;
  }
  if (budget.requestsUsed >= budget.maxRequests) {
    budget.exceededReason = `BUDGET_EXCEEDED: scan request cap (${budget.maxRequests}) reached`;
    return false;
  }
  budget.requestsUsed += 1;
  return true;
}

export interface BoundedQueryResult<T = AnyRecord> {
  records: T[];
  pagesRead: number;
  truncated: boolean;
}

/**
 * Fix 03 & 14: Bounded SOQL paginator that fails closed on incomplete page chains
 * (`done === false` without a valid `/services/data/` `nextRecordsUrl`), detects loops,
 * and respects shared request/deadline budgets.
 */
export async function queryBounded<T = AnyRecord>(
  conn: MonitorConnection,
  soql: string,
  options: { maxRows?: number; maxPages?: number; budget?: ScanBudget } = {}
): Promise<BoundedQueryResult<T>> {
  const maxRows = options.maxRows ?? 5_000;
  const maxPages = options.maxPages ?? DEFAULT_MAX_SOQL_PAGES;
  const records: T[] = [];
  const seenLocators = new Set<string>();
  let pagesRead = 0;
  let truncated = false;

  if (!consumeRequest(options.budget)) {
    return { records, pagesRead, truncated: true };
  }

  let res = await conn.query<T>(soql);
  pagesRead += 1;
  for (const r of res.records ?? []) {
    if (records.length >= maxRows) {
      truncated = true;
      break;
    }
    records.push(r);
  }
  if (!truncated && res.done === false && !res.nextRecordsUrl) {
    throw new Error('Incomplete page chain: done=false without nextRecordsUrl');
  }

  while (!truncated && res.done === false && res.nextRecordsUrl) {
    if (pagesRead >= maxPages) {
      truncated = true;
      break;
    }
    if (!res.nextRecordsUrl.startsWith('/services/data/')) {
      throw new Error('Invalid continuation route in Salesforce queryMore response');
    }
    if (seenLocators.has(res.nextRecordsUrl)) {
      throw new Error('Detected pagination loop in Salesforce queryMore response');
    }
    if (!consumeRequest(options.budget)) {
      truncated = true;
      break;
    }
    seenLocators.add(res.nextRecordsUrl);
    res = await conn.queryMore<T>(res.nextRecordsUrl);
    pagesRead += 1;
    for (const r of res.records ?? []) {
      if (records.length >= maxRows) {
        truncated = true;
        break;
      }
      records.push(r);
    }
    if (!truncated && res.done === false && !res.nextRecordsUrl) {
      throw new Error('Incomplete page chain: done=false without nextRecordsUrl');
    }
  }

  return { records, pagesRead, truncated };
}

function escapeSoqlLiteral(val: string): string {
  return val.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

function soqlInList(ids: string[]): string {
  return `(${ids.map((id) => `'${escapeSoqlLiteral(id)}'`).join(',')})`;
}

function chunkArray<T>(items: T[], size: number): T[][] {
  const chunks: T[][] = [];
  for (let i = 0; i < items.length; i += size) {
    chunks.push(items.slice(i, i + size));
  }
  return chunks;
}

function tryParseJsonTransient(raw: unknown): unknown {
  if (raw === null || raw === undefined) return undefined;
  if (typeof raw === 'object') return raw;
  const s = normalizeSentinel(raw);
  if (!s) return undefined;
  if ((s.startsWith('{') && s.endsWith('}')) || (s.startsWith('[') && s.endsWith(']'))) {
    try {
      const parsed: unknown = JSON.parse(s);
      assertBoundedJsonDepth(parsed);
      return parsed;
    } catch {
      return s;
    }
  }
  return s;
}

/**
 * Fix 05: Resolves and verifies the requested Data Space against the org's visible `DataSpace` records.
 * Rejects nonexistent or non-active requested spaces BEFORE fetching any telemetry.
 */
async function resolveVerifiedDataSpace(
  conn: MonitorConnection,
  requestedSpace?: string,
  budget?: ScanBudget,
  options: { allowImplicitMultiSpace?: boolean } = {}
): Promise<{ activeSpace: string; dataSpaces: string[]; verified: boolean; ambiguous: boolean }> {
  const dataSpaces: string[] = [];
  let querySupported = false;
  try {
    const dsRes = await queryBounded(
      conn,
      'SELECT DataSpaceApiName, Name, Status FROM DataSpace LIMIT 50',
      { maxRows: 50, maxPages: 1, budget }
    );
    querySupported = true;
    for (const r of dsRes.records) {
      const status = normalizeSentinel(r.Status)?.toUpperCase();
      if (status && status !== 'ACTIVE') continue;
      const name = normalizeSentinel(r.DataSpaceApiName) ?? normalizeSentinel(r.Name);
      if (name) dataSpaces.push(name);
    }
  } catch (err) {
    const safe = classifySafeMonitorError(err);
    if (requestedSpace && safe.code !== 'UNSUPPORTED_OBJECT') {
      throw usageError(
        `Cannot verify requested --dataspace '${requestedSpace}' (${safe.code}): ${safe.guidance}`,
        'InvalidDataSpace'
      );
    }
  }

  if (requestedSpace) {
    if (!querySupported) {
      throw usageError(
        `Requested --dataspace '${requestedSpace}' cannot be verified because DataSpace metadata is unavailable in this org.`,
        'InvalidDataSpace'
      );
    }
    const matched = dataSpaces.find((s) => s.toLowerCase() === requestedSpace.trim().toLowerCase());
    if (!matched) {
      throw usageError(
        `Requested --dataspace '${requestedSpace}' was not found among active org Data Spaces (${dataSpaces.join(', ') || 'none'}).`,
        'InvalidDataSpace'
      );
    }
    return { activeSpace: matched, dataSpaces, verified: true, ambiguous: false };
  }

  const exactDefault = dataSpaces.find((s) => s.toLowerCase() === 'default');
  if (exactDefault) {
    return { activeSpace: exactDefault, dataSpaces, verified: querySupported, ambiguous: false };
  }
  if (dataSpaces.length > 1) {
    if (!options.allowImplicitMultiSpace) {
      throw usageError(
        `This org has no 'default' Data Space. Pass --dataspace <name> using one of: ${dataSpaces.join(', ')} (or run 'sf agentsec monitor discover -o <org>' to locate Agentforce Session Tracing).`,
        'AmbiguousDataSpace'
      );
    }
    return { activeSpace: dataSpaces[0], dataSpaces, verified: querySupported, ambiguous: true };
  }
  const fallback = dataSpaces[0] ?? 'default';
  return {
    activeSpace: fallback,
    dataSpaces: dataSpaces.length > 0 ? dataSpaces : [fallback],
    verified: querySupported,
    ambiguous: false,
  };
}

/**
 * Executes a Data 360 SQL query bound explicitly to `dataSpace` (used when non-default Data Space is requested).
 */
async function queryDataSpaceSql(
  conn: MonitorConnection,
  dataSpace: string,
  sql: string,
  budget?: ScanBudget
): Promise<AnyRecord[]> {
  if (!consumeRequest(budget)) return [];
  const apiVersion = conn.getApiVersion();
  const res = await conn.request<{
    data?: unknown[][];
    metadata?: Array<{ name?: string } | string>;
  }>({
    method: 'POST',
    url: `/services/data/v${apiVersion}/ssot/query-sql?dataspace=${encodeURIComponent(dataSpace)}`,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sql }),
  });
  const cols = (res?.metadata ?? []).map((m) => (typeof m === 'string' ? m : String(m?.name ?? '')));
  return (res?.data ?? []).map((row) => {
    const rec: AnyRecord = {};
    if (Array.isArray(row)) {
      for (let i = 0; i < cols.length; i++) {
        if (cols[i]) rec[cols[i]] = row[i];
      }
    }
    return rec;
  });
}

async function queryStdmTable(
  conn: MonitorConnection,
  dataSpace: string,
  soql: string,
  options: { maxRows?: number; maxPages?: number; budget?: ScanBudget }
): Promise<BoundedQueryResult<AnyRecord>> {
  if (dataSpace.toLowerCase() === 'default') {
    return queryBounded(conn, soql, options);
  }
  // Bind non-default Data Space strictly via Data 360 query-sql?dataspace=<space>
  const limitClause = options.maxRows ? ` LIMIT ${options.maxRows}` : '';
  const sql = /\bLIMIT\s+\d+\b/i.test(soql) ? soql : `${soql}${limitClause}`;
  const records = await queryDataSpaceSql(conn, dataSpace, sql, options.budget);
  return {
    records,
    pagesRead: 1,
    truncated: Boolean(options.maxRows && records.length >= options.maxRows),
  };
}

/**
 * `shield_hourly_or_full`: Hourly files were observed. `daily_only`: the org can hold Hourly files but only Daily
 * ones were observed. `standard_free_daily`: the org has no `Interval` field, so files are daily.
 * `none_observed`: `EventLogFile` is readable but returned no files.
 */
export type EventLogTier =
  | 'shield_hourly_or_full'
  | 'daily_only'
  | 'standard_free_daily'
  | 'none_observed'
  | 'unavailable';

export interface DiscoveryReport {
  orgScope: string;
  apiVersion: string;
  dataSpaces: string[];
  activeDataSpace: string;
  /** Data Spaces where `ssot__AiAgentSession__dlm` was accessible (populated when probing multi-space orgs). */
  tracesDataSpaces?: string[];
  eventLogTier: EventLogTier;
  /** File intervals actually observed. Empty when no files were returned or the org has no `Interval` field. */
  eventLogIntervals: Array<'Hourly' | 'Daily'>;
  capabilities: SourceCapability[];
  unlockedRules: string[];
  unavailableRules: Array<{ ruleId: string; reason: string }>;
  /** Plain-English permission and Data Space setup guidance for any unavailable sources. */
  permissionHints: string[];
}

/**
 * Fix 05, 07, 09, 13: Probes required fields & dependencies per capability, separates
 * schema availability from observed rows, never credits evidence when an object is empty
 * or denied, and emits only allowlisted safe error codes.
 */
export async function discoverOrgMonitorCapabilities(
  conn: MonitorConnection,
  rawOrgIdentity: string,
  options: { dataSpace?: string; pseudonymizer?: Pseudonymizer } = {}
): Promise<DiscoveryReport> {
  const apiVersion = conn.getApiVersion();
  const budget = createScanBudget({ maxRequests: 40 });
  const capabilities: SourceCapability[] = [];
  const permissionHints: string[] = [];

  const resolved = await resolveVerifiedDataSpace(conn, options.dataSpace, budget, {
    allowImplicitMultiSpace: true,
  });
  let activeSpace = resolved.activeSpace;
  const dataSpaces = resolved.dataSpaces;
  const tracesDataSpaces: string[] = [];

  // When an org has multiple custom Data Spaces and no 'default', probe each (capped at 10)
  // to locate where Agentforce Session Tracing DMOs are mapped.
  if (resolved.ambiguous && !options.dataSpace) {
    for (const space of dataSpaces.slice(0, 10)) {
      try {
        await queryStdmTable(
          conn,
          space,
          'SELECT ssot__Id__c FROM ssot__AiAgentSession__dlm LIMIT 1',
          { maxRows: 1, maxPages: 1, budget }
        );
        tracesDataSpaces.push(space);
      } catch {
        // Space does not expose STDM to this user; try next space.
      }
    }
    if (tracesDataSpaces.length > 0) {
      activeSpace = tracesDataSpaces[0];
    }
  }

  const orgScope = options.pseudonymizer
    ? options.pseudonymizer.pseudonymize('org', activeSpace, 'org', rawOrgIdentity)
    : `org_${sha256Hex(rawOrgIdentity).slice(0, 12)}`;

  // 1. Probe all 5 required STDM objects individually with required payload/attribution columns
  const traceObservedEvidence = new Set<EvidenceClass>();
  const traceSchemaAvailable = new Set<string>();
  const traceErrors: string[] = [];
  let interactionsAccessible = false;
  let anyStdmRows = false;

  const stepTypeOf = (r: AnyRecord): string =>
    (normalizeSentinel(r.ssot__AiAgentInteractionStepType__c) ?? '').toUpperCase();

  const stdmChecks: Array<{
    name: string;
    soql: string;
    /** Evidence credited for the rows returned; returns nothing when no row proves it. */
    evidence: (rows: AnyRecord[]) => EvidenceClass[];
    maxRows?: number;
  }> = [
    {
      name: 'session',
      soql: 'SELECT ssot__Id__c, ssot__StartTimestamp__c FROM ssot__AiAgentSession__dlm LIMIT 1',
      evidence: () => ['session_metadata'],
    },
    {
      name: 'participant',
      soql: 'SELECT ssot__AiAgentSessionId__c, ssot__AiAgentApiName__c FROM ssot__AiAgentSessionParticipant__dlm LIMIT 1',
      evidence: () => ['agent_attribution'],
    },
    {
      name: 'interaction',
      soql: 'SELECT ssot__Id__c, ssot__AiAgentSessionId__c FROM ssot__AiAgentInteraction__dlm LIMIT 1',
      evidence: () => [],
    },
    {
      name: 'message',
      soql: 'SELECT ssot__Id__c, ssot__ContentText__c FROM ssot__AiAgentInteractionMessage__dlm LIMIT 1',
      evidence: () => ['messages'],
    },
    // Each kind of step evidence needs its own probe: one arbitrary step row proves only its own type.
    {
      name: 'step',
      soql: `SELECT ssot__Id__c, ssot__AiAgentInteractionStepType__c, ssot__OutputValueText__c FROM ssot__AiAgentInteractionStep__dlm WHERE ssot__AiAgentInteractionStepType__c IN ('ACTION_STEP', 'PLATFORM_ACTION_STEP') LIMIT ${ACTION_PROBE_ROWS}`,
      maxRows: ACTION_PROBE_ROWS,
      evidence: (rows) => {
        const actions = rows.filter((r) => ['ACTION_STEP', 'PLATFORM_ACTION_STEP'].includes(stepTypeOf(r)));
        if (actions.length === 0) return [];
        return actions.some((r) => tryParseJsonTransient(r.ssot__OutputValueText__c) !== undefined)
          ? ['action_steps', 'action_payloads']
          : ['action_steps'];
      },
    },
    ...(
      [
        ['LLM_STEP', 'llm_steps'],
        ['TRUST_GUARDRAILS_STEP', 'guardrails'],
        ['VARIABLE_UPDATE_STEP', 'variable_updates'],
      ] as const
    ).map(([stepType, evidenceClass]) => ({
      name: 'step',
      soql: `SELECT ssot__Id__c, ssot__AiAgentInteractionStepType__c FROM ssot__AiAgentInteractionStep__dlm WHERE ssot__AiAgentInteractionStepType__c = '${stepType}' LIMIT 1`,
      evidence: (rows: AnyRecord[]): EvidenceClass[] =>
        rows.some((r) => stepTypeOf(r) === stepType) ? [evidenceClass] : [],
    })),
  ];

  for (const chk of stdmChecks) {
    try {
      const r = await queryStdmTable(conn, activeSpace, chk.soql, {
        maxRows: chk.maxRows ?? 1,
        maxPages: 1,
        budget,
      });
      traceSchemaAvailable.add(chk.name);
      if (chk.name === 'interaction') interactionsAccessible = true;
      if (r.records.length > 0) {
        anyStdmRows = true;
        for (const ev of chk.evidence(r.records)) traceObservedEvidence.add(ev);
      }
    } catch (err) {
      const safe = classifySafeMonitorError(err);
      const reason = `${chk.name}:${safe.code}`;
      if (!traceErrors.includes(reason)) traceErrors.push(reason);
    }
  }

  let traceStatus: SourceCapability['status'];
  if (traceSchemaAvailable.size === 0) {
    const firstCode = traceErrors[0]?.split(':')[1];
    traceStatus =
      firstCode === 'UNSUPPORTED_OBJECT'
        ? 'unsupported'
        : firstCode === 'AUTH_DENIED' || firstCode === 'INSUFFICIENT_ACCESS'
          ? 'inaccessible'
          : 'error';
  } else if (!interactionsAccessible || traceErrors.length > 0) {
    traceStatus = anyStdmRows ? 'available' : 'no_rows';
  } else {
    traceStatus = anyStdmRows ? 'available' : 'no_rows';
  }

  capabilities.push({
    source: 'traces',
    format: activeSpace.toLowerCase() === 'default' ? 'stdm_soql' : 'stdm_query_sql',
    schemaVersion: `api-v${apiVersion}`,
    dataSpace: activeSpace,
    availableEvidence: [...traceObservedEvidence],
    status: traceStatus,
    ...(traceErrors.length > 0
      ? { reasonCode: traceErrors.join('; ') }
      : !anyStdmRows && traceSchemaAvailable.size > 0
        ? { reasonCode: 'NO_ROWS_OBSERVED' }
        : {}),
  });

  // 2. Probe EventLogFile using shared verified eventRegistry (Fix 09 & 13)
  let eventLogTier: EventLogTier = 'unavailable';
  let eventLogHasInterval = false;
  const eventLogIntervals: DiscoveryReport['eventLogIntervals'] = [];
  const eventObservedEvidence = new Set<EvidenceClass>();
  const eventTypes: string[] = [];
  let eventStatus: SourceCapability['status'] = 'unavailable';
  let eventReason: string | undefined;
  let earliestEvent: string | undefined;
  let latestEvent: string | undefined;

  try {
    const desc = await conn.sobject('EventLogFile').describe();
    const fieldSet = new Set(desc.fields.map((f) => f.name));
    eventLogHasInterval = fieldSet.has('Interval');

    // Salesforce EventLogFile omits Hourly rows unless Interval = 'Hourly' is queried explicitly.
    const aggQueries: Array<{ interval?: 'Hourly' | 'Daily'; soql: string }> = eventLogHasInterval
      ? [
          {
            interval: 'Hourly',
            soql: "SELECT EventType, MIN(LogDate) earliest, MAX(LogDate) latest FROM EventLogFile WHERE Interval = 'Hourly' GROUP BY EventType ORDER BY EventType",
          },
          {
            interval: 'Daily',
            soql: "SELECT EventType, MIN(LogDate) earliest, MAX(LogDate) latest FROM EventLogFile WHERE Interval = 'Daily' GROUP BY EventType ORDER BY EventType",
          },
        ]
      : [
          { soql: 'SELECT EventType, MIN(LogDate) earliest, MAX(LogDate) latest FROM EventLogFile GROUP BY EventType ORDER BY EventType' },
        ];

    const seenEventTypes = new Set<string>();
    for (const { interval, soql } of aggQueries) {
      const agg = await queryBounded(conn, soql, { maxRows: 100, maxPages: 2, budget });
      for (const r of agg.records) {
        const et = normalizeSentinel(r.EventType);
        if (!et) continue;
        seenEventTypes.add(et);
        if (interval && !eventLogIntervals.includes(interval)) eventLogIntervals.push(interval);
        const evClass = evidenceClassForEventLogType(et);
        if (evClass) eventObservedEvidence.add(evClass);
        const eIso = normalizeTimestamp(r.earliest).iso;
        const lIso = normalizeTimestamp(r.latest).iso;
        if (eIso && (!earliestEvent || eIso < earliestEvent)) earliestEvent = eIso;
        if (lIso && (!latestEvent || lIso > latestEvent)) latestEvent = lIso;
      }
    }
    eventTypes.push(...[...seenEventTypes].sort());
    eventStatus = eventTypes.length > 0 ? 'available' : 'no_rows';
    if (eventTypes.length === 0) eventLogTier = 'none_observed';
    else if (!eventLogHasInterval) eventLogTier = 'standard_free_daily';
    else eventLogTier = eventLogIntervals.includes('Hourly') ? 'shield_hourly_or_full' : 'daily_only';
  } catch (err) {
    const safe = classifySafeMonitorError(err);
    eventReason = safe.code;
    eventStatus =
      safe.code === 'UNSUPPORTED_OBJECT'
        ? 'unsupported'
        : safe.code === 'AUTH_DENIED' || safe.code === 'INSUFFICIENT_ACCESS'
          ? 'inaccessible'
          : 'error';
  }

  capabilities.push({
    source: 'events',
    format: 'event_log_file',
    schemaVersion: `api-v${apiVersion}`,
    supportedEventTypes: eventTypes,
    availableEvidence: [...eventObservedEvidence],
    ...(earliestEvent || latestEvent ? { accessibleRange: { start: earliestEvent, end: latestEvent } } : {}),
    status: eventStatus,
    ...(eventReason ? { reasonCode: eventReason } : {}),
  });

  // 3. Rule eligibility requires BOTH hydration dependency (interactionsAccessible) AND observed evidence
  const unlockedRules: string[] = [];
  const unavailableRules: Array<{ ruleId: string; reason: string }> = [];
  const checkRule = (ruleId: string, ok: boolean, reason: string): void => {
    if (ok) unlockedRules.push(ruleId);
    else unavailableRules.push({ ruleId, reason });
  };

  const canHydrateTraces = interactionsAccessible && traceSchemaAvailable.has('session');
  checkRule(
    'RT-EXPOSURE-001',
    canHydrateTraces && traceObservedEvidence.has('action_payloads'),
    'Requires accessible session, interaction, and populated step payload tables'
  );
  checkRule(
    'RT-OWNER-001',
    canHydrateTraces && traceObservedEvidence.has('action_payloads'),
    'Requires accessible session, interaction, and populated step payload tables'
  );
  checkRule(
    'RT-INJ-001',
    canHydrateTraces && (traceObservedEvidence.has('messages') || traceObservedEvidence.has('guardrails')),
    'Requires accessible session, interaction, and populated message or guardrail tables'
  );
  checkRule(
    'RT-RETRY-001',
    canHydrateTraces && traceObservedEvidence.has('action_steps'),
    'Requires accessible session, interaction, and populated step tables'
  );
  checkRule(
    'RT-ABUSE-001',
    (canHydrateTraces && traceObservedEvidence.has('action_steps')) ||
      eventObservedEvidence.has('api_events'),
    'Requires populated action steps or verified API EventLogFile types'
  );
  const hasLoginEventType = eventTypes.some((et) => et.trim().toLowerCase() === 'login');
  checkRule(
    'RT-LOGIN-001',
    hasLoginEventType,
    'Requires observed Login EventLogFile metadata (Logout-only telemetry is insufficient)'
  );

  // 4. Plain-English permission and Data Space guidance
  if (resolved.ambiguous && !options.dataSpace) {
    if (tracesDataSpaces.length > 0) {
      permissionHints.push(
        `This org has no 'default' Data Space. Agentforce Session Tracing was found in: ${tracesDataSpaces.join(', ')}. Pass --dataspace ${activeSpace} when running 'sf agentsec monitor scan'.`
      );
    } else {
      permissionHints.push(
        `This org has no 'default' Data Space and none of the visible Data Spaces (${dataSpaces.join(', ')}) exposed Agentforce Session Tracing (ssot__AiAgent*__dlm) to this user. Confirm Agentforce Session Tracing is enabled in Data 360 and grant this user Data Space + DMO read access.`
      );
    }
  } else if (traceStatus === 'unsupported' || traceStatus === 'inaccessible' || traceStatus === 'error') {
    const otherSpaces = dataSpaces.filter((s) => s.toLowerCase() !== activeSpace.toLowerCase());
    permissionHints.push(
      `Agentforce Session Tracing (ssot__AiAgent*__dlm) was not accessible in Data Space '${activeSpace}'. Grant Data 360 Data Space & DMO read access (or confirm Session Tracing is enabled).` +
        (otherSpaces.length > 0 ? ` You can also check other Data Spaces with --dataspace <name> (${otherSpaces.join(', ')}).` : '')
    );
  }

  if (eventStatus === 'unsupported' || eventStatus === 'inaccessible') {
    permissionHints.push(
      `EventLogFile is unavailable (${eventReason ?? eventStatus}). Grant the 'View Event Log Files' permission (and verify Event Monitoring is enabled) to unlock org-level API & login monitoring.`
    );
  } else if (eventStatus === 'no_rows') {
    permissionHints.push(
      eventLogHasInterval
        ? 'EventLogFile is accessible but returned 0 Hourly or Daily rows. Confirm Event Monitoring log file generation is enabled in Setup -> Event Monitoring Settings.'
        : 'EventLogFile is accessible but returned 0 rows. Non-Shield orgs have a ~14–15h publication lag and 24–48h retention, or Event Monitoring log generation may be disabled.'
    );
  }

  return {
    orgScope,
    apiVersion,
    dataSpaces,
    activeDataSpace: activeSpace,
    ...(tracesDataSpaces.length > 0 ? { tracesDataSpaces } : {}),
    eventLogTier,
    eventLogIntervals,
    capabilities,
    unlockedRules,
    unavailableRules,
    permissionHints,
  };
}

interface PlannedEventFile {
  f: AnyRecord;
  et: string;
  category: EventLogCategory;
  rawFileId?: string;
  iv: string;
  seq: string;
  logUrl: string;
}

function countByType(types: string[]): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const t of types) counts[t] = (counts[t] ?? 0) + 1;
  return counts;
}

/** Coverage gap for files left unread at a limit: how many, of which types, and the period they span. */
function describeUnreadFiles(
  unread: PlannedEventFile[],
  limit: string,
  since: string | undefined,
  until: string
): string {
  const types = Object.entries(countByType(unread.map((p) => p.et)))
    .map(([type, count]) => `${type} ${count}`)
    .join(', ');
  let from = Infinity;
  let to = -Infinity;
  for (const { f, iv } of unread) {
    const start = Date.parse(normalizeTimestamp(f.LogDate).iso ?? '');
    if (Number.isNaN(start)) continue;
    from = Math.min(from, start);
    to = Math.max(to, start + (iv === 'hourly' ? 3_600_000 : 86_400_000));
  }
  if (since) from = Math.max(from, Date.parse(since));
  to = Math.min(to, Date.parse(until));
  const period =
    Number.isFinite(from) && from < to
      ? `, covering ${new Date(from).toISOString()} to ${new Date(to).toISOString()}`
      : '';
  return `${unread.length} EventLogFile file(s) not read (${types})${period}: scan stopped at ${limit}`;
}

/**
 * Size of a CSV that the client library has already decoded into records. Serializing the records as JSON would
 * repeat every column name on every row and roughly double the size.
 */
function decodedCsvBytes(rows: unknown[]): number {
  const lineBytes = (cells: unknown[]): number =>
    cells.reduce<number>((sum, c) => sum + Buffer.byteLength(String(c ?? ''), 'utf8') + 3, 0);
  const records = rows.filter((r): r is AnyRecord => Boolean(r) && typeof r === 'object');
  if (records.length === 0) return 0;
  return records.reduce((sum, r) => sum + lineBytes(Object.values(r)), lineBytes(Object.keys(records[0])));
}

export interface LiveReadResult {
  orgScope: string;
  dataSpace: string;
  observations: MonitorObservation[];
  turnInteractionsBySession: Map<string, Set<string>>;
  /** Sessions selected for inspection (used by shared coverage evaluator to catch header-only sessions). */
  selectedSessionRefs: Set<string>;
  capabilities: SourceCapability[];
  sourceCoverage: SourceCoverage[];
  incompleteReasons: string[];
  /** True when event evidence came only from Hourly files, which publish much sooner than Daily files. */
  eventsHourlyOnly?: boolean;
}

export interface LiveScanReaderOptions {
  rawOrgIdentity: string;
  dataSpace?: string;
  sinceBySource: Partial<Record<MonitorSourceKind, string>>;
  until: string;
  agent?: string;
  sources: Set<MonitorSourceKind>;
  maxSessions?: number;
  maxEventBytes?: number;
  maxRequests?: number;
  deadlineMs?: number;
  eventTypes?: string[];
}

/**
 * Fix 01, 03, 05, 06, 07, 08, 09, 14: Reads bounded historical Agentforce sessions and/or
 * EventLogFile CSVs with verified DataSpace binding, active-interaction discovery, pre-cap
 * agent filtering, per-day Hourly/Daily EventLogFile planning, and shared ScanBudget.
 */
export async function readLiveTelemetry(
  conn: MonitorConnection,
  pseudonymizer: Pseudonymizer,
  options: LiveScanReaderOptions
): Promise<LiveReadResult> {
  const maxSessions = options.maxSessions ?? DEFAULT_MAX_SESSIONS;
  const maxEventBytes = options.maxEventBytes ?? DEFAULT_MAX_EVENT_BYTES;
  const budget = createScanBudget({
    maxRequests: options.maxRequests ?? DEFAULT_MAX_REQUESTS,
    maxBytes: maxEventBytes,
    deadlineMs: options.deadlineMs ?? DEFAULT_DEADLINE_MS,
  });

  const { activeSpace: dataSpace } = await resolveVerifiedDataSpace(conn, options.dataSpace, budget);
  // Fix 05 & 07: Pseudonymous org scope for all persisted outputs
  const orgScope = pseudonymizer.pseudonymize('org', dataSpace, 'org', options.rawOrgIdentity);

  const observations: MonitorObservation[] = [];
  const turnInteractionsBySession = new Map<string, Set<string>>();
  const selectedSessionRefs = new Set<string>();
  const capabilities: SourceCapability[] = [];
  const sourceCoverage: SourceCoverage[] = [];
  const incompleteReasons: string[] = [];
  let hourlyFilesRead = 0;
  const seenSourceIds = new Set<string>();

  const pushObs = (obs: MonitorObservation, cov: SourceCoverage): void => {
    if (seenSourceIds.has(obs.sourceId)) {
      cov.duplicateRows += 1;
      return;
    }
    seenSourceIds.add(obs.sourceId);
    observations.push(obs);
  };

  // --------------------------------------------------------------------------
  // 1. Live STDM Session Tracing (active interactions + session starts + pre-cap agent filter)
  // --------------------------------------------------------------------------
  if (options.sources.has('traces')) {
    const cov: SourceCoverage = {
      source: 'traces',
      filesRead: 0,
      rowsRead: 0,
      rowsSkipped: 0,
      malformedRows: 0,
      duplicateRows: 0,
      truncated: false,
      errors: [],
    };
    const traceEvidence = new Set<EvidenceClass>();
    const traceSince = options.sinceBySource.traces;
    const until = options.until;

    try {
      const candidateSessionIds = new Set<string>();
      const sessionMeta = new Map<
        string,
        { sessionRef: string; channelType?: string; agentName?: string; agentVersion?: string }
      >();

      // Fix 06: Discover sessions with in-window interaction activity (catches midnight-spanning & open sessions!)
      const intWhereParts: string[] = [];
      if (traceSince) intWhereParts.push(`ssot__StartTimestamp__c >= ${traceSince}`);
      intWhereParts.push(`ssot__StartTimestamp__c < ${until}`);
      try {
        const activeIntRes = await queryStdmTable(
          conn,
          dataSpace,
          `SELECT ssot__AiAgentSessionId__c FROM ssot__AiAgentInteraction__dlm WHERE ${intWhereParts.join(' AND ')} ORDER BY ssot__StartTimestamp__c DESC`,
          { maxRows: maxSessions * 5, maxPages: DEFAULT_MAX_SOQL_PAGES, budget }
        );
        cov.rowsRead += activeIntRes.records.length;
        if (activeIntRes.truncated) {
          cov.truncated = true;
          incompleteReasons.push('Active interaction discovery query hit row/page/budget cap');
        }
        for (const r of activeIntRes.records) {
          const sid = normalizeSentinel(r.ssot__AiAgentSessionId__c);
          if (sid) candidateSessionIds.add(sid);
        }
      } catch (err) {
        const safe = classifySafeMonitorError(err);
        cov.errors.push(`interaction_discovery:${safe.code}`);
        if (safe.fatalAuth) throw err;
      }

      // Also include sessions started inside [since, until) (catches header-only sessions)
      const sessWhereParts: string[] = [];
      if (traceSince) sessWhereParts.push(`ssot__StartTimestamp__c >= ${traceSince}`);
      sessWhereParts.push(`ssot__StartTimestamp__c < ${until}`);
      const sessRes = await queryStdmTable(
        conn,
        dataSpace,
        `SELECT ssot__Id__c, ssot__StartTimestamp__c, ssot__EndTimestamp__c, ssot__AiAgentChannelType__c FROM ssot__AiAgentSession__dlm WHERE ${sessWhereParts.join(' AND ')} ORDER BY ssot__StartTimestamp__c DESC`,
        { maxRows: maxSessions * 2, maxPages: DEFAULT_MAX_SOQL_PAGES, budget }
      );
      cov.rowsRead += sessRes.records.length;
      if (sessRes.truncated) {
        cov.truncated = true;
        incompleteReasons.push('Session header discovery query hit row/page/budget cap');
      }
      for (const r of sessRes.records) {
        const rawId = normalizeSentinel(r.ssot__Id__c);
        if (!rawId) continue;
        traceEvidence.add('session_metadata');
        candidateSessionIds.add(rawId);
        sessionMeta.set(rawId, {
          sessionRef: pseudonymizer.pseudonymize(orgScope, dataSpace, 'sess', rawId),
          channelType: normalizeSentinel(r.ssot__AiAgentChannelType__c),
        });
      }

      // Fix 06: Apply verified --agent filter BEFORE enforcing --max-sessions cap!
      let filteredIds = [...candidateSessionIds];
      if (options.agent && filteredIds.length > 0) {
        const matchedAgentSessions = new Set<string>();
        for (const batch of chunkArray(filteredIds, 40)) {
          try {
            const pRes = await queryStdmTable(
              conn,
              dataSpace,
              `SELECT ssot__AiAgentSessionId__c, ssot__AiAgentApiName__c, ssot__AiAgentVersionApiName__c FROM ssot__AiAgentSessionParticipant__dlm WHERE ssot__AiAgentSessionId__c IN ${soqlInList(batch)} AND ssot__AiAgentApiName__c = '${escapeSoqlLiteral(options.agent)}'`,
              { maxRows: 2_000, maxPages: 5, budget }
            );
            cov.rowsRead += pRes.records.length;
            if (pRes.truncated) {
              cov.truncated = true;
              incompleteReasons.push('Agent participant pre-filter query hit row/page/budget cap');
            }
            for (const r of pRes.records) {
              const sid = normalizeSentinel(r.ssot__AiAgentSessionId__c);
              const aname = normalizeSentinel(r.ssot__AiAgentApiName__c);
              const aver = normalizeSentinel(r.ssot__AiAgentVersionApiName__c);
              if (sid) {
                matchedAgentSessions.add(sid);
                const meta = sessionMeta.get(sid) ?? {
                  sessionRef: pseudonymizer.pseudonymize(orgScope, dataSpace, 'sess', sid),
                };
                if (aname) meta.agentName = aname;
                if (aver) meta.agentVersion = aver;
                sessionMeta.set(sid, meta);
              }
            }
          } catch (err) {
            const safe = classifySafeMonitorError(err);
            cov.errors.push(`agent_prefilter:${safe.code}`);
            incompleteReasons.push(
              `Cannot verify --agent attribution (${safe.code}); results are incomplete`
            );
            if (safe.fatalAuth) throw err;
          }
        }
        filteredIds = filteredIds.filter((id) => matchedAgentSessions.has(id));
      }

      // Enforce --max-sessions cap AFTER agent filtering
      if (filteredIds.length > maxSessions) {
        cov.truncated = true;
        incompleteReasons.push(
          `Session trace scan reached --max-sessions cap (${maxSessions}); narrow --since/--until or increase --max-sessions`
        );
        filteredIds = filteredIds.slice(0, maxSessions);
      }

      for (const sid of filteredIds) {
        const meta = sessionMeta.get(sid) ?? {
          sessionRef: pseudonymizer.pseudonymize(orgScope, dataSpace, 'sess', sid),
        };
        sessionMeta.set(sid, meta);
        selectedSessionRefs.add(meta.sessionRef);
      }

      if (filteredIds.length > 0) {
        await hydrateStdmChildren(
          conn,
          pseudonymizer,
          orgScope,
          dataSpace,
          filteredIds,
          sessionMeta,
          turnInteractionsBySession,
          traceEvidence,
          cov,
          incompleteReasons,
          (obs) => pushObs(obs, cov),
          { since: traceSince, until, budget }
        );
      }

      capabilities.push({
        source: 'traces',
        format: dataSpace.toLowerCase() === 'default' ? 'stdm_soql' : 'stdm_query_sql',
        schemaVersion: `api-v${conn.getApiVersion()}`,
        dataSpace,
        availableEvidence: [...traceEvidence],
        status: filteredIds.length > 0 ? 'available' : 'no_rows',
      });
    } catch (err) {
      const safe = classifySafeMonitorError(err);
      cov.errors.push(`traces:${safe.code}`);
      incompleteReasons.push(`Agentforce Session Tracing error (${safe.code}): ${safe.guidance}`);
      capabilities.push({
        source: 'traces',
        format: 'stdm_soql',
        schemaVersion: `api-v${conn.getApiVersion()}`,
        dataSpace,
        availableEvidence: [],
        status:
          safe.code === 'UNSUPPORTED_OBJECT'
            ? 'unsupported'
            : safe.code === 'AUTH_DENIED' || safe.code === 'INSUFFICIENT_ACCESS'
              ? 'inaccessible'
              : 'error',
        reasonCode: safe.code,
      });
    }
    sourceCoverage.push(cov);
  }

  // --------------------------------------------------------------------------
  // 2. Live EventLogFile CSV reader (per-day Hourly/Daily planning, verified registry, actual byte cap)
  // --------------------------------------------------------------------------
  if (options.sources.has('events')) {
    const cov: SourceCoverage = {
      source: 'events',
      filesRead: 0,
      rowsRead: 0,
      rowsSkipped: 0,
      malformedRows: 0,
      duplicateRows: 0,
      truncated: false,
      errors: [],
    };
    const eventEvidence = new Set<EvidenceClass>();
    const observedTypes = new Set<string>();
    const eventSince = options.sinceBySource.events;
    const until = options.until;

    try {
      const desc = await conn.sobject('EventLogFile').describe();
      const fieldSet = new Set(desc.fields.map((f) => f.name));
      const hasInterval = fieldSet.has('Interval');
      const hasSequence = fieldSet.has('Sequence');

      const selectCols = [
        'Id',
        'EventType',
        'LogDate',
        'LogFileLength',
        'LogFile',
        ...(hasInterval ? ['Interval'] : []),
        ...(hasSequence ? ['Sequence'] : []),
      ];
      const targetTypes = options.eventTypes ?? [...MONITORED_EVENT_LOG_TYPES];
      // LogDate is the start of the period a file covers, so look back by one period to reach `since`.
      const whereFor = (periodMs: number): string =>
        [
          `EventType IN ${soqlInList(targetTypes)}`,
          ...(eventSince
            ? [`LogDate >= ${new Date(Date.parse(eventSince) - periodMs).toISOString()}`]
            : []),
          `LogDate <= ${until}`,
        ].join(' AND ');
      const dailyWhere = whereFor(86_400_000);

      const orderCols = hasSequence ? 'LogDate DESC, Sequence ASC' : 'LogDate DESC';
      // Salesforce EventLogFile defaults unfiltered queries to Daily-only; query Hourly & Daily separately when Interval exists.
      const intervalQueries = hasInterval
        ? [
            `SELECT ${selectCols.join(', ')} FROM EventLogFile WHERE ${whereFor(3_600_000)} AND Interval = 'Hourly' ORDER BY ${orderCols}`,
            `SELECT ${selectCols.join(', ')} FROM EventLogFile WHERE ${dailyWhere} AND Interval = 'Daily' ORDER BY ${orderCols}`,
          ]
        : [
            `SELECT ${selectCols.join(', ')} FROM EventLogFile WHERE ${dailyWhere} ORDER BY ${orderCols}`,
          ];

      const mergedFileRecords: AnyRecord[] = [];
      let anyMetaTruncated = false;
      for (const q of intervalQueries) {
        const fileRes = await queryBounded(conn, q, {
          maxRows: DEFAULT_MAX_EVENT_FILES,
          maxPages: 10,
          budget,
        });
        if (fileRes.truncated) anyMetaTruncated = true;
        mergedFileRecords.push(...fileRes.records);
      }
      if (anyMetaTruncated) {
        cov.truncated = true;
        incompleteReasons.push(
          `EventLogFile metadata query hit file/page/budget cap (${DEFAULT_MAX_EVENT_FILES} files per interval)`
        );
      }

      // Fix 08: Group files by (EventType, UTC day YYYY-MM-DD) so Hourly on day B NEVER suppresses Daily on day A!
      const hourlyDaysByType = new Set<string>();
      if (hasInterval) {
        for (const f of mergedFileRecords) {
          const et = normalizeSentinel(f.EventType) ?? '';
          const iv = normalizeSentinel(f.Interval)?.toLowerCase() ?? '';
          const day = normalizeTimestamp(f.LogDate).iso?.slice(0, 10) ?? '';
          if (et && day && iv === 'hourly') {
            hourlyDaysByType.add(`${et.toLowerCase()}|${day}`);
          }
        }
      }

      const apiVer = conn.getApiVersion();
      const seenFileKeys = new Set<string>();
      const plan: PlannedEventFile[] = [];

      for (const f of mergedFileRecords) {
        const et = normalizeSentinel(f.EventType) ?? '';
        if (!et) continue;
        const category = classifyEventLogType(et);
        // Fix 09: Never ingest non-API execution types into api_events!
        if (category === 'execution' || category === 'unsupported') {
          cov.rowsSkipped += 1;
          continue;
        }
        const rawFileId = normalizeSentinel(f.Id);
        const day = normalizeTimestamp(f.LogDate).iso?.slice(0, 10) ?? '';
        const iv = hasInterval ? (normalizeSentinel(f.Interval)?.toLowerCase() ?? '') : '';
        const seq = hasSequence ? String(f.Sequence ?? '0') : '0';

        // Deduplicate duplicate metadata entries by (Id, Sequence)
        const metaKey = `${rawFileId ?? ''}|${seq}`;
        if (rawFileId && seenFileKeys.has(metaKey)) continue;
        if (rawFileId) seenFileKeys.add(metaKey);

        if (iv === 'daily' && day && hourlyDaysByType.has(`${et.toLowerCase()}|${day}`)) {
          continue;
        }

        // Fix 08: Validate exact expected EventLogFile download route
        const logUrl = normalizeSentinel(f.LogFile);
        const expectedRouteRe = rawFileId
          ? new RegExp(`^/services/data/v\\d+\\.\\d+/sobjects/EventLogFile/${rawFileId.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/LogFile$`)
          : /^\/services\/data\/v\d+\.\d+\/sobjects\/EventLogFile\/[A-Za-z0-9]+\/LogFile$/;
        if (!logUrl || !expectedRouteRe.test(logUrl)) {
          cov.errors.push(`invalid_eventlog_route:${et}`);
          incompleteReasons.push(`Skipped EventLogFile '${et}' due to unexpected download route`);
          continue;
        }

        plan.push({ f, et, category, rawFileId, iv, seq, logUrl });
      }

      // Login logs are small, so read them first: large API logs must not use up the budget they share.
      plan.sort((x, y) => Number(y.category === 'login') - Number(x.category === 'login'));

      const stopReading = (firstUnread: number, limit: string): void => {
        cov.truncated = true;
        cov.unreadEventFiles = countByType(plan.slice(firstUnread).map((p) => p.et));
        incompleteReasons.push(describeUnreadFiles(plan.slice(firstUnread), limit, eventSince, until));
      };

      for (const [index, { f, et, category, rawFileId, iv, seq, logUrl }] of plan.entries()) {
        // Pre-check declared length before downloading
        const declaredLen = Number(f.LogFileLength ?? 0);
        if (declaredLen > 0 && budget.bytesUsed + declaredLen > budget.maxBytes) {
          stopReading(index, `${budget.maxBytes}-byte download limit`);
          break;
        }
        if (!consumeRequest(budget)) {
          stopReading(index, budget.exceededReason ?? 'request or time limit');
          break;
        }

        const csvBody = await conn.request<unknown>({ method: 'GET', url: logUrl });

        // Fix 14: Measure ACTUAL received bytes (whether string or jsforce-decoded array) before processing!
        const actualBytes =
          typeof csvBody === 'string'
            ? Buffer.byteLength(csvBody, 'utf8')
            : Array.isArray(csvBody)
              ? decodedCsvBytes(csvBody)
              : 0;
        if (budget.bytesUsed + actualBytes > budget.maxBytes) {
          stopReading(index, `${budget.maxBytes}-byte download limit`);
          break;
        }
        budget.bytesUsed += actualBytes;
        cov.filesRead += 1;
        if (iv === 'hourly') hourlyFilesRead += 1;
        observedTypes.add(et);

        let headers: string[] = [];
        let parsedRows: Array<{ rowIndex: number; get: (name: string) => string | undefined }> = [];
        if (Array.isArray(csvBody)) {
          if (csvBody.length > 0 && csvBody[0] && typeof csvBody[0] === 'object') {
            headers = Object.keys(csvBody[0] as Record<string, unknown>);
          }
          parsedRows = csvBody.map((rawRow, idx) => {
            const upperMap = new Map<string, unknown>();
            if (rawRow && typeof rawRow === 'object') {
              for (const [k, v] of Object.entries(rawRow as Record<string, unknown>)) {
                upperMap.set(k.toUpperCase(), v);
              }
            }
            return {
              rowIndex: idx + 1,
              get: (name: string) => normalizeSentinel(upperMap.get(name.toUpperCase())),
            };
          });
        } else {
          const csvText = typeof csvBody === 'string' ? csvBody : String(csvBody ?? '');
          const parsedCsv = parseRfc4180Csv(csvText);
          headers = parsedCsv.headers;
          const headerIndex = new Map<string, number>();
          headers.forEach((h, idx) => headerIndex.set(h.toUpperCase(), idx));
          for (let rIdx = 0; rIdx < parsedCsv.rows.length; rIdx++) {
            const cols = parsedCsv.rows[rIdx];
            if (cols.length !== headers.length) {
              cov.malformedRows += 1;
              continue;
            }
            parsedRows.push({
              rowIndex: rIdx + 1,
              get: (name: string) => {
                const idx = headerIndex.get(name.toUpperCase());
                return idx !== undefined ? normalizeSentinel(cols[idx]) : undefined;
              },
            });
          }
        }

        // Fix 09: Validate required headers
        if (headers.length > 0) {
          const missingHeaders = validateEventLogHeaders(headers, category, et);
          if (missingHeaders.length > 0) {
            cov.errors.push(`invalid_headers:${et}:${missingHeaders.join(',')}`);
            incompleteReasons.push(
              `EventLogFile '${et}' missing required header(s): ${missingHeaders.join(', ')}`
            );
          }
        }

        // Fix 07: Pseudonymize fileId so raw EventLogFile IDs never leak into evidence.ndjson!
        const fileRef = pseudonymizeSourceRef(
          pseudonymizer,
          orgScope,
          dataSpace,
          'elffile',
          `${rawFileId ?? apiVer}:${seq}`
        );

        for (const { rowIndex, get } of parsedRows) {
          cov.rowsRead += 1;
          const ts = normalizeTimestamp(get('TIMESTAMP_DERIVED') ?? get('TIMESTAMP'));
          if (!ts.iso) {
            cov.malformedRows += 1;
            continue;
          }
          const rawUser = get('USER_ID_DERIVED') ?? get('USER_ID') ?? get('USER_NAME');
          const actorRef = rawUser
            ? pseudonymizer.pseudonymize(orgScope, dataSpace, 'actor', canonicalizeActorIdentifier(rawUser))
            : undefined;
          const rawReq = get('REQUEST_ID');
          const requestRef = rawReq
            ? pseudonymizer.pseudonymize(orgScope, dataSpace, 'req', rawReq)
            : undefined;
          const sourceId = `${fileRef}:row:${rowIndex}`;

          if (category === 'login') {
            eventEvidence.add('login_events');
            const classified = classifyLoginStatus(
              get('LOGIN_STATUS') ?? get('REQUEST_STATUS'),
              et
            );
            const obs: LoginEventObservation = {
              kind: 'login_event',
              sourceId,
              sourceKind: 'events',
              eventTime: ts.iso,
              timePrecision: ts.precision,
              provenance: `EventLogFile:${et}`,
              orgScope,
              dataSpace,
              actorRef,
              requestRef,
              eventType: et,
              status: classified.normalizedStatus,
              outcome: classified.outcome,
              isChallenge: classified.outcome === 'challenge',
              isFailure: classified.outcome === 'failure',
              rowIndex,
              fileId: fileRef,
            };
            pushObs(obs, cov);
          } else {
            eventEvidence.add('api_events');
            const statusNum = get('STATUS_CODE') ? Number(get('STATUS_CODE')) : undefined;
            const obs: ApiEventObservation = {
              kind: 'api_event',
              sourceId,
              sourceKind: 'events',
              eventTime: ts.iso,
              timePrecision: ts.precision,
              provenance: `EventLogFile:${et}`,
              orgScope,
              dataSpace,
              actorRef,
              requestRef,
              eventType: et,
              httpMethod: get('HTTP_METHOD'),
              apiFamily: get('API_FAMILY'),
              entityName: get('ENTITY_NAME'),
              statusCode: Number.isFinite(statusNum) ? statusNum : undefined,
              rowIndex,
              fileId: fileRef,
            };
            pushObs(obs, cov);
          }
        }
      }

      if (cov.filesRead === 0) {
        incompleteReasons.push(
          `EventLogFile returned 0 matching log files for the requested window (${targetTypes.join(', ')})`
        );
      }

      capabilities.push({
        source: 'events',
        format: 'event_log_file',
        schemaVersion: `api-v${conn.getApiVersion()}`,
        supportedEventTypes: [...observedTypes].sort(),
        availableEvidence: [...eventEvidence],
        status: cov.filesRead > 0 ? 'available' : 'no_rows',
      });
    } catch (err) {
      const safe = classifySafeMonitorError(err);
      cov.errors.push(`events:${safe.code}`);
      incompleteReasons.push(`Salesforce EventLogFile error (${safe.code}): ${safe.guidance}`);
      capabilities.push({
        source: 'events',
        format: 'event_log_file',
        schemaVersion: `api-v${conn.getApiVersion()}`,
        availableEvidence: [],
        status:
          safe.code === 'UNSUPPORTED_OBJECT'
            ? 'unsupported'
            : safe.code === 'AUTH_DENIED' || safe.code === 'INSUFFICIENT_ACCESS'
              ? 'inaccessible'
              : 'error',
        reasonCode: safe.code,
      });
    }
    cov.duplicateRows += dropDuplicateApiRows(observations);
    sourceCoverage.push(cov);
  }

  return {
    orgScope,
    dataSpace,
    observations,
    turnInteractionsBySession,
    selectedSessionRefs,
    capabilities,
    sourceCoverage,
    incompleteReasons,
    eventsHourlyOnly:
      hourlyFilesRead > 0 &&
      sourceCoverage.some((c) => c.source === 'events' && c.filesRead === hourlyFilesRead),
  };
}

/**
 * Hydrates participants, interactions, messages, and steps for a bounded list of STDM session IDs.
 * Propagates EVERY child truncation and failure into `cov` + `incompleteReasons` with safe error codes.
 */
async function hydrateStdmChildren(
  conn: MonitorConnection,
  pseudonymizer: Pseudonymizer,
  orgScope: string,
  dataSpace: string,
  sessionIds: string[],
  sessionMeta: Map<
    string,
    { sessionRef: string; channelType?: string; agentName?: string; agentVersion?: string }
  >,
  turnInteractionsBySession: Map<string, Set<string>>,
  traceEvidence: Set<EvidenceClass>,
  cov: SourceCoverage,
  incompleteReasons: string[],
  pushObs: (obs: MonitorObservation) => void,
  opts: { since?: string; until?: string; budget?: ScanBudget }
): Promise<void> {
  const interactionToSession = new Map<string, { rawSessionId: string; topicName?: string }>();
  const allInteractionIds: string[] = [];
  const sinceMs = opts.since ? Date.parse(opts.since) : undefined;
  const untilMs = opts.until ? Date.parse(opts.until) : undefined;

  for (const batch of chunkArray(sessionIds, 40)) {
    const inClause = soqlInList(batch);

    // Participants
    try {
      const pRes = await queryStdmTable(
        conn,
        dataSpace,
        `SELECT ssot__AiAgentSessionId__c, ssot__AiAgentSessionParticipantRole__c, ssot__AiAgentApiName__c, ssot__AiAgentVersionApiName__c FROM ssot__AiAgentSessionParticipant__dlm WHERE ssot__AiAgentSessionId__c IN ${inClause}`,
        { maxRows: 2_000, maxPages: 5, budget: opts.budget }
      );
      cov.rowsRead += pRes.records.length;
      if (pRes.truncated) {
        cov.truncated = true;
        incompleteReasons.push('Participant child query hit row/page/budget cap');
      }
      if (pRes.records.length > 0) traceEvidence.add('agent_attribution');
      for (const r of pRes.records) {
        const sid = normalizeSentinel(r.ssot__AiAgentSessionId__c);
        const role = normalizeSentinel(r.ssot__AiAgentSessionParticipantRole__c)?.toUpperCase();
        const agentName = normalizeSentinel(r.ssot__AiAgentApiName__c);
        const agentVersion = normalizeSentinel(r.ssot__AiAgentVersionApiName__c);
        if (sid && agentName && (!role || role === 'AGENT')) {
          const meta = sessionMeta.get(sid);
          if (meta) {
            meta.agentName = agentName;
            if (agentVersion) meta.agentVersion = agentVersion;
          }
        }
      }
    } catch (err) {
      const safe = classifySafeMonitorError(err);
      cov.errors.push(`participants:${safe.code}`);
      incompleteReasons.push(`Participant lookup failed (${safe.code}): ${safe.guidance}`);
      if (safe.fatalAuth) return;
    }

    // Interactions
    try {
      const iRes = await queryStdmTable(
        conn,
        dataSpace,
        `SELECT ssot__Id__c, ssot__AiAgentSessionId__c, ssot__AiAgentInteractionType__c, ssot__TopicApiName__c, ssot__StartTimestamp__c FROM ssot__AiAgentInteraction__dlm WHERE ssot__AiAgentSessionId__c IN ${inClause}`,
        { maxRows: 5_000, maxPages: 10, budget: opts.budget }
      );
      cov.rowsRead += iRes.records.length;
      if (iRes.truncated) {
        cov.truncated = true;
        incompleteReasons.push('Interaction child query hit row/page/budget cap');
      }
      for (const r of iRes.records) {
        const iid = normalizeSentinel(r.ssot__Id__c);
        const sid = normalizeSentinel(r.ssot__AiAgentSessionId__c);
        if (!iid || !sid) continue;
        const meta = sessionMeta.get(sid);
        if (!meta) continue;
        const itype = normalizeSentinel(r.ssot__AiAgentInteractionType__c)?.toUpperCase();
        const ts = normalizeTimestamp(r.ssot__StartTimestamp__c);
        interactionToSession.set(iid, {
          rawSessionId: sid,
          topicName: normalizeSentinel(r.ssot__TopicApiName__c),
        });
        allInteractionIds.push(iid);

        // Fix 06: Only track expected TURN interactions that fall inside the requested window!
        const intMs = ts.iso ? Date.parse(ts.iso) : undefined;
        const inRequestedWindow =
          intMs === undefined ||
          ((sinceMs === undefined || intMs >= sinceMs) && (untilMs === undefined || intMs < untilMs));

        if ((!itype || itype === 'TURN') && inRequestedWindow) {
          const set = turnInteractionsBySession.get(meta.sessionRef) ?? new Set<string>();
          set.add(pseudonymizer.pseudonymize(orgScope, dataSpace, 'int', iid));
          turnInteractionsBySession.set(meta.sessionRef, set);
        } else if (itype === 'SESSION_END') {
          const obs: SessionEndObservation = {
            kind: 'session_end',
            sourceId: pseudonymizeSourceRef(pseudonymizer, orgScope, dataSpace, 'stdm_intend', iid),
            sourceKind: 'traces',
            eventTime: ts.iso,
            timePrecision: ts.precision,
            provenance: 'STDM:AiAgentInteraction',
            orgScope,
            dataSpace,
            sessionRef: meta.sessionRef,
            agentName: meta.agentName,
            agentVersion: meta.agentVersion,
            channelType: meta.channelType,
            endType: 'SESSION_END',
          };
          pushObs(obs);
        }
      }
    } catch (err) {
      const safe = classifySafeMonitorError(err);
      cov.errors.push(`interactions:${safe.code}`);
      incompleteReasons.push(`Interaction lookup failed (${safe.code}): ${safe.guidance}`);
      if (safe.fatalAuth) return;
    }

    // Messages
    try {
      const mRes = await queryStdmTable(
        conn,
        dataSpace,
        `SELECT ssot__Id__c, ssot__AiAgentSessionId__c, ssot__AiAgentInteractionId__c, ssot__AiAgentInteractionMessageType__c, ssot__ContentText__c, ssot__MessageSentTimestamp__c, Modality__c FROM ssot__AiAgentInteractionMessage__dlm WHERE ssot__AiAgentSessionId__c IN ${inClause}`,
        { maxRows: 5_000, maxPages: 10, budget: opts.budget }
      );
      cov.rowsRead += mRes.records.length;
      if (mRes.truncated) {
        cov.truncated = true;
        incompleteReasons.push('Message child query hit row/page/budget cap');
      }
      if (mRes.records.length > 0) traceEvidence.add('messages');
      for (const r of mRes.records) {
        const mid = normalizeSentinel(r.ssot__Id__c);
        const sid = normalizeSentinel(r.ssot__AiAgentSessionId__c);
        const meta = sid ? sessionMeta.get(sid) : undefined;
        if (!mid || !meta) continue;
        const rawInt = normalizeSentinel(r.ssot__AiAgentInteractionId__c);
        const rawType = normalizeSentinel(r.ssot__AiAgentInteractionMessageType__c)?.toLowerCase();
        const direction: 'input' | 'output' | 'unknown' =
          rawType === 'input' ? 'input' : rawType === 'output' ? 'output' : 'unknown';
        const rawText = normalizeSentinel(r.ssot__ContentText__c);
        const ts = normalizeTimestamp(r.ssot__MessageSentTimestamp__c);
        const obs: MessageObservation = {
          kind: 'message',
          sourceId: pseudonymizeSourceRef(pseudonymizer, orgScope, dataSpace, 'stdm_msg', mid),
          sourceKind: 'traces',
          eventTime: ts.iso,
          timePrecision: ts.precision,
          provenance: 'STDM:AiAgentInteractionMessage',
          orgScope,
          dataSpace,
          sessionRef: meta.sessionRef,
          agentName: meta.agentName,
          agentVersion: meta.agentVersion,
          channelType: meta.channelType,
          direction,
          modality: normalizeSentinel(r.Modality__c),
          interactionRef: rawInt
            ? pseudonymizer.pseudonymize(orgScope, dataSpace, 'int', rawInt)
            : undefined,
          _transientText: rawText,
          textLength: rawText ? rawText.length : 0,
        };
        pushObs(obs);
      }
    } catch (err) {
      const safe = classifySafeMonitorError(err);
      cov.errors.push(`messages:${safe.code}`);
      incompleteReasons.push(`Message lookup failed (${safe.code}): ${safe.guidance}`);
      if (safe.fatalAuth) return;
    }
  }

  // Steps (batched by interaction ID)
  for (const intBatch of chunkArray(allInteractionIds, 40)) {
    try {
      const sRes = await queryStdmTable(
        conn,
        dataSpace,
        `SELECT ssot__Id__c, ssot__AiAgentInteractionId__c, ssot__AiAgentInteractionStepType__c, SubType__c, ssot__Name__c, TopicApiName__c, ssot__InputValueText__c, ssot__OutputValueText__c, ssot__ErrorMessageText__c, ssot__PreStepVariableText__c, ssot__PostStepVariableText__c, ssot__PrevStepId__c, ssot__GenAiGatewayRequestId__c, ssot__StartTimestamp__c FROM ssot__AiAgentInteractionStep__dlm WHERE ssot__AiAgentInteractionId__c IN ${soqlInList(intBatch)}`,
        { maxRows: 5_000, maxPages: 10, budget: opts.budget }
      );
      cov.rowsRead += sRes.records.length;
      if (sRes.truncated) {
        cov.truncated = true;
        incompleteReasons.push('Execution step child query hit row/page/budget cap');
      }
      for (const r of sRes.records) {
        const stepId = normalizeSentinel(r.ssot__Id__c);
        const iid = normalizeSentinel(r.ssot__AiAgentInteractionId__c);
        const intMeta = iid ? interactionToSession.get(iid) : undefined;
        const meta = intMeta ? sessionMeta.get(intMeta.rawSessionId) : undefined;
        if (!stepId || !meta || !iid) continue;

        const stepType = (
          normalizeSentinel(r.ssot__AiAgentInteractionStepType__c) ?? 'UNKNOWN'
        ).toUpperCase();
        const subType = normalizeSentinel(r.SubType__c);
        const ts = normalizeTimestamp(r.ssot__StartTimestamp__c);
        const interactionRef = pseudonymizer.pseudonymize(orgScope, dataSpace, 'int', iid);
        const parentRaw = normalizeSentinel(r.ssot__PrevStepId__c);
        const stepSourceRef = pseudonymizeSourceRef(pseudonymizer, orgScope, dataSpace, 'stdm_step', stepId);
        const parentSourceRef = parentRaw
          ? pseudonymizeSourceRef(pseudonymizer, orgScope, dataSpace, 'stdm_step', parentRaw)
          : undefined;
        const topicName = normalizeSentinel(r.TopicApiName__c) ?? intMeta?.topicName;

        if (stepType === 'ACTION_STEP' || stepType === 'PLATFORM_ACTION_STEP') {
          traceEvidence.add('action_steps');
          const actionName = sanitizeDisplayText(
            normalizeSentinel(r.ssot__Name__c) ?? 'unknown_action',
            120
          );
          const rawInput = tryParseJsonTransient(r.ssot__InputValueText__c);
          const rawOutput = tryParseJsonTransient(r.ssot__OutputValueText__c);
          const rawErr = normalizeSentinel(r.ssot__ErrorMessageText__c);
          if (rawOutput !== undefined) traceEvidence.add('action_payloads');
          const obs: ActionInvocationObservation = {
            kind: 'action_invocation',
            sourceId: stepSourceRef,
            sourceKind: 'traces',
            eventTime: ts.iso,
            timePrecision: ts.precision,
            provenance: 'STDM:AiAgentInteractionStep',
            parentId: parentSourceRef,
            orgScope,
            dataSpace,
            sessionRef: meta.sessionRef,
            agentName: meta.agentName,
            agentVersion: meta.agentVersion,
            channelType: meta.channelType,
            actionName,
            operationRef: refundReference(actionName, rawInput, pseudonymizer, orgScope, dataSpace),
            actionSubType: subType,
            topicName,
            interactionRef,
            execution: rawErr ? 'failed' : rawOutput !== undefined ? 'succeeded' : 'invoked',
            hasError: Boolean(rawErr),
            _transientInput: rawInput,
            _transientOutput: rawOutput,
            hasStructuredOutput: rawOutput !== undefined && typeof rawOutput === 'object',
          };
          pushObs(obs);
        } else if (stepType === 'LLM_STEP') {
          traceEvidence.add('llm_steps');
          const rawGw = normalizeSentinel(r.ssot__GenAiGatewayRequestId__c);
          const obs: LlmStepObservation = {
            kind: 'llm_step',
            sourceId: stepSourceRef,
            sourceKind: 'traces',
            eventTime: ts.iso,
            timePrecision: ts.precision,
            provenance: 'STDM:AiAgentInteractionStep',
            parentId: parentSourceRef,
            orgScope,
            dataSpace,
            sessionRef: meta.sessionRef,
            agentName: meta.agentName,
            agentVersion: meta.agentVersion,
            channelType: meta.channelType,
            interactionRef,
            gatewayRequestRef: rawGw
              ? pseudonymizer.pseudonymize(orgScope, dataSpace, 'gwreq', rawGw)
              : undefined,
            topicName,
          };
          pushObs(obs);
        } else if (stepType === 'TRUST_GUARDRAILS_STEP') {
          traceEvidence.add('guardrails');
          const rawOut = normalizeSentinel(r.ssot__OutputValueText__c) ?? '';
          const rawErr = normalizeSentinel(r.ssot__ErrorMessageText__c) ?? '';
          const verdict = readGuardrailStep(normalizeSentinel(r.ssot__Name__c), rawOut, rawErr);
          const obs: GuardrailObservation = {
            kind: 'guardrail',
            sourceId: stepSourceRef,
            sourceKind: 'traces',
            eventTime: ts.iso,
            timePrecision: ts.precision,
            provenance: 'STDM:AiAgentInteractionStep',
            parentId: parentSourceRef,
            orgScope,
            dataSpace,
            sessionRef: meta.sessionRef,
            agentName: meta.agentName,
            agentVersion: meta.agentVersion,
            channelType: meta.channelType,
            interactionRef,
            ...verdict,
          };
          pushObs(obs);
        } else if (stepType === 'VARIABLE_UPDATE_STEP') {
          traceEvidence.add('variable_updates');
          const pre = tryParseJsonTransient(r.ssot__PreStepVariableText__c);
          const post = tryParseJsonTransient(r.ssot__PostStepVariableText__c);
          const changedKeys: string[] = [];
          if (post && typeof post === 'object' && !Array.isArray(post)) {
            const preObj = pre && typeof pre === 'object' && !Array.isArray(pre) ? (pre as AnyRecord) : {};
            for (const [k, v] of Object.entries(post as AnyRecord)) {
              if (JSON.stringify(preObj[k]) !== JSON.stringify(v)) changedKeys.push(k);
            }
          }
          const obs: VariableUpdateObservation = {
            kind: 'variable_update',
            sourceId: stepSourceRef,
            sourceKind: 'traces',
            eventTime: ts.iso,
            timePrecision: ts.precision,
            provenance: 'STDM:AiAgentInteractionStep',
            parentId: parentSourceRef,
            orgScope,
            dataSpace,
            sessionRef: meta.sessionRef,
            agentName: meta.agentName,
            agentVersion: meta.agentVersion,
            channelType: meta.channelType,
            interactionRef,
            changedKeys,
          };
          pushObs(obs);
        } else if (stepType === 'SESSION_END') {
          const obs: SessionEndObservation = {
            kind: 'session_end',
            sourceId: stepSourceRef,
            sourceKind: 'traces',
            eventTime: ts.iso,
            timePrecision: ts.precision,
            provenance: 'STDM:AiAgentInteractionStep',
            orgScope,
            dataSpace,
            sessionRef: meta.sessionRef,
            agentName: meta.agentName,
            agentVersion: meta.agentVersion,
            channelType: meta.channelType,
            endType: subType ?? 'SESSION_END',
          };
          pushObs(obs);
        } else {
          recordUnevaluatedStep(cov, stepType);
        }
      }
    } catch (err) {
      const safe = classifySafeMonitorError(err);
      cov.errors.push(`steps:${safe.code}`);
      incompleteReasons.push(`Execution step lookup failed (${safe.code}): ${safe.guidance}`);
      if (safe.fatalAuth) return;
    }
  }
}

/**
 * Fix 04, 05, 07, 15: Single-session drill-down supporting BOTH raw session IDs and
 * saved pseudonymous `sess_<hex>` references (recomputing pseudonyms in memory over a bounded window).
 */
export async function readLiveSingleSession(
  conn: MonitorConnection,
  pseudonymizer: Pseudonymizer,
  options: {
    rawOrgIdentity: string;
    dataSpace?: string;
    sessionId: string;
    since?: string;
    until?: string;
    maxCandidates?: number;
  }
): Promise<LiveReadResult> {
  const budget = createScanBudget({ maxRequests: 50 });
  const { activeSpace: dataSpace } = await resolveVerifiedDataSpace(conn, options.dataSpace, budget);
  const orgScope = pseudonymizer.pseudonymize('org', dataSpace, 'org', options.rawOrgIdentity);

  const inputId = options.sessionId.trim();
  const observations: MonitorObservation[] = [];
  const turnInteractionsBySession = new Map<string, Set<string>>();
  const selectedSessionRefs = new Set<string>();
  const traceEvidence = new Set<EvidenceClass>();
  const incompleteReasons: string[] = [];
  const cov: SourceCoverage = {
    source: 'traces',
    filesRead: 0,
    rowsRead: 0,
    rowsSkipped: 0,
    malformedRows: 0,
    duplicateRows: 0,
    truncated: false,
    errors: [],
  };

  let resolvedRawSid: string | undefined;
  let channelType: string | undefined;

  if (/^sess_[0-9a-f]{16}$/i.test(inputId)) {
    // Fix 15: Saved pseudonymous reference lookup requires a persistent matching HMAC key
    if (pseudonymizer.ephemeral) {
      throw usageError(
        'Resolving a saved pseudonymous session reference (sess_...) requires AGENTSEC_MONITOR_HMAC_KEY to match the key used during the original scan.',
        'MissingHmacKeyForRefLookup'
      );
    }
    const whereParts: string[] = [];
    if (options.since) whereParts.push(`ssot__StartTimestamp__c >= ${options.since}`);
    if (options.until) whereParts.push(`ssot__StartTimestamp__c < ${options.until}`);
    const whereClause = whereParts.length > 0 ? ` WHERE ${whereParts.join(' AND ')}` : '';
    const maxCandidates = options.maxCandidates ?? 2_000;

    const candRes = await queryStdmTable(
      conn,
      dataSpace,
      `SELECT ssot__Id__c, ssot__AiAgentChannelType__c FROM ssot__AiAgentSession__dlm${whereClause} ORDER BY ssot__StartTimestamp__c DESC`,
      { maxRows: maxCandidates, maxPages: DEFAULT_MAX_SOQL_PAGES, budget }
    );
    cov.rowsRead += candRes.records.length;
    if (candRes.truncated) {
      cov.truncated = true;
      incompleteReasons.push(
        `Pseudonymous reference search hit candidate limit (${maxCandidates}); narrow --since/--until if not found`
      );
    }

    const matches: Array<{ rawId: string; channel?: string }> = [];
    for (const r of candRes.records) {
      const rawId = normalizeSentinel(r.ssot__Id__c);
      if (!rawId) continue;
      if (pseudonymizer.pseudonymize(orgScope, dataSpace, 'sess', rawId) === inputId.toLowerCase()) {
        matches.push({ rawId, channel: normalizeSentinel(r.ssot__AiAgentChannelType__c) });
      }
    }
    if (matches.length === 0) {
      incompleteReasons.push(
        'Pseudonymous session reference did not match any candidate session in the searched window (verify AGENTSEC_MONITOR_HMAC_KEY, --dataspace, and --since/--until)'
      );
      return {
        orgScope,
        dataSpace,
        observations,
        turnInteractionsBySession,
        selectedSessionRefs,
        capabilities: [
          {
            source: 'traces',
            format: 'stdm_soql',
            schemaVersion: `api-v${conn.getApiVersion()}`,
            dataSpace,
            availableEvidence: [],
            status: 'no_rows',
            reasonCode: 'SESSION_REF_NOT_FOUND',
          },
        ],
        sourceCoverage: [cov],
        incompleteReasons,
      };
    }
    if (matches.length > 1) {
      incompleteReasons.push('Ambiguous pseudonymous session reference matched multiple candidate sessions');
      return {
        orgScope,
        dataSpace,
        observations,
        turnInteractionsBySession,
        selectedSessionRefs,
        capabilities: [
          {
            source: 'traces',
            format: 'stdm_soql',
            schemaVersion: `api-v${conn.getApiVersion()}`,
            dataSpace,
            availableEvidence: [],
            status: 'error',
            reasonCode: 'AMBIGUOUS_SESSION_REF',
          },
        ],
        sourceCoverage: [cov],
        incompleteReasons,
      };
    }
    resolvedRawSid = matches[0].rawId;
    channelType = matches[0].channel;
  } else {
    const sessRes = await queryStdmTable(
      conn,
      dataSpace,
      `SELECT ssot__Id__c, ssot__StartTimestamp__c, ssot__EndTimestamp__c, ssot__AiAgentChannelType__c FROM ssot__AiAgentSession__dlm WHERE ssot__Id__c = '${escapeSoqlLiteral(inputId)}' LIMIT 1`,
      { maxRows: 1, maxPages: 1, budget }
    );
    cov.rowsRead += sessRes.records.length;
    if (sessRes.records.length === 0) {
      incompleteReasons.push('Requested session was not found or is inaccessible');
      return {
        orgScope,
        dataSpace,
        observations,
        turnInteractionsBySession,
        selectedSessionRefs,
        capabilities: [
          {
            source: 'traces',
            format: 'stdm_soql',
            schemaVersion: `api-v${conn.getApiVersion()}`,
            dataSpace,
            availableEvidence: [],
            status: 'no_rows',
            reasonCode: 'SESSION_NOT_FOUND',
          },
        ],
        sourceCoverage: [cov],
        incompleteReasons,
      };
    }
    resolvedRawSid = inputId;
    channelType = normalizeSentinel(sessRes.records[0].ssot__AiAgentChannelType__c);
  }

  traceEvidence.add('session_metadata');
  const sessionRef = pseudonymizer.pseudonymize(orgScope, dataSpace, 'sess', resolvedRawSid);
  selectedSessionRefs.add(sessionRef);
  const sessionMeta = new Map<
    string,
    { sessionRef: string; channelType?: string; agentName?: string; agentVersion?: string }
  >([[resolvedRawSid, { sessionRef, channelType }]]);

  const seenIds = new Set<string>();
  await hydrateStdmChildren(
    conn,
    pseudonymizer,
    orgScope,
    dataSpace,
    [resolvedRawSid],
    sessionMeta,
    turnInteractionsBySession,
    traceEvidence,
    cov,
    incompleteReasons,
    (obs) => {
      if (!seenIds.has(obs.sourceId)) {
        seenIds.add(obs.sourceId);
        observations.push(obs);
      }
    },
    { budget }
  );

  return {
    orgScope,
    dataSpace,
    observations,
    turnInteractionsBySession,
    selectedSessionRefs,
    capabilities: [
      {
        source: 'traces',
        format: dataSpace.toLowerCase() === 'default' ? 'stdm_soql' : 'stdm_query_sql',
        schemaVersion: `api-v${conn.getApiVersion()}`,
        dataSpace,
        availableEvidence: [...traceEvidence],
        status: 'available',
      },
    ],
    sourceCoverage: [cov],
    incompleteReasons,
  };
}

export function asMonitorConnection(conn: Connection): MonitorConnection {
  return conn as unknown as MonitorConnection;
}
