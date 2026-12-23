/**
 * Generic offline export reader for `sf agentsec monitor` (M1).
 *
 * Supported formats (any combination in an export directory or single file):
 * 1. Data 360 / Agentforce Session Tracing (STDM) JSON (split files or combined bundle)
 * 2. OpenTelemetry (OTLP) JSON (`resourceSpans`)
 * 3. Salesforce EventLogFile CSV (`ApiTotalUsage`, `Login`, `Logout`, `API`, `RestApi`, `ApexExecution`, `FlowExecution`, `InvocableAction`)
 *
 * Security & privacy invariants:
 * - Refuses symlinks, files escaping the input root, oversized files, and deeply nested JSON.
 * - Normalizes `'NOT_SET'` sentinels to `undefined`.
 * - Pseudonymizes all session, actor, subject, and request identifiers via scoped HMAC.
 * - Never persists raw IPs, usernames, query strings, or customer message bodies.
 */

import { refundReference } from '../correlation/pilot.js';
import fs from 'node:fs';
import path from 'node:path';
import { usageError } from '../../core/cliFlags.js';
import {
  ActionInvocationObservation,
  ApiEventObservation,
  EvidenceClass,
  ExportManifest,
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
  assertSafeImportFile,
  Pseudonymizer,
  pseudonymizeSourceRef,
  sanitizeDisplayText,
  sha256Hex,
} from '../privacy.js';
import {
  canonicalizeActorIdentifier,
  classifyEventLogType,
  classifyLoginStatus,
  validateEventLogHeaders,
} from './eventRegistry.js';

export interface ExportReadResult {
  orgScope: string;
  dataSpace: string;
  exportManifest?: ExportManifest;
  observations: MonitorObservation[];
  /** Turn interaction refs observed per session, used to detect missing-step turns. */
  turnInteractionsBySession: Map<string, Set<string>>;
  capabilities: SourceCapability[];
  sourceCoverage: SourceCoverage[];
  incompleteReasons: string[];
}

type AnyRecord = Record<string, unknown>;

/**
 * Looks up a field across Salesforce Data 360 prefixed (`ssot__X__c`), custom (`X__c`),
 * and unprefixed (`X` / camelCase) variants.
 */
function pickField(row: AnyRecord, candidates: string[]): unknown {
  for (const key of candidates) {
    if (Object.prototype.hasOwnProperty.call(row, key) && row[key] !== undefined) {
      return row[key];
    }
  }
  const lowerMap = new Map<string, unknown>();
  for (const [k, v] of Object.entries(row)) {
    lowerMap.set(k.toLowerCase(), v);
  }
  for (const key of candidates) {
    const v = lowerMap.get(key.toLowerCase());
    if (v !== undefined) return v;
  }
  return undefined;
}

function pickStr(row: AnyRecord, candidates: string[]): string | undefined {
  return normalizeSentinel(pickField(row, candidates));
}

function pickNum(row: AnyRecord, candidates: string[]): number | undefined {
  const raw = pickField(row, candidates);
  if (raw === null || raw === undefined || raw === '') return undefined;
  const n = Number(raw);
  return Number.isFinite(n) ? n : undefined;
}

function pickBool(row: AnyRecord, candidates: string[]): boolean | undefined {
  const raw = pickField(row, candidates);
  if (typeof raw === 'boolean') return raw;
  const s = normalizeSentinel(raw)?.toLowerCase();
  if (s === 'true' || s === '1') return true;
  if (s === 'false' || s === '0') return false;
  return undefined;
}

function tryParseJson(raw: unknown): unknown {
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
      return s; // Preserve raw malformed structured string in transient memory for RT-EXPOSURE incomplete check
    }
  }
  return s;
}

/**
 * RFC-4180 CSV parser supporting quoted multiline fields and escaped double quotes (`""`).
 */
export function parseRfc4180Csv(text: string): { headers: string[]; rows: string[][] } {
  const records: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field);
      field = '';
    } else if (ch === '\r') {
      if (text[i + 1] === '\n') i += 1;
      row.push(field);
      if (row.some((cell) => cell.length > 0)) records.push(row);
      row = [];
      field = '';
    } else if (ch === '\n') {
      row.push(field);
      if (row.some((cell) => cell.length > 0)) records.push(row);
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }
  row.push(field);
  if (row.some((cell) => cell.length > 0)) records.push(row);

  if (records.length === 0) return { headers: [], rows: [] };
  const headers = records[0].map((h) => h.trim());
  return { headers, rows: records.slice(1) };
}

function extractRecordsArray(parsed: unknown): AnyRecord[] {
  if (Array.isArray(parsed)) return parsed.filter((r): r is AnyRecord => Boolean(r && typeof r === 'object'));
  if (parsed && typeof parsed === 'object') {
    const obj = parsed as AnyRecord;
    if (Array.isArray(obj.records)) {
      return obj.records.filter((r): r is AnyRecord => Boolean(r && typeof r === 'object'));
    }
    if (Array.isArray(obj.data) && Array.isArray(obj.metadata)) {
      // Data 360 query-sql row-array response shape: { metadata: [{name}], data: [[...]] }
      const cols = (obj.metadata as Array<{ name?: string } | string>).map((m) =>
        typeof m === 'string' ? m : String(m?.name ?? '')
      );
      return (obj.data as unknown[]).map((r) => {
        if (!Array.isArray(r)) return {};
        const rec: AnyRecord = {};
        for (let i = 0; i < cols.length; i++) {
          if (cols[i]) rec[cols[i]] = r[i];
        }
        return rec;
      });
    }
  }
  return [];
}

function readJsonFileSafe(filePath: string, rootDir: string): unknown {
  assertSafeImportFile(filePath, rootDir);
  const raw = fs.readFileSync(filePath, 'utf8');
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw usageError(
      'Malformed JSON in monitor input file (JSON_PARSE_ERROR).',
      'InvalidMonitorInput'
    );
  }
  assertBoundedJsonDepth(parsed);
  return parsed;
}

function makeEmptySourceCoverage(source: MonitorSourceKind): SourceCoverage {
  return {
    source,
    filesRead: 0,
    rowsRead: 0,
    rowsSkipped: 0,
    malformedRows: 0,
    duplicateRows: 0,
    truncated: false,
    errors: [],
  };
}

export function readMonitorExports(
  inputPath: string,
  pseudonymizer: Pseudonymizer,
  options: {
    allowedSources?: Set<MonitorSourceKind>;
    orgScopeOverride?: string;
    dataSpaceOverride?: string;
  } = {}
): ExportReadResult {
  const resolvedInput = path.resolve(inputPath);
  if (!fs.existsSync(resolvedInput)) {
    throw usageError(`Monitor input path does not exist: ${resolvedInput}`, 'InvalidMonitorInput');
  }
  const rootStat = fs.lstatSync(resolvedInput);
  if (rootStat.isSymbolicLink()) {
    throw usageError(`Refusing to read symlinked monitor input path: ${resolvedInput}`, 'UnsafeInputPath');
  }

  const rootDir = rootStat.isDirectory() ? resolvedInput : path.dirname(resolvedInput);
  const candidateFiles: string[] = [];
  if (rootStat.isDirectory()) {
    for (const entry of fs.readdirSync(resolvedInput, { withFileTypes: true })) {
      const full = path.join(resolvedInput, entry.name);
      if (entry.isSymbolicLink()) {
        throw usageError(`Refusing to read symlinked monitor input file: ${full}`, 'UnsafeInputPath');
      }
      if (entry.isFile() && /\.(json|csv)$/i.test(entry.name)) {
        candidateFiles.push(full);
      }
    }
  } else if (rootStat.isFile()) {
    candidateFiles.push(resolvedInput);
  } else {
    throw usageError(`Monitor input path must be a regular file or directory: ${resolvedInput}`, 'UnsafeInputPath');
  }
  candidateFiles.sort();

  const incompleteReasons: string[] = [];
  let exportManifest: ExportManifest | undefined;

  const manifestFile = candidateFiles.find(
    (f) => path.basename(f).toLowerCase() === 'export-manifest.json'
  );
  if (manifestFile) {
    const rawManifest = readJsonFileSafe(manifestFile, rootDir);
    if (rawManifest && typeof rawManifest === 'object' && !Array.isArray(rawManifest)) {
      exportManifest = rawManifest as ExportManifest;
      if (exportManifest.complete === false) {
        incompleteReasons.push('Export manifest declares incomplete coverage for the requested window');
      }
    }
  } else {
    incompleteReasons.push(
      'No export-manifest.json present; offline export completeness cannot be independently verified (positive observations only)'
    );
  }

  const rawOrgScope = options.orgScopeOverride ?? exportManifest?.orgScope ?? 'offline-export';
  const orgScope =
    /^[a-zA-Z0-9_-]{1,64}$/.test(rawOrgScope)
      ? rawOrgScope
      : pseudonymizer.pseudonymize('offline-export', 'default', 'org', rawOrgScope);
  const rawDataSpace = options.dataSpaceOverride ?? exportManifest?.dataSpace ?? 'default';
  const dataSpace = /^[a-zA-Z0-9_-]{1,64}$/.test(rawDataSpace) ? rawDataSpace : 'default';
  const allowedSources = options.allowedSources ?? new Set<MonitorSourceKind>(['traces', 'otel', 'events']);

  const traceCov = makeEmptySourceCoverage('traces');
  const otelCov = makeEmptySourceCoverage('otel');
  const eventCov = makeEmptySourceCoverage('events');

  const observations: MonitorObservation[] = [];
  const turnInteractionsBySession = new Map<string, Set<string>>();
  const traceEvidenceSet = new Set<EvidenceClass>();
  const eventEvidenceSet = new Set<EvidenceClass>();
  const eventTypesObserved = new Set<string>();

  // Intermediate STDM tables to resolve session -> agent/version/channel & step -> gateway metadata
  const sessionMetaById = new Map<
    string,
    {
      sessionRef: string;
      channelType?: string;
      startTime?: string;
      endTime?: string;
      endType?: string;
      agentName?: string;
      agentVersion?: string;
    }
  >();
  const interactionToSession = new Map<string, { rawSessionId: string; topicName?: string; interactionType?: string }>();
  const gatewayByReqId = new Map<
    string,
    { piiMasking?: boolean; inputSafety?: boolean; outputSafety?: boolean; totalTokens?: number }
  >();
  const rawMessages: AnyRecord[] = [];
  const rawSteps: AnyRecord[] = [];
  const rawCategories: AnyRecord[] = [];

  const seenSourceIds = new Set<string>();
  const pushObs = (obs: MonitorObservation, cov: SourceCoverage): void => {
    if (seenSourceIds.has(obs.sourceId)) {
      cov.duplicateRows += 1;
      return;
    }
    seenSourceIds.add(obs.sourceId);
    observations.push(obs);
  };

  // Pass 1: Read files
  for (const filePath of candidateFiles) {
    const base = path.basename(filePath).toLowerCase();
    if (base === 'export-manifest.json') continue;

    if (base.endsWith('.csv')) {
      if (!allowedSources.has('events')) continue;
      assertSafeImportFile(filePath, rootDir);
      eventCov.filesRead += 1;
      const csvText = fs.readFileSync(filePath, 'utf8');
      const { headers, rows } = parseRfc4180Csv(csvText);
      if (headers.length === 0) {
        eventCov.errors.push('Empty EventLogFile CSV input (EMPTY_CSV)');
        continue;
      }
      const headerIndex = new Map<string, number>();
      headers.forEach((h, idx) => headerIndex.set(h.toUpperCase(), idx));
      const rawFileId = sha256Hex(`${path.basename(filePath)}:${csvText.slice(0, 512)}`).slice(0, 12);
      const fileRef = pseudonymizeSourceRef(pseudonymizer, orgScope, dataSpace, 'elffile', rawFileId);
      const seenApiReqs = new Set<string>();

      for (let rIdx = 0; rIdx < rows.length; rIdx++) {
        const cols = rows[rIdx];
        if (cols.length !== headers.length) {
          eventCov.malformedRows += 1;
          continue;
        }
        eventCov.rowsRead += 1;
        const get = (name: string): string | undefined => {
          const idx = headerIndex.get(name.toUpperCase());
          return idx !== undefined ? normalizeSentinel(cols[idx]) : undefined;
        };

        const rawEventType = get('EVENT_TYPE') ?? path.basename(filePath, '.csv');
        const category = classifyEventLogType(rawEventType);
        if (category === 'execution' || category === 'unsupported') {
          eventCov.rowsSkipped += 1;
          continue;
        }
        const eventType = rawEventType.trim();
        eventTypesObserved.add(eventType);
        if (rIdx === 0) {
          const missingHeaders = validateEventLogHeaders(headers, category, eventType);
          if (missingHeaders.length > 0) {
            eventCov.errors.push(
              `EventLogFile '${eventType}' missing required header(s): ${missingHeaders.join(', ')}`
            );
          }
        }
        const ts = normalizeTimestamp(get('TIMESTAMP_DERIVED') ?? get('TIMESTAMP'));
        if (!ts.iso) {
          eventCov.malformedRows += 1;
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
        // Deduplicate strictly by (fileRef, rowIndex) — NEVER by REQUEST_ID alone (M0 finding)
        const sourceId = `${fileRef}:row:${rIdx + 1}`;

        if (category === 'login') {
          eventEvidenceSet.add('login_events');
          const classified = classifyLoginStatus(
            get('LOGIN_STATUS') ?? get('REQUEST_STATUS'),
            eventType
          );
          const obs: LoginEventObservation = {
            kind: 'login_event',
            sourceId,
            sourceKind: 'events',
            eventTime: ts.iso,
            timePrecision: ts.precision,
            provenance: `EventLogFile:${eventType}`,
            orgScope,
            dataSpace,
            actorRef,
            requestRef,
            eventType,
            status: classified.normalizedStatus,
            outcome: classified.outcome,
            isChallenge: classified.outcome === 'challenge',
            isFailure: classified.outcome === 'failure',
            rowIndex: rIdx + 1,
            fileId: fileRef,
          };
          pushObs(obs, eventCov);
        } else {
          eventEvidenceSet.add('api_events');
          // Deduplicate identical requests across overlapping API feeds (e.g. ApiTotalUsage + RestApi)
          if (requestRef && ts.iso) {
            const crossFeedKey = `${requestRef}|${ts.iso}|${actorRef ?? ''}`;
            if (seenApiReqs.has(crossFeedKey)) {
              // Keep distinct rows within the SAME file (M0 duplicate REQUEST_ID finding),
              // only deduplicate across DIFFERENT event types/files
              const sameFileKey = `${fileRef}|${crossFeedKey}`;
              if (!seenApiReqs.has(sameFileKey)) {
                eventCov.duplicateRows += 1;
                continue;
              }
            }
            seenApiReqs.add(crossFeedKey);
            seenApiReqs.add(`${fileRef}|${crossFeedKey}`);
          }
          const statusNum = get('STATUS_CODE') ? Number(get('STATUS_CODE')) : undefined;
          const obs: ApiEventObservation = {
            kind: 'api_event',
            sourceId,
            sourceKind: 'events',
            eventTime: ts.iso,
            timePrecision: ts.precision,
            provenance: `EventLogFile:${eventType}`,
            orgScope,
            dataSpace,
            actorRef,
            requestRef,
            eventType,
            httpMethod: get('HTTP_METHOD'),
            apiFamily: get('API_FAMILY'),
            entityName: get('ENTITY_NAME'),
            statusCode: Number.isFinite(statusNum) ? statusNum : undefined,
            rowIndex: rIdx + 1,
            fileId: fileRef,
          };
          pushObs(obs, eventCov);
        }
      }
      continue;
    }

    // JSON file: OTLP or STDM
    let parsed: unknown;
    try {
      parsed = readJsonFileSafe(filePath, rootDir);
    } catch (err) {
      traceCov.errors.push(err instanceof Error ? err.message : String(err));
      continue;
    }

    // Check OTLP shape: { resourceSpans: [...] }
    if (
      parsed &&
      typeof parsed === 'object' &&
      !Array.isArray(parsed) &&
      Array.isArray((parsed as AnyRecord).resourceSpans)
    ) {
      if (!allowedSources.has('otel')) continue;
      otelCov.filesRead += 1;
      const resourceSpans = (parsed as AnyRecord).resourceSpans as AnyRecord[];
      for (const rs of resourceSpans) {
        const scopeSpans = Array.isArray(rs.scopeSpans) ? (rs.scopeSpans as AnyRecord[]) : [];
        for (const ss of scopeSpans) {
          const spans = Array.isArray(ss.spans) ? (ss.spans as AnyRecord[]) : [];
          for (const span of spans) {
            otelCov.rowsRead += 1;
            const traceId = pickStr(span, ['traceId', 'trace_id']);
            const spanId = pickStr(span, ['spanId', 'span_id']);
            if (!spanId) {
              otelCov.malformedRows += 1;
              continue;
            }
            const name = pickStr(span, ['name']) ?? 'span';
            const startNano = pickNum(span, ['startTimeUnixNano']);
            const iso = startNano ? new Date(Math.floor(startNano / 1e6)).toISOString() : undefined;
            const attrs: AnyRecord = {};
            if (Array.isArray(span.attributes)) {
              for (const a of span.attributes as AnyRecord[]) {
                const k = pickStr(a, ['key']);
                const vObj = a.value as AnyRecord | undefined;
                if (k && vObj) {
                  attrs[k] = vObj.stringValue ?? vObj.intValue ?? vObj.boolValue;
                }
              }
            }
            const rawSession = pickStr(attrs, ['session.id', 'gen_ai.session.id', 'agent.session.id']) ?? traceId ?? spanId;
            const sessionRef = pseudonymizer.pseudonymize(orgScope, dataSpace, 'sess', rawSession);
            const obs: ActionInvocationObservation = {
              kind: 'action_invocation',
              sourceId: pseudonymizeSourceRef(pseudonymizer, orgScope, dataSpace, 'otelspan', `${traceId ?? 'notrace'}:${spanId}`),
              sourceKind: 'otel',
              eventTime: iso,
              timePrecision: iso ? 'ms' : 'unknown',
              provenance: `OTLP:${path.basename(filePath)}`,
              parentId: pickStr(span, ['parentSpanId', 'parent_span_id'])
                ? pseudonymizeSourceRef(
                    pseudonymizer,
                    orgScope,
                    dataSpace,
                    'otelspan',
                    `${traceId ?? 'notrace'}:${pickStr(span, ['parentSpanId', 'parent_span_id'])!}`
                  )
                : undefined,
              orgScope,
              dataSpace,
              sessionRef,
              agentName: pickStr(attrs, ['gen_ai.agent.name', 'agent.name']),
              actionName: sanitizeDisplayText(name, 80),
              execution: 'invoked',
              hasError: (span.status as AnyRecord | undefined)?.code === 2,
              hasStructuredOutput: false,
            };
            pushObs(obs, otelCov);
          }
        }
      }
      continue;
    }

    if (!allowedSources.has('traces')) continue;
    traceCov.filesRead += 1;

    // Combined STDM bundle JSON ({ sessions, participants, interactions, messages, steps, gatewayRequests, contentCategories })
    const ingestSessions = (rows: AnyRecord[]): void => {
      traceEvidenceSet.add('session_metadata');
      for (const r of rows) {
        traceCov.rowsRead += 1;
        const rawId = pickStr(r, ['ssot__Id__c', 'Id', 'id', 'sessionId']);
        if (!rawId) {
          traceCov.malformedRows += 1;
          continue;
        }
        const sessionRef = pseudonymizer.pseudonymize(orgScope, dataSpace, 'sess', rawId);
        const startTs = normalizeTimestamp(pickField(r, ['ssot__StartTimestamp__c', 'StartTimestamp', 'startTime']));
        const endTs = normalizeTimestamp(pickField(r, ['ssot__EndTimestamp__c', 'EndTimestamp', 'endTime']));
        const existing = sessionMetaById.get(rawId) ?? { sessionRef };
        existing.channelType = pickStr(r, ['ssot__AiAgentChannelType__c', 'AiAgentChannelType', 'channelType']) ?? existing.channelType;
        existing.startTime = startTs.iso ?? existing.startTime;
        existing.endTime = endTs.iso ?? existing.endTime;
        existing.endType = pickStr(r, ['ssot__AiAgentSessionEndType__c', 'AiAgentSessionEndType', 'endType']) ?? existing.endType;
        existing.agentName = pickStr(r, ['ssot__AiAgentApiName__c', 'agentName']) ?? existing.agentName;
        existing.agentVersion = pickStr(r, ['ssot__AiAgentVersionApiName__c', 'agentVersion']) ?? existing.agentVersion;
        sessionMetaById.set(rawId, existing);
      }
    };

    const ingestParticipants = (rows: AnyRecord[]): void => {
      traceEvidenceSet.add('agent_attribution');
      for (const r of rows) {
        traceCov.rowsRead += 1;
        const rawSess = pickStr(r, ['ssot__AiAgentSessionId__c', 'AiAgentSessionId', 'sessionId']);
        if (!rawSess) {
          traceCov.malformedRows += 1;
          continue;
        }
        const role = pickStr(r, ['ssot__AiAgentSessionParticipantRole__c', 'role'])?.toUpperCase();
        const agentName = pickStr(r, ['ssot__AiAgentApiName__c', 'AiAgentApiName', 'agentName']);
        const agentVersion = pickStr(r, ['ssot__AiAgentVersionApiName__c', 'AiAgentVersionApiName', 'agentVersion']);
        const meta = sessionMetaById.get(rawSess) ?? {
          sessionRef: pseudonymizer.pseudonymize(orgScope, dataSpace, 'sess', rawSess),
        };
        if (agentName && (!role || role === 'AGENT')) {
          meta.agentName = agentName;
          if (agentVersion) meta.agentVersion = agentVersion;
        }
        sessionMetaById.set(rawSess, meta);
      }
    };

    const ingestInteractions = (rows: AnyRecord[]): void => {
      for (const r of rows) {
        traceCov.rowsRead += 1;
        const rawId = pickStr(r, ['ssot__Id__c', 'Id', 'id']);
        const rawSess = pickStr(r, ['ssot__AiAgentSessionId__c', 'AiAgentSessionId', 'sessionId']);
        if (!rawId || !rawSess) {
          traceCov.malformedRows += 1;
          continue;
        }
        const topicName = pickStr(r, ['ssot__TopicApiName__c', 'TopicApiName', 'topicName']);
        const interactionType = pickStr(r, ['ssot__AiAgentInteractionType__c', 'AiAgentInteractionType', 'interactionType']);
        interactionToSession.set(rawId, { rawSessionId: rawSess, topicName, interactionType });
        const meta = sessionMetaById.get(rawSess) ?? {
          sessionRef: pseudonymizer.pseudonymize(orgScope, dataSpace, 'sess', rawSess),
        };
        sessionMetaById.set(rawSess, meta);
        if (!interactionType || interactionType.toUpperCase() === 'TURN') {
          const set = turnInteractionsBySession.get(meta.sessionRef) ?? new Set<string>();
          set.add(pseudonymizer.pseudonymize(orgScope, dataSpace, 'int', rawId));
          turnInteractionsBySession.set(meta.sessionRef, set);
        } else if (interactionType.toUpperCase() === 'SESSION_END') {
          const ts = normalizeTimestamp(pickField(r, ['ssot__StartTimestamp__c', 'StartTimestamp', 'startTime']));
          const obs: SessionEndObservation = {
            kind: 'session_end',
            sourceId: pseudonymizeSourceRef(pseudonymizer, orgScope, dataSpace, 'stdm_intend', rawId),
            sourceKind: 'traces',
            eventTime: ts.iso,
            timePrecision: ts.precision,
            provenance: `STDM:${path.basename(filePath)}`,
            orgScope,
            dataSpace,
            sessionRef: meta.sessionRef,
            agentName: meta.agentName,
            agentVersion: meta.agentVersion,
            channelType: meta.channelType,
            endType: 'SESSION_END',
          };
          pushObs(obs, traceCov);
        }
      }
    };

    const ingestGatewayRequests = (rows: AnyRecord[]): void => {
      for (const r of rows) {
        traceCov.rowsRead += 1;
        const reqId = pickStr(r, ['gatewayRequestId__c', 'Id__c', 'Id', 'gatewayRequestId']);
        if (!reqId) continue;
        gatewayByReqId.set(reqId, {
          piiMasking: pickBool(r, ['enablePiiMasking__c', 'enablePiiMasking']),
          inputSafety: pickBool(r, ['enableInputSafetyScoring__c', 'enableInputSafetyScoring']),
          outputSafety: pickBool(r, ['enableOutputSafetyScoring__c', 'enableOutputSafetyScoring']),
          totalTokens: pickNum(r, ['totalTokens__c', 'totalTokens']),
        });
      }
    };

    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const bundle = parsed as AnyRecord;
      if (bundle.sessions) ingestSessions(extractRecordsArray(bundle.sessions));
      if (bundle.participants) ingestParticipants(extractRecordsArray(bundle.participants));
      if (bundle.interactions) ingestInteractions(extractRecordsArray(bundle.interactions));
      if (bundle.gatewayRequests) ingestGatewayRequests(extractRecordsArray(bundle.gatewayRequests));
      if (bundle.messages) rawMessages.push(...extractRecordsArray(bundle.messages));
      if (bundle.steps) rawSteps.push(...extractRecordsArray(bundle.steps));
      if (bundle.contentCategories) rawCategories.push(...extractRecordsArray(bundle.contentCategories));
      // Single-table object wrapper ({ records: [...] } or { metadata, data })
      if (Array.isArray(bundle.records) || (Array.isArray(bundle.data) && Array.isArray(bundle.metadata))) {
        const recs = extractRecordsArray(bundle);
        if (base.includes('participant')) ingestParticipants(recs);
        else if (base.includes('interaction') && base.includes('message')) rawMessages.push(...recs);
        else if (base.includes('step')) rawSteps.push(...recs);
        else if (base.includes('interaction')) ingestInteractions(recs);
        else if (base.includes('gateway')) ingestGatewayRequests(recs);
        else if (base.includes('category') || base.includes('quality')) rawCategories.push(...recs);
        else if (base.includes('session')) ingestSessions(recs);
      }
    } else if (Array.isArray(parsed)) {
      const recs = extractRecordsArray(parsed);
      if (base.includes('participant')) ingestParticipants(recs);
      else if (base.includes('message')) rawMessages.push(...recs);
      else if (base.includes('step')) rawSteps.push(...recs);
      else if (base.includes('interaction')) ingestInteractions(recs);
      else if (base.includes('gateway')) ingestGatewayRequests(recs);
      else if (base.includes('category') || base.includes('quality')) rawCategories.push(...recs);
      else if (base.includes('session')) ingestSessions(recs);
    }
  }

  // Pass 2: Materialize STDM messages, steps, and guardrail categories with resolved session/agent metadata
  for (const r of rawMessages) {
    traceCov.rowsRead += 1;
    traceEvidenceSet.add('messages');
    const rawId = pickStr(r, ['ssot__Id__c', 'Id', 'id']);
    const rawInt = pickStr(r, ['ssot__AiAgentInteractionId__c', 'AiAgentInteractionId', 'interactionId']);
    const rawSess =
      pickStr(r, ['ssot__AiAgentSessionId__c', 'AiAgentSessionId', 'sessionId']) ??
      (rawInt ? interactionToSession.get(rawInt)?.rawSessionId : undefined);
    if (!rawId || !rawSess) {
      traceCov.malformedRows += 1;
      continue;
    }
    const meta = sessionMetaById.get(rawSess) ?? {
      sessionRef: pseudonymizer.pseudonymize(orgScope, dataSpace, 'sess', rawSess),
    };
    const msgType = pickStr(r, ['ssot__AiAgentInteractionMessageType__c', 'messageType', 'direction'])?.toLowerCase();
    const direction: 'input' | 'output' | 'unknown' =
      msgType === 'input' || msgType === 'user'
        ? 'input'
        : msgType === 'output' || msgType === 'agent'
          ? 'output'
          : 'unknown';
    const rawText = pickStr(r, ['ssot__ContentText__c', 'ContentText', 'text', 'content']);
    const ts = normalizeTimestamp(pickField(r, ['ssot__MessageSentTimestamp__c', 'MessageSentTimestamp', 'timestamp']));
    const obs: MessageObservation = {
      kind: 'message',
      sourceId: pseudonymizeSourceRef(pseudonymizer, orgScope, dataSpace, 'stdm_msg', rawId),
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
      modality: pickStr(r, ['Modality__c', 'modality']),
      interactionRef: rawInt ? pseudonymizer.pseudonymize(orgScope, dataSpace, 'int', rawInt) : undefined,
      _transientText: rawText,
      textLength: rawText ? rawText.length : 0,
    };
    pushObs(obs, traceCov);
  }

  for (const r of rawSteps) {
    traceCov.rowsRead += 1;
    const rawId = pickStr(r, ['ssot__Id__c', 'Id', 'id']);
    const rawInt = pickStr(r, ['ssot__AiAgentInteractionId__c', 'AiAgentInteractionId', 'interactionId']);
    const intMeta = rawInt ? interactionToSession.get(rawInt) : undefined;
    const rawSess =
      pickStr(r, ['ssot__AiAgentSessionId__c', 'AiAgentSessionId', 'sessionId']) ??
      intMeta?.rawSessionId;
    if (!rawId || !rawSess) {
      traceCov.malformedRows += 1;
      continue;
    }
    const meta = sessionMetaById.get(rawSess) ?? {
      sessionRef: pseudonymizer.pseudonymize(orgScope, dataSpace, 'sess', rawSess),
    };
    const stepType = (pickStr(r, ['ssot__AiAgentInteractionStepType__c', 'stepType']) ?? 'UNKNOWN').toUpperCase();
    const subType = pickStr(r, ['SubType__c', 'subType']);
    const ts = normalizeTimestamp(pickField(r, ['ssot__StartTimestamp__c', 'StartTimestamp', 'startTime']));
    const interactionRef = rawInt ? pseudonymizer.pseudonymize(orgScope, dataSpace, 'int', rawInt) : undefined;
    const parentId = pickStr(r, ['ssot__PrevStepId__c', 'PrevStepId']);
    const stepSourceRef = pseudonymizeSourceRef(pseudonymizer, orgScope, dataSpace, 'stdm_step', rawId);
    const parentSourceRef = parentId
      ? pseudonymizeSourceRef(pseudonymizer, orgScope, dataSpace, 'stdm_step', parentId)
      : undefined;
    const topicName = pickStr(r, ['TopicApiName__c', 'topicName']) ?? intMeta?.topicName;

    if (stepType === 'ACTION_STEP' || stepType === 'PLATFORM_ACTION_STEP') {
      traceEvidenceSet.add('action_steps');
      const actionName = sanitizeDisplayText(pickStr(r, ['ssot__Name__c', 'Name', 'actionName']) ?? 'unknown_action', 120);
      const rawInput = tryParseJson(pickField(r, ['ssot__InputValueText__c', 'InputValueText', 'input']));
      const rawOutput = tryParseJson(pickField(r, ['ssot__OutputValueText__c', 'OutputValueText', 'output']));
      const rawErr = pickStr(r, ['ssot__ErrorMessageText__c', 'ErrorMessageText', 'error']);
      if (rawOutput !== undefined) traceEvidenceSet.add('action_payloads');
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
      pushObs(obs, traceCov);
    } else if (stepType === 'LLM_STEP') {
      traceEvidenceSet.add('llm_steps');
      const rawGw = pickStr(r, ['ssot__GenAiGatewayRequestId__c', 'GenAiGatewayRequestId', 'gatewayRequestId']);
      const gw = rawGw ? gatewayByReqId.get(rawGw) : undefined;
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
        gatewayRequestRef: rawGw ? pseudonymizer.pseudonymize(orgScope, dataSpace, 'gwreq', rawGw) : undefined,
        topicName,
        piiMaskingEnabled: gw?.piiMasking,
        inputSafetyEnabled: gw?.inputSafety,
        outputSafetyEnabled: gw?.outputSafety,
        totalTokens: gw?.totalTokens,
      };
      pushObs(obs, traceCov);
    } else if (stepType === 'TRUST_GUARDRAILS_STEP') {
      traceEvidenceSet.add('guardrails');
      const rawOut = pickStr(r, ['ssot__OutputValueText__c', 'OutputValueText', 'output']) ?? '';
      const rawErr = pickStr(r, ['ssot__ErrorMessageText__c', 'ErrorMessageText', 'error']) ?? '';
      const combined = `${rawOut} ${rawErr}`;
      const blocked = /\b(block|blocked|denied|rejected|safety_violation|prompt_defense|toxicity)\b/i.test(combined);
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
        category: pickStr(r, ['ssot__Name__c', 'category']) ?? 'trust_guardrail',
        triggered: blocked,
        controlResponse: blocked ? 'blocked' : 'unknown',
      };
      pushObs(obs, traceCov);
    } else if (stepType === 'VARIABLE_UPDATE_STEP') {
      traceEvidenceSet.add('variable_updates');
      const pre = tryParseJson(pickField(r, ['ssot__PreStepVariableText__c', 'preVariables']));
      const post = tryParseJson(pickField(r, ['ssot__PostStepVariableText__c', 'postVariables']));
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
      pushObs(obs, traceCov);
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
      pushObs(obs, traceCov);
    } else {
      recordUnevaluatedStep(traceCov, stepType);
    }
  }

  for (const r of rawCategories) {
    traceCov.rowsRead += 1;
    traceEvidenceSet.add('guardrails');
    const rawId = pickStr(r, ['Id', 'id', 'contentCategoryId__c']) ?? `cat_${traceCov.rowsRead}`;
    const rawSess = pickStr(r, ['ssot__AiAgentSessionId__c', 'sessionId']);
    const category = pickStr(r, ['category__c', 'category', 'detectorName__c']) ?? 'safety_category';
    const score = pickNum(r, ['value__c', 'score__c', 'score']);
    const triggered = (score !== undefined && score >= 0.5) || pickBool(r, ['isDetected__c', 'triggered']) === true;
    if (!rawSess) continue;
    const meta = sessionMetaById.get(rawSess) ?? {
      sessionRef: pseudonymizer.pseudonymize(orgScope, dataSpace, 'sess', rawSess),
    };
    const ts = normalizeTimestamp(pickField(r, ['timestamp__c', 'timestamp']));
    const obs: GuardrailObservation = {
      kind: 'guardrail',
      sourceId: pseudonymizeSourceRef(pseudonymizer, orgScope, dataSpace, 'stdm_cat', rawId),
      sourceKind: 'traces',
      eventTime: ts.iso,
      timePrecision: ts.precision,
      provenance: 'STDM:GenAIContentCategory',
      orgScope,
      dataSpace,
      sessionRef: meta.sessionRef,
      agentName: meta.agentName,
      agentVersion: meta.agentVersion,
      channelType: meta.channelType,
      category,
      score,
      triggered,
      controlResponse: triggered ? 'blocked' : 'allowed',
    };
    pushObs(obs, traceCov);
  }

  const capabilities: SourceCapability[] = [];
  if (allowedSources.has('traces')) {
    capabilities.push({
      source: 'traces',
      format: 'stdm_json',
      schemaVersion: exportManifest?.schemaVersion ?? '1.0',
      dataSpace,
      availableEvidence: [...traceEvidenceSet],
      status: traceCov.filesRead === 0 ? 'unavailable' : traceCov.rowsRead === 0 ? 'no_rows' : 'available',
      ...(traceCov.filesRead === 0 ? { reasonCode: 'NO_TRACE_EXPORT_FILES' } : {}),
    });
  }
  if (allowedSources.has('otel') && otelCov.filesRead > 0) {
    capabilities.push({
      source: 'otel',
      format: 'otlp_json',
      schemaVersion: 'otlp-1.0',
      dataSpace,
      availableEvidence: ['action_steps'],
      status: otelCov.rowsRead > 0 ? 'available' : 'no_rows',
    });
  }
  if (allowedSources.has('events')) {
    capabilities.push({
      source: 'events',
      format: 'event_log_csv',
      schemaVersion: '1.0',
      supportedEventTypes: [...eventTypesObserved].sort(),
      availableEvidence: [...eventEvidenceSet],
      status: eventCov.filesRead === 0 ? 'unavailable' : eventCov.rowsRead === 0 ? 'no_rows' : 'available',
      ...(eventCov.filesRead === 0 ? { reasonCode: 'NO_EVENT_LOG_FILES' } : {}),
    });
  }

  return {
    orgScope,
    dataSpace,
    exportManifest,
    observations,
    turnInteractionsBySession,
    capabilities,
    sourceCoverage: [traceCov, ...(otelCov.filesRead > 0 ? [otelCov] : []), eventCov].filter((c) =>
      allowedSources.has(c.source)
    ),
    incompleteReasons,
  };
}
