/**
 * Core contracts for `sf agentsec monitor` (M1 — generic, org-agnostic reactive monitoring).
 *
 * Design invariants:
 * - Unknown or unavailable evidence stays explicitly `unknown` / `skipped` (never treated as clean).
 * - Raw message text, action payloads, record IDs, IPs, and tokens remain in short-lived memory only;
 *   persisted artifacts contain only allowlisted metadata and scoped HMAC pseudonyms.
 * - Suspected behavior, control response, execution status, and business impact are tracked separately.
 */

import type { Severity } from '../types.js';

export const MONITOR_SCHEMA_VERSION = '1.0';

export type MonitorSourceKind = 'traces' | 'otel' | 'events';

export type EvidenceClass =
  | 'session_metadata'
  | 'agent_attribution'
  | 'messages'
  | 'action_steps'
  | 'action_payloads'
  | 'llm_steps'
  | 'guardrails'
  | 'variable_updates'
  | 'api_events'
  | 'login_events';

export type ControlResponse = 'blocked' | 'allowed' | 'unknown';
export type ExecutionState = 'planned' | 'invoked' | 'succeeded' | 'failed' | 'unknown';
export type ImpactState = 'unknown' | 'verified' | 'reversed' | 'disputed';
export type DetectionConfidence = 'high' | 'medium' | 'low';

export interface SourceCapability {
  source: MonitorSourceKind;
  format: string;
  schemaVersion: string;
  dataSpace?: string;
  supportedEventTypes?: string[];
  availableEvidence: EvidenceClass[];
  accessibleRange?: { start?: string; end?: string };
  status: 'available' | 'no_rows' | 'inaccessible' | 'unsupported' | 'unavailable' | 'error';
  reasonCode?: string;
}

export interface ExportManifest {
  schemaVersion?: string;
  orgScope?: string;
  dataSpace?: string;
  format?: 'stdm_json' | 'otlp_json' | 'event_log_csv' | 'mixed';
  window?: { start?: string; end?: string };
  complete?: boolean;
  notes?: string[];
}

export interface BaseObservation {
  /** Stable scoped source identifier (e.g. `stdm:step:<hash>` or `elf:<fileId>:row:42`). */
  sourceId: string;
  sourceKind: MonitorSourceKind;
  /** Normalized ISO-8601 UTC timestamp, if parseable. */
  eventTime?: string;
  /** Original precision hint (e.g. `ms`, `s`, `day`, `unknown`). */
  timePrecision: 'ms' | 's' | 'day' | 'unknown';
  ingestionTime?: string;
  provenance: string;
  /** Explicit causal parent ID ONLY when non-placeholder and verified. */
  parentId?: string;
  /** Explicit sequence number ONLY when present and numeric. */
  sequence?: number;
  orgScope: string;
  dataSpace: string;
  /** Scoped HMAC pseudonymous references (never raw IDs). */
  sessionRef?: string;
  actorRef?: string;
  subjectRef?: string;
  operationRef?: string;
  requestRef?: string;
  /** Agent & version attribution ONLY when supported by source (never guessed from shared users). */
  agentName?: string;
  agentVersion?: string;
  channelType?: string;
  /** True when the same source row appeared multiple times in overlapping exports. */
  suspectedDuplicate?: boolean;
}

export interface MessageObservation extends BaseObservation {
  kind: 'message';
  direction: 'input' | 'output' | 'unknown';
  modality?: string;
  interactionRef?: string;
  /** Transient in-memory text ONLY — scrubbed before any persistence. */
  _transientText?: string;
  textLength: number;
}

export interface ActionInvocationObservation extends BaseObservation {
  kind: 'action_invocation';
  actionName: string;
  actionSubType?: string;
  topicName?: string;
  interactionRef?: string;
  execution: ExecutionState;
  hasError: boolean;
  /** Transient in-memory structured payloads ONLY — scrubbed before any persistence. */
  _transientInput?: unknown;
  _transientOutput?: unknown;
  hasStructuredOutput: boolean;
}

export interface LlmStepObservation extends BaseObservation {
  kind: 'llm_step';
  interactionRef?: string;
  gatewayRequestRef?: string;
  topicName?: string;
  piiMaskingEnabled?: boolean;
  inputSafetyEnabled?: boolean;
  outputSafetyEnabled?: boolean;
  totalTokens?: number;
}

export interface GuardrailObservation extends BaseObservation {
  kind: 'guardrail';
  interactionRef?: string;
  category?: string;
  score?: number;
  triggered: boolean;
  controlResponse: ControlResponse;
}

export interface VariableUpdateObservation extends BaseObservation {
  kind: 'variable_update';
  interactionRef?: string;
  changedKeys: string[];
}

export interface SessionEndObservation extends BaseObservation {
  kind: 'session_end';
  endType?: string;
}

export interface ApiEventObservation extends BaseObservation {
  kind: 'api_event';
  eventType: string;
  httpMethod?: string;
  apiFamily?: string;
  entityName?: string;
  statusCode?: number;
  rowIndex: number;
  fileId: string;
}

export interface LoginEventObservation extends BaseObservation {
  kind: 'login_event';
  eventType: string;
  /** Strictly allowlisted uppercase status code (or 'UNKNOWN'). */
  status: string;
  outcome: 'success' | 'failure' | 'challenge' | 'other' | 'unknown';
  isFailure: boolean;
  isChallenge: boolean;
  rowIndex: number;
  fileId: string;
}

export type MonitorObservation =
  | MessageObservation
  | ActionInvocationObservation
  | LlmStepObservation
  | GuardrailObservation
  | VariableUpdateObservation
  | SessionEndObservation
  | ApiEventObservation
  | LoginEventObservation;

export interface SessionTimeline {
  orgScope: string;
  dataSpace: string;
  sessionRef: string;
  agentName?: string;
  agentVersion?: string;
  channelType?: string;
  startTime?: string;
  endTime?: string;
  hasEndMarker: boolean;
  observations: MonitorObservation[];
  availableEvidence: EvidenceClass[];
  orderingAmbiguities: number;
  missingStepTurns: number;
  truncated: boolean;
}

export interface EvidenceProjection {
  operationRef?: string;
  evidenceId: string;
  sourceId: string;
  sourceKind: MonitorSourceKind;
  eventTime?: string;
  sessionRef?: string;
  actorRef?: string;
  agentName?: string;
  agentVersion?: string;
  channelType?: string;
  actionName?: string;
  category?: string;
  details: Record<string, string | number | boolean>;
}

export interface MonitorDetection {
  id: string;
  ruleId: string;
  ruleVersion: string;
  relatedAuditRules: string[];
  title: string;
  severity: Severity;
  confidence: DetectionConfidence;
  controlResponse: ControlResponse;
  execution: ExecutionState;
  impact: ImpactState;
  scope: 'session' | 'org';
  orgScope: string;
  dataSpace: string;
  agentName?: string;
  agentVersion?: string;
  channelType?: string;
  sessionRef?: string;
  actorRef?: string;
  firstSeen?: string;
  lastSeen?: string;
  observed: string;
  expected: string;
  uncertainty: string;
  alternatives: string[];
  evidenceIds: string[];
  remediation: string;
}

export interface RuleCoverage {
  ruleId: string;
  ruleVersion: string;
  requiredEvidence: EvidenceClass[];
  eligible: number;
  evaluated: number;
  skipped: number;
  findings: number;
  skipReasons: Record<string, number>;
}

/**
 * Session Tracing step types that are recognized but that no rule evaluates. They are counted in coverage so
 * that they are never dropped silently. Any type outside this list and the evaluated types is a coverage gap.
 */
const UNEVALUATED_STEP_TYPES: ReadonlySet<string> = new Set([
  'CLASSIFIER_STEP',
  'RELATED_AGENT_STEP',
  'TOPIC_STEP',
  'TRANSITION_STEP',
]);

/** Records a step that no rule evaluates. Unrecognized type names are only counted, never retained. */
export function recordUnevaluatedStep(cov: SourceCoverage, stepType: string): void {
  if (UNEVALUATED_STEP_TYPES.has(stepType)) {
    const counts = (cov.unevaluatedStepTypes ??= {});
    counts[stepType] = (counts[stepType] ?? 0) + 1;
  } else {
    cov.unrecognizedSteps = (cov.unrecognizedSteps ?? 0) + 1;
  }
}

export interface SourceCoverage {
  source: MonitorSourceKind;
  filesRead: number;
  rowsRead: number;
  rowsSkipped: number;
  malformedRows: number;
  duplicateRows: number;
  truncated: boolean;
  errors: string[];
  /** Event log files left unread at a scan limit, by event type. Reported as a coverage gap. */
  unreadEventFiles?: Record<string, number>;
  /** Row counts for recognized step types that no rule evaluates. */
  unevaluatedStepTypes?: Record<string, number>;
  /** Rows whose step type is not recognized. Reported as a coverage gap. */
  unrecognizedSteps?: number;
}

export interface MonitorCoverage {
  requestedWindow?: { start?: string; end?: string };
  observedWindow?: { start?: string; end?: string };
  complete: boolean;
  incompleteReasons: string[];
  capabilities: SourceCapability[];
  sources: SourceCoverage[];
  rules: RuleCoverage[];
  totalSessions: number;
  totalOrgEvents: number;
}

export interface MonitorRunManifest {
  schemaVersion: string;
  pluginVersion: string;
  createdAt: string;
  mode: 'offline_export' | 'live_historical' | 'single_session';
  orgScope: string;
  dataSpace: string;
  pseudonymKeyId: string;
  policyDigest: string;
  window?: { start?: string; end?: string };
  activeRules: string[];
  complete: boolean;
  alertThresholdReached: boolean;
  artifactChecksums: Record<string, string>;
}

export interface MonitorScanResult {
  manifest: MonitorRunManifest;
  coverage: MonitorCoverage;
  incidents: MonitorDetection[];
  evidence: EvidenceProjection[];
  outputDir?: string;
  htmlReportPath?: string;
  riskReportPath?: string;
}

const SENTINEL_VALUES = new Set(['', 'not_set', 'null', 'undefined', 'none', 'n/a']);

/**
 * Normalizes Salesforce Data 360 / EventLogFile placeholder values (notably `'NOT_SET'`)
 * to `undefined` so detectors never mistake sentinel strings for populated fields.
 */
export function normalizeSentinel(value: unknown): string | undefined {
  if (value === null || value === undefined) return undefined;
  const s = String(value).trim();
  if (!s || SENTINEL_VALUES.has(s.toLowerCase())) return undefined;
  return s;
}

/**
 * Parses an ISO-8601 or Salesforce timestamp into canonical UTC ISO string + precision.
 */
export function normalizeTimestamp(
  raw: unknown
): { iso?: string; precision: 'ms' | 's' | 'day' | 'unknown' } {
  const s = normalizeSentinel(raw);
  if (!s) return { precision: 'unknown' };
  // Salesforce EventLogFile compact timestamp: YYYYMMDDHHMMSS.sss (e.g. 20261218010203.456)
  const compact = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d{1,3}))?$/.exec(s);
  if (compact) {
    const ms = (compact[7] ?? '000').padEnd(3, '0');
    const iso = `${compact[1]}-${compact[2]}-${compact[3]}T${compact[4]}:${compact[5]}:${compact[6]}.${ms}Z`;
    const d = new Date(iso);
    if (!Number.isNaN(d.getTime())) {
      return { iso: d.toISOString(), precision: compact[7] ? 'ms' : 's' };
    }
  }
  const normalized = s.replace(/([+-]\d{2})(\d{2})$/, '$1:$2');
  const d = new Date(normalized);
  if (Number.isNaN(d.getTime())) return { precision: 'unknown' };
  const precision: 'ms' | 's' | 'day' =
    /^\d{4}-\d{2}-\d{2}$/.test(s)
      ? 'day'
      : /\.\d{1,6}/.test(s)
        ? 'ms'
        : 's';
  return { iso: d.toISOString(), precision };
}
