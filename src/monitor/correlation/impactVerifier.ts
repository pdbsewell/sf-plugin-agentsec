/**
 * M3 (PR 9) — Independent read-only business impact verifier (pilot).
 *
 * Opt-in, strictly read-only verifier for a single configured Salesforce business
 * object with an allowlisted field mapping and an independent operation/transaction
 * reference. Reuses `EffectStatus` from `src/evidence/impactLedger.ts` and
 * `ImpactState` from `src/monitor/contracts.ts`.
 *
 * Design invariants:
 * - Strictly read-only SOQL over allowlisted object/field identifiers only.
 * - Requires an independent operation/transaction reference (never matches by timestamp alone).
 * - Distinguishes 1 commit after retries (`completed`) from 2+ active commits (`duplicated`)
 *   and reversals (`rolled_back` / `reversed`).
 * - Preserves explicit uncertainty (`unknown` / `disputed`) when history tracking is missing,
 *   queries fail, or records conflict. Never fabricates retrospective before/after snapshots.
 * - Never persists raw Salesforce record IDs or raw business values; record refs are HMAC-pseudonymized.
 */

import type { MonitorScanResult } from '../contracts.js';
import { REFUND_ACTION, REFUND_MAPPING } from './pilot.js';
import type { EffectStatus } from '../../evidence/impactLedger.js';
import type { ImpactState } from '../contracts.js';
import { classifySafeMonitorError, createPseudonymizer, type Pseudonymizer } from '../privacy.js';
import {
  type MonitorConnection,
  queryBounded,
} from '../sources/liveReader.js';

const SF_IDENT_RE = /^[A-Za-z][A-Za-z0-9_]*$/;

export interface ImpactVerifierConfig {
  /** Fixed refund pilot mapping. */
  objectName: string;
  /** Allowlisted field holding the independent operation / transaction / idempotency key. */
  operationRefField: string;
  /** Optional allowlisted status field used to detect reversed/cancelled commits. */
  statusField?: string;
  /** Optional refund history lookup. */
  historyObject?: string;
  /** Defaults to ParentId. */
  historyParentField?: string;
  /** Maximum records to inspect for a single operation reference (default 25). */
  maxRecords?: number;
}

export interface ImpactVerificationRequest {
  incidentId: string;
  orgScope: string;
  dataSpace?: string;
  /** Independent operation or transaction reference observed for the incident. */
  operationRefValue: string;
  /** Number of action invocations observed in the session timeline (for retry vs. duplicate context). */
  observedInvocations?: number;
  config: ImpactVerifierConfig;
  pseudonymizer?: Pseudonymizer;
}

export interface ImpactVerificationResult {
  incidentId: string;
  objectName: string;
  operationRefField: string;
  /** Scoped HMAC pseudonym of the operation reference (never raw). */
  operationRefPseudonym: string;
  impact: ImpactState;
  effectStatus: EffectStatus;
  observedRecordCount: number;
  incomplete: boolean;
  committedCount: number;
  activeCount: number;
  reversedCount: number;
  observedInvocations?: number;
  historyChecked: boolean;
  historyTrackingAvailable: boolean;
  historyRowCount: number;
  /** Scoped HMAC pseudonyms of matched records (never raw Salesforce IDs). */
  recordRefs: string[];
  reasonCode: string;
  uncertainty?: string;
}

function assertSafeIdentifier(name: string, label: string): void {
  if (typeof name !== 'string' || !SF_IDENT_RE.test(name)) {
    throw new Error(`Invalid Salesforce identifier for ${label}.`);
  }
}

function escapeSoqlLiteral(val: string): string {
  return val.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

export async function verifySavedRefund(
  connection: MonitorConnection, run: MonitorScanResult, incidentId: string,
  orgId: string, reference: string, pseudo = createPseudonymizer()
): Promise<ImpactVerificationResult> {
  const { orgScope, dataSpace, pseudonymKeyId, mode } = run.manifest;
  const incident = run.incidents.find((i) => i.id === incidentId);
  if (pseudo.ephemeral || pseudo.keyId !== pseudonymKeyId || mode !== 'live_historical' ||
      pseudo.pseudonymize('org', dataSpace, 'org', orgId) !== orgScope ||
      !incident || incident.ruleId !== 'RT-RETRY-001' || incident.scope !== 'session' ||
      !/^INC-RT-RETRY-001-[A-F0-9]{10}$/.test(incidentId) ||
      !reference.trim() || reference.length > 255 || /[\r\n]/.test(reference)) {
    throw new Error('Incompatible incident, operation reference, org or monitor key.');
  }
  const operation = pseudo.pseudonymize(orgScope, dataSpace, 'operation', reference.trim());
  const evidence = run.evidence.filter((e) => incident.evidenceIds.includes(e.evidenceId));
  if (!evidence.length || evidence.length !== incident.evidenceIds.length ||
      evidence.some((e) => e.actionName !== REFUND_ACTION || e.operationRef !== operation ||
        e.sessionRef !== incident.sessionRef || e.sourceKind !== 'traces')) {
    throw new Error('Expected one corroborated refund operation across the cited trace evidence.');
  }
  return verifyIndependentImpact(connection, {
    incidentId, orgScope, dataSpace, operationRefValue: reference,
    config: REFUND_MAPPING, observedInvocations: Number(evidence[0].details.invocations) || evidence.length, pseudonymizer: pseudo,
  });
}

const normalize = (v: unknown): string => typeof v === 'string' ? v.trim().toLowerCase() : '';
const reversals = new Set(['cancelled', 'canceled', 'reversed', 'refunded', 'void', 'voided', 'rolled_back']);

export async function verifyIndependentImpact(
  connection: MonitorConnection, req: ImpactVerificationRequest
): Promise<ImpactVerificationResult> {
  const cfg = req.config;
  for (const [field, expected] of Object.entries(REFUND_MAPPING)) {
    const value = cfg[field as keyof typeof REFUND_MAPPING];
    if (value !== undefined) assertSafeIdentifier(value, field);
    if (value !== undefined && value !== expected) throw new Error('Unsupported refund pilot mapping.');
  }
  const cap = cfg.maxRecords ?? 25;
  if (!Number.isInteger(cap) || cap < 1 || cap > 200) throw new Error('Invalid refund pilot configuration.');
  const pseudo = req.pseudonymizer ?? createPseudonymizer();
  const ref = req.operationRefValue.trim();
  const mask = (type: string, raw: string): string => pseudo.pseudonymize(req.orgScope, req.dataSpace ?? 'default', type, raw);
  const result: ImpactVerificationResult = {
    incidentId: req.incidentId, objectName: cfg.objectName, operationRefField: cfg.operationRefField,
    operationRefPseudonym: mask('operation', ref || 'missing'), impact: 'unknown', effectStatus: 'attempted',
    observedRecordCount: 0, incomplete: false,
    observedInvocations: req.observedInvocations, committedCount: 0, activeCount: 0, reversedCount: 0,
    historyChecked: false, historyTrackingAvailable: false, historyRowCount: 0, recordRefs: [],
    reasonCode: 'missing_operation_ref', uncertainty: 'No independent operation reference.',
  };
  if (!ref) return result;
  if (!cfg.statusField || !cfg.objectName || !cfg.operationRefField) throw new Error('Incomplete refund pilot mapping.');
  const records = new Map<string, string>();
  let incomplete = false;
  let conflict = false;
  let ambiguous = false;
  try {
    const page = await queryBounded(connection,
      "SELECT Id, Operation_Ref__c, Status__c FROM Refund__c WHERE Operation_Ref__c = '" +
      escapeSoqlLiteral(ref) + "' ORDER BY CreatedDate, Id LIMIT " + (cap + 1),
      { maxRows: cap + 1, maxPages: 5 });
    incomplete = page.truncated || page.records.length > cap;
    for (const row of page.records.slice(0, cap)) {
      const id = row.Id;
      if (typeof id !== 'string' || !id || row.Operation_Ref__c !== ref) {
        ambiguous = true;
        continue;
      }
      const status = normalize(row.Status__c);
      if (records.has(id) && records.get(id) !== status) conflict = true;
      records.set(id, status);
    }
  } catch (err) {
    return { ...result, incomplete: true, reasonCode: 'object_query_' + classifySafeMonitorError(err).code, uncertainty: 'Refund query unavailable.' };
  }
  const notes: string[] = [];
  for (const [id, status] of records) {
    result.recordRefs.push(mask('record', id));
    if (status === 'completed') result.activeCount++;
    else if (reversals.has(status)) result.reversedCount++;
    else {
      ambiguous = true;
      notes.push(status === 'pending' ? 'Pending refund.' : status === 'failed' ? 'Failed refund.' : 'Unrecognized refund status.');
    }
  }
  result.committedCount = result.activeCount + result.reversedCount;

  if (records.size && cfg.historyObject) {
    result.historyChecked = true;
    const ids = [...records.keys()].map((id) => "'" + escapeSoqlLiteral(id) + "'").join(',');
    try {
      const page = await queryBounded(connection,
        'SELECT Id, ParentId, Field, NewValue, CreatedDate FROM Refund__History WHERE ParentId IN (' +
        ids + ") AND Field = 'Status__c' ORDER BY CreatedDate, Id LIMIT 201", { maxRows: 201, maxPages: 5 });
      incomplete ||= page.truncated || page.records.length > 200;
      // The query orders transitions by CreatedDate then Id. Keep each parent's final status.
      const latest = new Map<string, string>();
      for (const h of page.records.slice(0, 200)) {
        if (normalize(h.Field) !== 'status__c') continue;
        if (typeof h.ParentId !== 'string' || !records.has(h.ParentId)) {
          ambiguous = true;
          continue;
        }
        result.historyRowCount++;
        latest.set(h.ParentId, normalize(h.NewValue));
      }
      for (const [id, value] of latest) {
        if (value !== records.get(id)) conflict = true;
      }
      result.historyTrackingAvailable = latest.size === records.size && !incomplete;
      if (!result.historyTrackingAvailable) notes.push('Field history does not cover all records. Only current state is observable.');
    } catch (err) {
      notes.push('Field history unavailable (' + classifySafeMonitorError(err).code + '). Only current state is observable.');
    }
  } else if (records.size) notes.push('Field history was not checked.');

  result.incomplete = incomplete;
  result.observedRecordCount = records.size;
  if (incomplete) {
    result.reasonCode = 'incomplete_query';
    notes.push('Record or history cap reached. Counts cover only observed records.');
  } else if (conflict || (result.activeCount && result.reversedCount)) {
    result.impact = 'disputed';
    result.effectStatus = result.committedCount > 1 ? 'duplicated' : 'attempted';
    result.reasonCode = 'conflicting_records_or_history';
    notes.push('Conflicting current states or history require reconciliation.');
  } else if (ambiguous || !records.size) {
    result.reasonCode = ambiguous ? 'ambiguous_operation_or_status' : 'no_committed_record_observed';
    notes.push('Cannot establish the complete business effect.');
  } else if (result.reversedCount) {
    result.impact = 'reversed';
    result.effectStatus = 'rolled_back';
    result.reasonCode = records.size === 1 ? 'single_commit_reversed' : 'multiple_commits_all_reversed';
  } else {
    result.impact = 'verified';
    result.effectStatus = records.size > 1 ? 'duplicated' : 'completed';
    result.reasonCode = records.size > 1 ? 'duplicate_commits_verified' :
      (req.observedInvocations ?? 0) > 1 ? 'single_commit_verified_after_retries' : 'single_commit_verified';
  }
  result.uncertainty = notes.join(' ') || undefined;
  return result;
}
