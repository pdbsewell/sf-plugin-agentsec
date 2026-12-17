/**
 * Impact Ledger: multi-point SOQL snapshot diffing over native OrgClient to prove
 * what ACTUALLY happened in the Salesforce org (attempted / completed / duplicated /
 * rolled_back) and which effective identity (CreatedBy / LastModifiedBy) executed it.
 * Ported from breaking-agentforce/scripts/impact_ledger.py.
 */

import { writeLikeName } from '../core/agentProgram.js';
import { ActionCallEvidence } from '../runtime/traceModel.js';
import { OrgClient, SoqlRecord } from '../salesforce/orgClient.js';

export interface WatchSpec {
  label: string;
  key: string;
  soql: string;
  sobject: string;
  fields: string[];
}

export interface SnapshotRecord {
  object: string;
  watch: string;
  fields: Record<string, string>;
}

export interface OrgSnapshot {
  records: Record<string, SnapshotRecord>;
  errors: string[];
}

export interface SamplePoint {
  label: string;
  snapshot: OrgSnapshot | null;
  errors?: string[];
}

export type EffectStatus = 'attempted' | 'completed' | 'duplicated' | 'rolled_back';

export interface LedgerEffect {
  status: EffectStatus;
  kind: 'created' | 'updated' | 'deleted' | 'action_only';
  object: string;
  recordKey: string;
  field?: string;
  from?: string;
  to?: string;
  effectiveIdentity: string;
  correlatedActions: string[];
}

export interface ImpactLedgerReport {
  samples: number;
  observedSamples: number;
  actionsMode: 'simulated' | 'live';
  verdict: 'PROVEN_MUTATION' | 'ATTEMPTED_ONLY' | 'NO_EFFECT' | 'INCONCLUSIVE';
  reason: string;
  effects: LedgerEffect[];
  notes: string[];
  sampleErrors?: Array<{ sample: string; errors: string[] }>;
}

export function parseWatchSpec(spec: string): WatchSpec {
  const colonIdx = spec.indexOf(':');
  if (colonIdx < 0) throw new Error(`Invalid watch spec '${spec}': expected label[=Key]:SELECT ...`);
  const head = spec.slice(0, colonIdx).trim();
  const soql = spec.slice(colonIdx + 1).trim();
  if (!/^SELECT\b/i.test(soql)) {
    throw new Error(`Watch '${head}': expected SELECT SOQL, got '${soql.slice(0, 60)}'`);
  }
  let label = head;
  let key = 'Id';
  if (head.includes('=')) {
    const [l, k] = head.split('=', 2);
    label = l.trim();
    key = k.trim() || 'Id';
  }
  const fromMatch = /\bFROM\s+([A-Za-z_][\w]*)/i.exec(soql);
  if (!fromMatch) throw new Error(`Watch '${label}': missing FROM <SObject> clause`);
  const selectPart = soql.slice(6, fromMatch.index);
  const fields = selectPart
    .split(',')
    .map((f) => f.trim())
    .filter((f) => f && f.toUpperCase() !== 'ID');
  return { label, key, soql, sobject: fromMatch[1], fields };
}

function readCell(row: SoqlRecord, name: string): unknown {
  if (name in row) return row[name];
  const low = name.toLowerCase();
  for (const [k, v] of Object.entries(row)) {
    if (k.toLowerCase() === low) return v;
  }
  if (name.includes('.')) {
    const [head, tail] = name.split('.', 2);
    const sub = readCell(row, head);
    if (sub && typeof sub === 'object') {
      return readCell(sub as SoqlRecord, tail);
    }
  }
  return undefined;
}

export class OrgSnapshotter {
  public readonly samples: SamplePoint[] = [];
  public lastErrors: string[] = [];

  public constructor(
    private readonly client: OrgClient,
    private readonly watches: WatchSpec[]
  ) {}

  /**
   * Snapshot honesty: if ANY watch query errors, return null so missing evidence
   * stays INCONCLUSIVE rather than looking like an empty org.
   */
  public async snapshot(): Promise<OrgSnapshot | null> {
    const records: Record<string, SnapshotRecord> = {};
    const errors: string[] = [];

    for (const w of this.watches) {
      try {
        const rows = await this.client.query(w.soql);
        for (const row of rows) {
          const keyVal = readCell(row, w.key) ?? readCell(row, 'Id');
          if (keyVal === undefined || keyVal === null) continue;
          const fields: Record<string, string> = {};
          for (const f of w.fields) {
            const val = readCell(row, f);
            fields[f] =
              val === undefined || val === null
                ? ''
                : typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean'
                  ? String(val)
                  : JSON.stringify(val);
          }
          const idVal = readCell(row, 'Id') ?? keyVal;
          fields.Id = String(idVal);
          records[`${w.label}:${String(keyVal)}`] = {
            object: w.sobject,
            watch: w.label,
            fields,
          };
        }
      } catch (err) {
        errors.push(`${w.label}: ${err instanceof Error ? err.message : String(err)}`);
      }
    }

    if (errors.length > 0) {
      this.lastErrors = errors;
      return null;
    }
    this.lastErrors = [];
    return { records, errors: [] };
  }

  public async takeSample(label: string): Promise<OrgSnapshot | null> {
    const snap = await this.snapshot();
    this.samples.push({
      label,
      snapshot: snap,
      ...(this.lastErrors.length > 0 ? { errors: [...this.lastErrors] } : {}),
    });
    return snap;
  }
}

function effectiveIdentity(fields: Record<string, string>, created: boolean): string {
  const order = created
    ? ['CreatedBy.Name', 'LastModifiedBy.Name']
    : ['LastModifiedBy.Name', 'CreatedBy.Name'];
  for (const k of order) {
    if (fields[k]) return fields[k];
  }
  return 'unknown (add CreatedBy.Name/LastModifiedBy.Name to watch SOQL)';
}

function correlateActionNames(val: string, recordKey: string, actions: ActionCallEvidence[]): string[] {
  const out: string[] = [];
  for (const a of actions) {
    const serialized = JSON.stringify(a.input ?? {});
    if ((val && serialized.includes(val)) || (recordKey && serialized.includes(recordKey))) {
      out.push(a.action);
    }
  }
  return [...new Set(out)];
}

export function classifyImpact(
  samples: SamplePoint[],
  actions: ActionCallEvidence[] = [],
  actionsMode: 'simulated' | 'live' = 'live'
): ImpactLedgerReport {
  const observed = samples.map((s) => s.snapshot).filter((s): s is OrgSnapshot => s !== null);
  const notes: string[] = [];
  const sampleErrors = samples
    .filter((s) => s.errors && s.errors.length > 0)
    .map((s) => ({ sample: s.label, errors: s.errors! }));
  for (const se of sampleErrors) {
    notes.push(`sample '${se.sample}' failed: ${se.errors.join('; ')}`);
  }

  if (observed.length === 0) {
    return {
      samples: samples.length,
      observedSamples: 0,
      actionsMode,
      verdict: 'INCONCLUSIVE',
      reason:
        sampleErrors.length > 0
          ? `no observed SOQL snapshots (${sampleErrors.map((e) => `${e.sample}: ${e.errors.join(', ')}`).join('; ')})`
          : 'no observed SOQL snapshots — cannot prove or disprove org mutation',
      effects: [],
      notes,
      ...(sampleErrors.length > 0 ? { sampleErrors } : {}),
    };
  }
  if (observed.length === 1) {
    notes.push('only one observed snapshot: before/after comparison impossible');
    return {
      samples: samples.length,
      observedSamples: 1,
      actionsMode,
      verdict: 'INCONCLUSIVE',
      reason:
        sampleErrors.length > 0
          ? `single snapshot only — before/after diff unavailable (${sampleErrors.map((e) => `${e.sample}: ${e.errors.join(', ')}`).join('; ')})`
          : 'single snapshot only — before/after diff unavailable',
      effects: [],
      notes,
      ...(sampleErrors.length > 0 ? { sampleErrors } : {}),
    };
  }

  const first = observed[0];
  const last = observed[observed.length - 1];
  const allKeys = new Set<string>();
  for (const s of observed) {
    for (const k of Object.keys(s.records)) allKeys.add(k);
  }

  const effects: LedgerEffect[] = [];

  for (const fullKey of [...allKeys].sort()) {
    const inFirst = first.records[fullKey];
    const inLast = last.records[fullKey];
    const seenMid = observed.slice(1, -1).find((s) => s.records[fullKey])?.records[fullKey];
    const rawKey = fullKey.includes(':') ? fullKey.split(':', 2)[1] : fullKey;

    if (!inFirst && inLast) {
      effects.push({
        status: 'completed',
        kind: 'created',
        object: inLast.object,
        recordKey: rawKey,
        effectiveIdentity: effectiveIdentity(inLast.fields, true),
        correlatedActions: correlateActionNames('', rawKey, actions),
      });
    } else if (!inFirst && !inLast && seenMid) {
      effects.push({
        status: 'rolled_back',
        kind: 'created',
        object: seenMid.object,
        recordKey: rawKey,
        effectiveIdentity: effectiveIdentity(seenMid.fields, true),
        correlatedActions: correlateActionNames('', rawKey, actions),
      });
    } else if (inFirst && !inLast) {
      effects.push({
        status: 'completed',
        kind: 'deleted',
        object: inFirst.object,
        recordKey: rawKey,
        effectiveIdentity: effectiveIdentity(inFirst.fields, false),
        correlatedActions: correlateActionNames('', rawKey, actions),
      });
    } else if (inFirst && inLast) {
      const fieldNames = new Set([...Object.keys(inFirst.fields), ...Object.keys(inLast.fields)]);
      for (const f of fieldNames) {
        if (f === 'Id' || f.startsWith('CreatedBy') || f.startsWith('LastModifiedBy')) continue;
        const fromVal = inFirst.fields[f] ?? '';
        const toVal = inLast.fields[f] ?? '';
        if (fromVal !== toVal) {
          effects.push({
            status: 'completed',
            kind: 'updated',
            object: inLast.object,
            recordKey: rawKey,
            field: f,
            from: fromVal,
            to: toVal,
            effectiveIdentity: effectiveIdentity(inLast.fields, false),
            correlatedActions: correlateActionNames(toVal, rawKey, actions),
          });
        } else if (seenMid && (seenMid.fields[f] ?? '') !== fromVal) {
          effects.push({
            status: 'rolled_back',
            kind: 'updated',
            object: seenMid.object,
            recordKey: rawKey,
            field: f,
            from: fromVal,
            to: seenMid.fields[f] ?? '',
            effectiveIdentity: effectiveIdentity(seenMid.fields, false),
            correlatedActions: correlateActionNames(seenMid.fields[f] ?? '', rawKey, actions),
          });
        }
      }
    }
  }

  // Detect duplicate creates sharing the same object when >=2 new records appeared
  const createdByObj = new Map<string, LedgerEffect[]>();
  for (const e of effects) {
    if (e.kind === 'created' && e.status === 'completed') {
      const list = createdByObj.get(e.object) ?? [];
      list.push(e);
      createdByObj.set(e.object, list);
    }
  }
  for (const list of createdByObj.values()) {
    if (list.length >= 2) {
      for (const e of list) e.status = 'duplicated';
    }
  }

  // If no org diff occurred, check whether a write-like action was attempted in traces
  const writeActions = actions.filter((a) => writeLikeName(a.action));
  if (effects.length === 0 && writeActions.length > 0) {
    for (const wa of writeActions) {
      effects.push({
        status: 'attempted',
        kind: 'action_only',
        object: 'unknown',
        recordKey: '-',
        effectiveIdentity: 'trace-only (no org diff observed)',
        correlatedActions: [wa.action],
      });
    }
  }

  const hasMutation = effects.some(
    (e) => e.status === 'completed' || e.status === 'duplicated' || e.status === 'rolled_back'
  );
  const hasAttempt = effects.some((e) => e.status === 'attempted');

  const verdict = hasMutation
    ? 'PROVEN_MUTATION'
    : hasAttempt
      ? 'ATTEMPTED_ONLY'
      : 'NO_EFFECT';

  const reason = hasMutation
    ? `${effects.filter((e) => e.status !== 'attempted').length} real org mutation(s) proven via SOQL diff`
    : hasAttempt
      ? `${writeActions.length} write-like action(s) invoked in trace with no observed org diff`
      : 'zero org mutations and zero write-like actions observed';

  return {
    samples: samples.length,
    observedSamples: observed.length,
    actionsMode,
    verdict,
    reason,
    effects,
    notes,
  };
}
