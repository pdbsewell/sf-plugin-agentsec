/**
 * AXJ-F3 (T09 + FLOW-2): Elevated Flow & Subflow Data-Flow Auditor.
 *
 * Parses Salesforce Flow XML (zero external XML parser / no XXE entity expansion),
 * evaluates structured filter predicates & Boolean filter logic (rejecting NotEqualTo,
 * OR-bypassed branches, and untrusted caller inputs), resolves `<inputReference>` writes
 * through prior lookups, and aggregates findings deterministically across subflow graphs.
 */

import fs from 'node:fs';
import path from 'node:path';
import { flowFix } from '../core/fixAdvice.js';
import { AuditGap, Finding, SEVERITY_RANK } from '../types.js';

export type FlowRunMode =
  | 'SystemModeWithoutSharing'
  | 'SystemModeWithSharing'
  | 'DefaultMode'
  | 'unknown';

export interface FlowFilterPredicate {
  field: string;
  operator: string;
  elementReference?: string;
  stringValue?: string;
}

export interface FlowLookupNode {
  name: string;
  object: string;
  outputReference?: string;
  filterLogic: string;
  filters: FlowFilterPredicate[];
  filterFields: string[];
  queriedFields: string[];
  storeOutputAutomatically: boolean;
  hasOwnershipFilter: boolean;
}

export interface FlowWriteNode {
  kind: 'create' | 'update' | 'delete';
  name: string;
  object: string;
  inputReference?: string;
  filterLogic: string;
  filters: FlowFilterPredicate[];
  filterFields: string[];
  hasOwnershipFilter: boolean;
  /** What to do when no ownership filter limits it. */
  fix?: string;
}

export interface ParsedFlowGraph {
  name: string;
  file: string;
  runInMode: FlowRunMode;
  inputVars: string[];
  outputVars: string[];
  lookups: FlowLookupNode[];
  writes: FlowWriteNode[];
  subflows: string[];
}

const UNFILTERED_WRITE_FIX =
  'Run the Flow in user context or enforce a mandatory trusted ownership equality filter before updating or deleting records.';
const OWNERSHIP_FIELD_RE =
  /^(?:OwnerId|ContactId|AccountId|UserId|CreatedById|CustomerId|SubscriberKey|WhoId)$/i;
const TRUSTED_SYSTEM_SUBJECT_RE = /^\$User\.(?:Id|ContactId|AccountId|Username|Email)$/i;
const TRUSTED_INTERNAL_SUBJECT_RE = /(?:^|_)(?:verified|linked|authenticated)_(?:user|contact|account|owner|customer)_?id$/i;
const SENSITIVE_FIELD_RE =
  /(?:email|phone|mobile|ssn|social|tax|tin|tfn|credit|card|cvv|iban|bank|accountnumber|routing|salary|compensation|dob|birthdate|passport|license|secret|token|password|address|street|postal)/i;

export function extractBlocks(xml: string, tag: string): string[] {
  const re = new RegExp(`<${tag}\\b[^>]*>([\\s\\S]*?)<\\/${tag}>`, 'gi');
  const out: string[] = [];
  let m: RegExpExecArray | null;
  while ((m = re.exec(xml)) !== null) {
    out.push(m[1]);
  }
  return out;
}

export function extractFirstTag(xml: string, tag: string): string | undefined {
  const m = new RegExp(`<${tag}\\b[^>]*>([^<]*)<\\/${tag}>`, 'i').exec(xml);
  return m ? m[1].trim() : undefined;
}

export function extractAllTags(xml: string, tag: string): string[] {
  const re = new RegExp(`<${tag}\\b[^>]*>([^<]*)<\\/${tag}>`, 'gi');
  const out: string[] = [];
  let m: RegExpExecArray | null;
  while ((m = re.exec(xml)) !== null) {
    const val = m[1].trim();
    if (val) out.push(val);
  }
  return out;
}

/**
 * T09: Evaluates whether a set of Flow filters + filterLogic enforces a trustworthy
 * ownership constraint on every qualifying branch.
 * - Rejects `NotEqualTo` and non-equality operators
 * - Rejects raw caller `isInput` variables (even with misleading names)
 * - Rejects `or` filter logic unless every branch enforces trusted ownership
 */
export function hasTrustworthyOwnershipPredicate(
  filters: FlowFilterPredicate[],
  filterLogic: string,
  inputVarSet: Set<string>
): boolean {
  if (filters.length === 0) return false;

  const isTrustedEq = (f: FlowFilterPredicate): boolean => {
    if (f.operator.toLowerCase() !== 'equalto') return false;
    if (!OWNERSHIP_FIELD_RE.test(f.field)) return false;
    const ref = (f.elementReference ?? '').trim();
    if (!ref) return false;
    // Direct $User.* global reference is trusted
    if (TRUSTED_SYSTEM_SUBJECT_RE.test(ref)) return true;
    // Any caller-supplied Flow input variable is untrusted (even if named verifiedOwnerId)
    const rootVar = ref.split('.')[0].toLowerCase();
    if (inputVarSet.has(rootVar)) return false;
    return TRUSTED_INTERNAL_SUBJECT_RE.test(ref);
  };

  const logic = (filterLogic || 'and').trim().toLowerCase();
  if (logic === 'and') {
    return filters.some(isTrustedEq);
  }
  if (logic === 'or') {
    return filters.every(isTrustedEq);
  }
  // Custom logic (e.g. "1 OR 2", "(1 AND 2) OR 3"): conservatively require no top-level OR bypass
  if (/\bor\b/i.test(logic)) {
    return filters.every(isTrustedEq);
  }
  return filters.some(isTrustedEq);
}

function parseFilters(block: string): FlowFilterPredicate[] {
  const out: FlowFilterPredicate[] = [];
  for (const fb of extractBlocks(block, 'filters')) {
    const field = extractFirstTag(fb, 'field') ?? '';
    const operator = extractFirstTag(fb, 'operator') ?? 'EqualTo';
    const elementReference = extractFirstTag(fb, 'elementReference');
    const stringValue = extractFirstTag(fb, 'stringValue');
    if (field) {
      out.push({
        field,
        operator,
        ...(elementReference ? { elementReference } : {}),
        ...(stringValue ? { stringValue } : {}),
      });
    }
  }
  return out;
}

export function parseFlowXmlGraph(xml: string, filePath: string): ParsedFlowGraph {
  const name = path.basename(filePath).replace(/\.flow-meta\.xml$/i, '');
  const rawMode = extractFirstTag(xml, 'runInMode') ?? '';
  let runInMode: FlowRunMode = 'DefaultMode';
  if (/^SystemModeWithoutSharing$/i.test(rawMode)) runInMode = 'SystemModeWithoutSharing';
  else if (/^SystemModeWithSharing$/i.test(rawMode)) runInMode = 'SystemModeWithSharing';
  else if (rawMode && !/^DefaultMode$/i.test(rawMode)) runInMode = 'unknown';

  const inputVars: string[] = [];
  const outputVars: string[] = [];
  for (const vBlock of extractBlocks(xml, 'variables')) {
    const vName = extractFirstTag(vBlock, 'name');
    if (!vName) continue;
    if ((extractFirstTag(vBlock, 'isInput') ?? '').toLowerCase() === 'true') inputVars.push(vName);
    if ((extractFirstTag(vBlock, 'isOutput') ?? '').toLowerCase() === 'true') outputVars.push(vName);
  }
  const inputVarSet = new Set(inputVars.map((v) => v.toLowerCase()));

  const lookups: FlowLookupNode[] = [];
  const lookupsByRef = new Map<string, FlowLookupNode[]>();
  const registerLookupRef = (key: string, node: FlowLookupNode): void => {
    const norm = key.toLowerCase();
    const list = lookupsByRef.get(norm) ?? [];
    list.push(node);
    lookupsByRef.set(norm, list);
  };
  for (const lBlock of extractBlocks(xml, 'recordLookups')) {
    const lName = extractFirstTag(lBlock, 'name') ?? 'lookup';
    const obj = extractFirstTag(lBlock, 'object') ?? 'UnknownObject';
    const outputReference = extractFirstTag(lBlock, 'outputReference');
    const filterLogic = extractFirstTag(lBlock, 'filterLogic') ?? 'and';
    const filters = parseFilters(lBlock);
    const filterFields = filters.map((f) => f.field);
    const hasOwnershipFilter = hasTrustworthyOwnershipPredicate(filters, filterLogic, inputVarSet);
    const queriedFields = extractAllTags(lBlock, 'queriedFields');
    const storeOutputAutomatically =
      (extractFirstTag(lBlock, 'storeOutputAutomatically') ?? '').toLowerCase() === 'true';

    const node: FlowLookupNode = {
      name: lName,
      object: obj,
      ...(outputReference ? { outputReference } : {}),
      filterLogic,
      filters,
      filterFields,
      queriedFields,
      storeOutputAutomatically,
      hasOwnershipFilter,
    };
    lookups.push(node);
    registerLookupRef(lName, node);
    if (outputReference) registerLookupRef(outputReference, node);
  }

  // Fix 08: Track variables whose record reference or Id is reassigned in <assignments>
  const reassignedIdentityRefs = new Set<string>();
  for (const aBlock of extractBlocks(xml, 'assignments')) {
    for (const itemBlock of extractBlocks(aBlock, 'assignmentItems')) {
      const targetRef = extractFirstTag(itemBlock, 'assignToReference');
      if (!targetRef) continue;
      const normTarget = targetRef.trim().toLowerCase();
      if (!normTarget.includes('.')) {
        // Whole record variable overwritten
        reassignedIdentityRefs.add(normTarget);
      } else {
        const [baseVar, fieldName] = normTarget.split('.', 2);
        if (fieldName === 'id') {
          reassignedIdentityRefs.add(baseVar);
        }
      }
    }
  }

  const writes: FlowWriteNode[] = [];
  const writeTags: Array<{ tag: string; kind: FlowWriteNode['kind'] }> = [
    { tag: 'recordCreates', kind: 'create' },
    { tag: 'recordUpdates', kind: 'update' },
    { tag: 'recordDeletes', kind: 'delete' },
  ];
  for (const { tag, kind } of writeTags) {
    for (const wBlock of extractBlocks(xml, tag)) {
      const wName = extractFirstTag(wBlock, 'name') ?? tag;
      const inputReference = extractFirstTag(wBlock, 'inputReference');
      const refKey = inputReference?.trim().toLowerCase();
      const candidateLookups = refKey ? (lookupsByRef.get(refKey) ?? []) : [];
      // Separate object resolution from ownership proof
      const distinctObjects = [...new Set(candidateLookups.map((c) => c.object).filter(Boolean))];
      const resolvedObject = distinctObjects.length === 1 ? distinctObjects[0] : candidateLookups[0]?.object;
      const obj = extractFirstTag(wBlock, 'object') ?? resolvedObject ?? 'UnknownObject';
      const filterLogic = extractFirstTag(wBlock, 'filterLogic') ?? 'and';
      const filters = parseFilters(wBlock);
      const filterFields = filters.map((f) => f.field);
      const directOwnership = hasTrustworthyOwnershipPredicate(filters, filterLogic, inputVarSet);
      // Fix 08: Inherit ownership from lookup ONLY when ALL candidate lookups for inputReference
      // are ownership-scoped, the variable is not an input variable, and its record/Id is not reassigned.
      const inheritedOwnership =
        Boolean(refKey) &&
        candidateLookups.length > 0 &&
        candidateLookups.every((c) => c.hasOwnershipFilter) &&
        !inputVarSet.has(refKey!) &&
        !reassignedIdentityRefs.has(refKey!);
      const hasOwnershipFilter = directOwnership || inheritedOwnership;

      writes.push({
        kind,
        name: wName,
        object: obj,
        ...(inputReference ? { inputReference } : {}),
        filterLogic,
        filters,
        filterFields,
        hasOwnershipFilter,
        ...(kind === 'update' ? { fix: flowFix(xml, UNFILTERED_WRITE_FIX, name, wName) } : {}),
      });
    }
  }

  const subflows: string[] = [];
  for (const sfBlock of extractBlocks(xml, 'subflows')) {
    const sfName = extractFirstTag(sfBlock, 'flowName');
    if (sfName) subflows.push(sfName);
  }

  return {
    name,
    file: filePath,
    runInMode,
    inputVars,
    outputVars,
    lookups,
    writes,
    subflows,
  };
}

export interface FlowAccessAuditResult {
  findings: Finding[];
  gaps: AuditGap[];
}

/**
 * Evaluates parsed Flow graphs for `AXJ-F3`, aggregating repeated nodes deterministically
 * (always retaining highest severity across call paths) and deduplicating missing-subflow gaps.
 */
export function auditFlowGraphs(
  graphs: ParsedFlowGraph[],
  options: { entryFlowNames?: string[]; sensitiveFields?: string[] } = {}
): FlowAccessAuditResult {
  const bestFindingByKey = new Map<string, Finding>();
  const gapByKey = new Map<string, AuditGap>();
  const byName = new Map<string, ParsedFlowGraph>();
  for (const g of graphs) {
    byName.set(g.name.toLowerCase(), g);
  }

  const extraSensitive = new Set((options.sensitiveFields ?? []).map((f) => f.toLowerCase()));
  const isSensitiveField = (obj: string, field: string): boolean =>
    SENSITIVE_FIELD_RE.test(field) ||
    extraSensitive.has(field.toLowerCase()) ||
    extraSensitive.has(`${obj}.${field}`.toLowerCase());

  const roots =
    options.entryFlowNames && options.entryFlowNames.length > 0
      ? options.entryFlowNames
          .map((n) => byName.get(n.toLowerCase()))
          .filter((g): g is ParsedFlowGraph => Boolean(g))
      : graphs;

  const recordFinding = (fKey: string, candidate: Finding): void => {
    const existing = bestFindingByKey.get(fKey);
    if (!existing || SEVERITY_RANK[candidate.severity] > SEVERITY_RANK[existing.severity]) {
      bestFindingByKey.set(fKey, candidate);
    }
  };

  const walk = (
    flow: ParsedFlowGraph,
    chain: string[],
    visited: Set<string>,
    inheritedElevated: FlowRunMode | null
  ): void => {
    const key = flow.name.toLowerCase();
    if (visited.has(key)) return;
    const nextVisited = new Set(visited);
    nextVisited.add(key);

    const effectiveMode: FlowRunMode =
      flow.runInMode === 'SystemModeWithoutSharing'
        ? 'SystemModeWithoutSharing'
        : flow.runInMode === 'SystemModeWithSharing'
          ? inheritedElevated === 'SystemModeWithoutSharing'
            ? 'SystemModeWithoutSharing'
            : 'SystemModeWithSharing'
          : inheritedElevated ?? flow.runInMode;

    const isWithoutSharing = effectiveMode === 'SystemModeWithoutSharing';
    const isWithSharingSystem = effectiveMode === 'SystemModeWithSharing';
    const pathLabel = chain.join(' -> ');

    if (isWithoutSharing || isWithSharingSystem) {
      for (const lkp of flow.lookups) {
        const sensitiveQueried = lkp.queriedFields.filter((f) => isSensitiveField(lkp.object, f));
        const exposesAllFields = lkp.storeOutputAutomatically;
        if (!lkp.hasOwnershipFilter && (sensitiveQueried.length > 0 || exposesAllFields)) {
          const fKey = `lookup:${flow.name}:${lkp.name}:${lkp.object}`;
          const detail = exposesAllFields
            ? 'storeOutputAutomatically=true (loads all fields bypassing FLS)'
            : `sensitive field(s) [${sensitiveQueried.join(', ')}]`;
          recordFinding(fKey, {
            ruleId: 'AXJ-F3',
            layer: 'apex',
            severity: isWithoutSharing ? 'high' : 'medium',
            title: `Elevated Flow path '${pathLabel}' reads ${lkp.object} (${exposesAllFields ? 'all fields' : sensitiveQueried.join(', ')}) without trustworthy ownership filter`,
            location: flow.file,
            file: flow.file,
            evidence: `Flow '${flow.name}' runs in ${effectiveMode} (via ${pathLabel}) and executes recordLookups '${lkp.name}' on ${lkp.object} with ${detail} and no trusted ownership equality constraint`,
            remediation:
              'Run the Flow in user context (DefaultMode), disable storeOutputAutomatically to select only minimum fields, and enforce trusted caller/owner equality (e.g. OwnerId EqualTo $User.Id) on every branch.',
            metadata: {
              flow: flow.name,
              chain,
              effectiveMode,
              object: lkp.object,
              sensitiveFields: sensitiveQueried,
              storeOutputAutomatically: exposesAllFields,
            },
          });
        }
      }

      if (isWithoutSharing) {
        for (const wr of flow.writes) {
          if ((wr.kind === 'update' || wr.kind === 'delete') && !wr.hasOwnershipFilter) {
            const fKey = `write:${flow.name}:${wr.name}:${wr.object}`;
            recordFinding(fKey, {
              ruleId: 'AXJ-F3',
              layer: 'apex',
              severity: 'high',
              title: `Elevated Flow path '${pathLabel}' performs ${wr.kind} on ${wr.object} without trustworthy ownership filter`,
              location: flow.file,
              file: flow.file,
              evidence: `Flow '${flow.name}' runs in SystemModeWithoutSharing (via ${pathLabel}) and executes ${wr.kind} '${wr.name}' on ${wr.object} with no trusted ownership equality constraint`,
              remediation: wr.fix ?? UNFILTERED_WRITE_FIX,
              metadata: { flow: flow.name, chain, effectiveMode, object: wr.object, kind: wr.kind },
            });
          }
        }
      }
    }

    for (const sfName of flow.subflows) {
      const target = byName.get(sfName.toLowerCase());
      if (!target) {
        const gKey = `${flow.name.toLowerCase()}->${sfName.toLowerCase()}`;
        if (!gapByKey.has(gKey)) {
          gapByKey.set(gKey, {
            layer: 'apex',
            reason: `AXJ-F3: Flow '${flow.name}' invokes subflow '${sfName}' which was not found in local project metadata`,
          });
        }
        continue;
      }
      walk(
        target,
        [...chain, target.name],
        nextVisited,
        effectiveMode === 'SystemModeWithoutSharing' || effectiveMode === 'SystemModeWithSharing'
          ? effectiveMode
          : null
      );
    }
  };

  for (const root of roots) {
    walk(root, [root.name], new Set<string>(), null);
  }

  return { findings: [...bestFindingByKey.values()], gaps: [...gapByKey.values()] };
}

function collectFlowFiles(dir: string): string[] {
  const out: string[] = [];
  const walk = (d: string): void => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(d, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (e.name.startsWith('.') || e.name === 'node_modules') continue;
      const full = path.join(d, e.name);
      if (e.isDirectory()) walk(full);
      else if (e.isFile() && e.name.endsWith('.flow-meta.xml')) out.push(full);
    }
  };
  walk(dir);
  return out;
}

export function auditFlowAccessInDir(
  projectDir: string,
  options: { entryFlowNames?: string[]; sensitiveFields?: string[] } = {}
): FlowAccessAuditResult {
  const files = collectFlowFiles(projectDir);
  const graphs: ParsedFlowGraph[] = [];
  const readGaps: AuditGap[] = [];
  for (const f of files) {
    try {
      const xml = fs.readFileSync(f, 'utf8');
      graphs.push(parseFlowXmlGraph(xml, f));
    } catch (err) {
      readGaps.push({
        layer: 'apex',
        reason: `AXJ-F3: unreadable Flow metadata '${f}'`,
        detail: err instanceof Error ? err.message : String(err),
      });
    }
  }
  const res = auditFlowGraphs(graphs, options);
  return { findings: res.findings, gaps: [...readGaps, ...res.gaps] };
}
