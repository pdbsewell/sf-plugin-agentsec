/**
 * AXJ-F3: Elevated Flow & Subflow Data-Flow Auditor.
 *
 * Parses Salesforce Flow XML (zero external XML parser / no XXE entity expansion),
 * resolves `<subflows>` chains with cycle protection, and detects elevated-mode
 * Flows (`SystemModeWithoutSharing` / `SystemModeWithSharing`) that return
 * sensitive/unscoped fields to agent-visible outputs or mutate records without
 * ownership/subject constraints.
 */

import fs from 'node:fs';
import path from 'node:path';
import { AuditGap, Finding } from '../types.js';

export type FlowRunMode =
  | 'SystemModeWithoutSharing'
  | 'SystemModeWithSharing'
  | 'DefaultMode'
  | 'unknown';

export interface FlowLookupNode {
  name: string;
  object: string;
  filterFields: string[];
  queriedFields: string[];
  storeOutputAutomatically: boolean;
  hasOwnershipFilter: boolean;
}

export interface FlowWriteNode {
  kind: 'create' | 'update' | 'delete';
  name: string;
  object: string;
  filterFields: string[];
  hasOwnershipFilter: boolean;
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

const OWNERSHIP_FIELD_RE =
  /^(?:OwnerId|ContactId|AccountId|UserId|CreatedById|CustomerId|SubscriberKey|WhoId)$/i;
const OWNERSHIP_VALUE_RE = /(?:\$User\.|UserId|ContactId|OwnerId|Verified|Linked)/i;
const SENSITIVE_FIELD_RE =
  /(?:email|phone|mobile|ssn|social|tax|tin|tfn|credit|card|cvv|iban|bank|accountnumber|routing|salary|compensation|dob|birthdate|passport|license|secret|token|password|address|street|postal)/i;

function extractBlocks(xml: string, tag: string): string[] {
  const re = new RegExp(`<${tag}\\b[^>]*>([\\s\\S]*?)<\\/${tag}>`, 'gi');
  const out: string[] = [];
  let m: RegExpExecArray | null;
  while ((m = re.exec(xml)) !== null) {
    out.push(m[1]);
  }
  return out;
}

function extractFirstTag(xml: string, tag: string): string | undefined {
  const m = new RegExp(`<${tag}\\b[^>]*>([^<]*)<\\/${tag}>`, 'i').exec(xml);
  return m ? m[1].trim() : undefined;
}

function extractAllTags(xml: string, tag: string): string[] {
  const re = new RegExp(`<${tag}\\b[^>]*>([^<]*)<\\/${tag}>`, 'gi');
  const out: string[] = [];
  let m: RegExpExecArray | null;
  while ((m = re.exec(xml)) !== null) {
    const val = m[1].trim();
    if (val) out.push(val);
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

  const lookups: FlowLookupNode[] = [];
  for (const lBlock of extractBlocks(xml, 'recordLookups')) {
    const lName = extractFirstTag(lBlock, 'name') ?? 'lookup';
    const obj = extractFirstTag(lBlock, 'object') ?? 'UnknownObject';
    const filterBlocks = extractBlocks(lBlock, 'filters');
    const filterFields: string[] = [];
    let hasOwnershipFilter = false;
    for (const fb of filterBlocks) {
      const fField = extractFirstTag(fb, 'field');
      if (fField) {
        filterFields.push(fField);
        if (OWNERSHIP_FIELD_RE.test(fField)) hasOwnershipFilter = true;
      }
      const elemRef = extractFirstTag(fb, 'elementReference') ?? '';
      if (OWNERSHIP_VALUE_RE.test(elemRef)) hasOwnershipFilter = true;
    }
    const queriedFields = extractAllTags(lBlock, 'queriedFields');
    const storeOutputAutomatically =
      (extractFirstTag(lBlock, 'storeOutputAutomatically') ?? '').toLowerCase() === 'true';

    lookups.push({
      name: lName,
      object: obj,
      filterFields,
      queriedFields,
      storeOutputAutomatically,
      hasOwnershipFilter,
    });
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
      const obj = extractFirstTag(wBlock, 'object') ?? 'UnknownObject';
      const filterBlocks = extractBlocks(wBlock, 'filters');
      const filterFields: string[] = [];
      let hasOwnershipFilter = false;
      for (const fb of filterBlocks) {
        const fField = extractFirstTag(fb, 'field');
        if (fField) {
          filterFields.push(fField);
          if (OWNERSHIP_FIELD_RE.test(fField)) hasOwnershipFilter = true;
        }
        const elemRef = extractFirstTag(fb, 'elementReference') ?? '';
        if (OWNERSHIP_VALUE_RE.test(elemRef)) hasOwnershipFilter = true;
      }
      writes.push({ kind, name: wName, object: obj, filterFields, hasOwnershipFilter });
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
 * Evaluates a set of parsed Flow graphs (starting from `entryFlowNames`, or all flows
 * if omitted) for `AXJ-F3`: elevated Flow/subflow paths exposing sensitive/unscoped
 * fields or performing unguarded mutations.
 */
export function auditFlowGraphs(
  graphs: ParsedFlowGraph[],
  options: { entryFlowNames?: string[]; sensitiveFields?: string[] } = {}
): FlowAccessAuditResult {
  const findings: Finding[] = [];
  const gaps: AuditGap[] = [];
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

  const seenFindingKey = new Set<string>();

  const walk = (
    flow: ParsedFlowGraph,
    chain: string[],
    visited: Set<string>,
    inheritedElevated: FlowRunMode | null
  ): void => {
    const key = flow.name.toLowerCase();
    if (visited.has(key)) return; // Cycle guard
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
      // Check lookups in elevated context
      for (const lkp of flow.lookups) {
        const sensitiveQueried = lkp.queriedFields.filter((f) => isSensitiveField(lkp.object, f));
        const exposesAllFields = lkp.storeOutputAutomatically;
        if (!lkp.hasOwnershipFilter && (sensitiveQueried.length > 0 || exposesAllFields)) {
          const fKey = `lookup:${flow.name}:${lkp.name}:${lkp.object}`;
          if (!seenFindingKey.has(fKey)) {
            seenFindingKey.add(fKey);
            const detail = exposesAllFields
              ? 'storeOutputAutomatically=true (loads all fields bypassing FLS)'
              : `sensitive field(s) [${sensitiveQueried.join(', ')}]`;
            findings.push({
              ruleId: 'AXJ-F3',
              layer: 'apex',
              severity: isWithoutSharing ? 'high' : 'medium',
              title: `Elevated Flow path '${pathLabel}' reads ${lkp.object} (${exposesAllFields ? 'all fields' : sensitiveQueried.join(', ')}) without ownership filter`,
              location: flow.file,
              file: flow.file,
              evidence: `Flow '${flow.name}' runs in ${effectiveMode} (via ${pathLabel}) and executes recordLookups '${lkp.name}' on ${lkp.object} with ${detail} and no ownership/subject filter`,
              remediation:
                'Run the Flow in user context (DefaultMode), explicitly select only the minimum required output fields (disable storeOutputAutomatically), and filter records by the verified caller/owner identity.',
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
      }

      // Check updates/deletes in SystemModeWithoutSharing without ownership filter
      if (isWithoutSharing) {
        for (const wr of flow.writes) {
          if ((wr.kind === 'update' || wr.kind === 'delete') && !wr.hasOwnershipFilter) {
            const fKey = `write:${flow.name}:${wr.name}:${wr.object}`;
            if (!seenFindingKey.has(fKey)) {
              seenFindingKey.add(fKey);
              findings.push({
                ruleId: 'AXJ-F3',
                layer: 'apex',
                severity: 'high',
                title: `Elevated Flow path '${pathLabel}' performs ${wr.kind} on ${wr.object} without ownership filter`,
                location: flow.file,
                file: flow.file,
                evidence: `Flow '${flow.name}' runs in SystemModeWithoutSharing (via ${pathLabel}) and executes ${wr.kind} '${wr.name}' on ${wr.object} with no ownership/subject filter`,
                remediation:
                  'Run the Flow in user context or add a mandatory ownership/subject filter before updating or deleting records.',
                metadata: { flow: flow.name, chain, effectiveMode, object: wr.object, kind: wr.kind },
              });
            }
          }
        }
      }
    }

    // Recurse into subflows
    for (const sfName of flow.subflows) {
      const target = byName.get(sfName.toLowerCase());
      if (!target) {
        gaps.push({
          layer: 'apex',
          reason: `AXJ-F3: Flow '${flow.name}' invokes subflow '${sfName}' which was not found in local project metadata`,
        });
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

  return { findings, gaps };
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
  for (const f of files) {
    try {
      const xml = fs.readFileSync(f, 'utf8');
      graphs.push(parseFlowXmlGraph(xml, f));
    } catch {
      // skip unreadable file
    }
  }
  return auditFlowGraphs(graphs, options);
}
