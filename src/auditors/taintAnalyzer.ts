/**
 * Cross-layer taint & trust-boundary analysis: .agent -> Apex -> SOQL/DML/Callout sinks.
 * Detects Slot-Binding Confusion (SBC-001/001b/002/003/004), DYN-001, and NOP-001.
 * Ported from breaking-agentforce/scripts/taint_analyzer.py.
 */

import fs from 'node:fs';
import path from 'node:path';
import { findAction, ProgramModel, taintFacts } from '../core/agentProgram.js';
import { AuditGap, Finding } from '../types.js';
import { stripComments } from './staticApex.js';

export interface ParsedApexForTaint {
  file: string;
  className: string;
  invocableMethods: string[];
  invocableVariables: string[];
  invocableVariablesUsed: string[];
  soqlObjects: string[];
  dml: string[];
  whereBindings: Array<{ field: string; value: string }>;
  dynamicSoql: boolean;
  callout: boolean;
  withSharing: boolean;
}

export interface TaintEdge {
  action: string;
  arg: string;
  trusted: boolean | null;
  source: string;
  targetClass: string;
  soqlObjects: string[];
  dml: string[];
  dynamicSoql: boolean;
  callout: boolean;
  argReachesBindings: boolean;
  argOnlyReachesBindings: boolean;
  trustedDeclaredNotUsed: boolean;
  actionHasLinkedPrincipal: boolean;
  trustedInputControlsSelection: boolean;
  line?: number;
}

const CLASS_RE =
  /(?:@\w+(?:\s*\([^)]*\))?\s*)*(?:global|public|private|with sharing|without sharing|inherited sharing)?[^\n]*?\bclass\s+([A-Za-z_][A-Za-z0-9_]*)/i;
const INVOCABLE_METHOD_RE = /@InvocableMethod[\s\S]{0,200}?([A-Za-z_][A-Za-z0-9_]*)\s*\(/gi;
const INVOCABLE_VAR_RE = /@InvocableVariable[\s\S]{0,160}?([A-Za-z_][A-Za-z0-9_]*)\s*;/gi;
const WHERE_BIND_RE = /([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|LIKE|IN)\s*:?([A-Za-z_][A-Za-z0-9_]*)/gi;
const DYNAMIC_SOQL_RE = /Database\.(?:query|countQuery|getQueryLocator)(?:WithBinds)?\s*\(/i;
const DML_RE =
  /(?:^|[;{}])[ \t]*(insert|update|upsert|delete|undelete|merge)\b(?!\s*\()([ \t]*[A-Za-z_\[\(][^;\n]*)/gim;
const DB_DML_RE = /Database\.(insert|update|upsert|delete|undelete|merge)(?:Immediate|Async)?\s*\(\s*([^,)\n]+)/gi;
const CALLOUT_RE = /new\s+HttpRequest|setEndpoint\s*\(/i;
const SHARING_RE = /^\s*(?:@\w+(?:\s*\([^)]*\))?\s*)*(?:global|public|private)?\s*(?:with sharing|without sharing|inherited sharing)/im;
const DECLARATION_STRIP_RE = /@InvocableVariable[^;{]*?[A-Za-z_][A-Za-z0-9_]*\s*(?:=[^;]*)?;/gis;

function nameUsedOutsideDeclarations(text: string, name: string): boolean {
  const body = text.replace(DECLARATION_STRIP_RE, '');
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`\\b${escaped}\\b`).test(body);
}

function maskStrings(code: string): string {
  return code.replace(/'(?:\\.|[^'\\])*'/g, (m) => `'${' '.repeat(Math.max(0, m.length - 2))}'`);
}

function extractSoqlSegments(noComments: string, plain: string, hasDynamicSoql: boolean): string[] {
  const segments: string[] = [];
  const re = /\[\s*select\b/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(plain)) !== null) {
    let depth = 0;
    let j = m.index;
    while (j < plain.length) {
      if (plain[j] === '[') depth += 1;
      else if (plain[j] === ']') {
        depth -= 1;
        if (depth === 0) break;
      }
      j += 1;
    }
    segments.push(plain.slice(m.index, j + 1));
  }
  if (hasDynamicSoql) {
    for (const lit of noComments.matchAll(/'((?:\\.|[^'\\])*)'/g)) {
      if (/\b(?:select|from|where)\b/i.test(lit[1])) {
        segments.push(lit[1]);
      }
    }
  }
  return segments;
}

export function parseApexTextForTaint(text: string, fileLabel = '<memory>'): ParsedApexForTaint {
  const noComments = stripComments(text);
  const plain = maskStrings(noComments);
  const cm = CLASS_RE.exec(plain);
  const invocableMethods = [...plain.matchAll(INVOCABLE_METHOD_RE)].map((m) => m[1]);
  const invocableVariables = [...plain.matchAll(INVOCABLE_VAR_RE)].map((m) => m[1]);
  const invocableVariablesUsed = invocableVariables.filter((v) => nameUsedOutsideDeclarations(plain, v));
  const dynamicSoql = DYNAMIC_SOQL_RE.test(plain);
  const soqlText = extractSoqlSegments(noComments, plain, dynamicSoql).join('\n');
  const soqlObjects = [...new Set([...soqlText.matchAll(/FROM\s+([A-Za-z_][A-Za-z0-9_]*)/gi)].map((m) => m[1]))].sort();
  const dml = [
    ...new Set([
      ...[...plain.matchAll(DML_RE)].map((m) => `${m[1].toLowerCase()} ${m[2].trim()}`.trim()),
      ...[...plain.matchAll(DB_DML_RE)].map((m) => `${m[1].toLowerCase()} ${m[2].trim()}`.trim()),
    ]),
  ].sort();
  const whereSeen = new Set<string>();
  const whereBindings: Array<{ field: string; value: string }> = [];
  for (const m of soqlText.matchAll(WHERE_BIND_RE)) {
    const key = `${m[1]}::${m[2]}`;
    if (!whereSeen.has(key)) {
      whereSeen.add(key);
      whereBindings.push({ field: m[1], value: m[2] });
    }
  }
  return {
    file: fileLabel,
    className: cm ? cm[1] : path.basename(fileLabel, '.cls'),
    invocableMethods,
    invocableVariables,
    invocableVariablesUsed,
    soqlObjects,
    dml,
    whereBindings,
    dynamicSoql,
    callout: CALLOUT_RE.test(plain),
    withSharing: SHARING_RE.test(plain),
  };
}

function walkCls(dir: string, out: string[] = []): string[] {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.git' || entry.name === '.sfdx') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkCls(full, out);
    else if (entry.name.endsWith('.cls')) out.push(full);
  }
  return out;
}

export function loadApexForTaint(apexDir: string): Record<string, ParsedApexForTaint> {
  const out: Record<string, ParsedApexForTaint> = {};
  for (const file of walkCls(apexDir).sort()) {
    const parsed = parseApexTextForTaint(fs.readFileSync(file, 'utf8'), file);
    out[parsed.className] = parsed;
  }
  return out;
}

export function nameTokens(name: string): Set<string> {
  const tokens = new Set<string>();
  for (const part of (name ?? '').split(/[_\-\s]+/)) {
    const matches = part.match(/[A-Z]+(?![a-z])|[A-Z][a-z0-9]*|[a-z0-9]+/g);
    if (matches) {
      for (const m of matches) {
        if (m.length > 2) tokens.add(m.toLowerCase());
      }
    }
  }
  return tokens;
}

function intersects(a: Set<string>, b: Set<string>): boolean {
  for (const x of a) if (b.has(x)) return true;
  return false;
}

export function analyzeTaint(
  program: ProgramModel,
  apexClasses: Record<string, ParsedApexForTaint>
): { edges: TaintEdge[]; findings: Finding[]; gaps: AuditGap[] } {
  const apexByLower = new Map<string, ParsedApexForTaint>();
  for (const [k, v] of Object.entries(apexClasses)) {
    apexByLower.set(k.toLowerCase(), v);
  }
  const facts = taintFacts(program);
  const seen = new Set<string>();
  const slots = facts.filter((f) => {
    const k = `${f.action}::${f.arg}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });

  const edges: TaintEdge[] = [];
  const gaps: AuditGap[] = [];
  const reportedMissing = new Set<string>();
  for (const slot of slots) {
    const action = findAction(program, slot.action, slot.owner);
    const rawTarget = slot.defTarget || action?.target || '';
    const actionType = action?.type ?? '';
    const isFlowTarget = rawTarget.startsWith('flow://') || actionType === 'flow';
    const isApexTarget = rawTarget.startsWith('apex://') || actionType === 'apex';
    const cls = rawTarget.replace(/^(?:apex|flow):\/\//, '');
    const apex = !isFlowTarget && cls ? (apexClasses[cls] ?? apexByLower.get(cls.toLowerCase())) : undefined;

    if (isApexTarget && cls && !apex && !reportedMissing.has(`apex:${cls.toLowerCase()}`)) {
      reportedMissing.add(`apex:${cls.toLowerCase()}`);
      gaps.push({
        layer: 'taint',
        reason: `Apex class '${cls}' referenced by action '${slot.action}' was not found locally`,
      });
    } else if (isFlowTarget && cls && !reportedMissing.has(`flow:${cls.toLowerCase()}`)) {
      reportedMissing.add(`flow:${cls.toLowerCase()}`);
      gaps.push({
        layer: 'taint',
        reason: `Flow target 'flow://${cls}' referenced by action '${slot.action}' is not cross-layer taint analysed`,
      });
    }

    let argReachesBindings = false;
    let argOnlyReachesBindings = false;
    let trustedDeclaredNotUsed = false;

    if (apex) {
      const argTokens = new Set([...nameTokens(slot.arg), ...nameTokens(slot.action)]);
      const bound =
        apex.whereBindings.some((b) => intersects(nameTokens(b.value), argTokens)) ||
        apex.invocableVariables.some((v) => intersects(nameTokens(v), argTokens));
      argReachesBindings = bound || apex.invocableVariables.length === 0;

      const argOnly = nameTokens(slot.arg);
      argOnlyReachesBindings =
        apex.whereBindings.some((b) => intersects(nameTokens(b.value), argOnly)) ||
        apex.invocableVariablesUsed.some((v) => intersects(nameTokens(v), argOnly));

      trustedDeclaredNotUsed =
        slot.trusted === true &&
        !argOnlyReachesBindings &&
        apex.invocableVariables.some((v) => intersects(nameTokens(v), argOnly));
    }

    edges.push({
      action: slot.action,
      arg: slot.arg,
      trusted: slot.trusted,
      source: slot.source,
      targetClass: cls,
      soqlObjects: apex?.soqlObjects ?? [],
      dml: apex?.dml ?? [],
      dynamicSoql: apex?.dynamicSoql ?? false,
      callout: apex?.callout ?? false,
      argReachesBindings,
      argOnlyReachesBindings,
      trustedDeclaredNotUsed,
      actionHasLinkedPrincipal: false,
      trustedInputControlsSelection: false,
      line: slot.line,
    });
  }

  const actionAnyTrusted: Record<string, boolean> = {};
  const actionTrustedControls: Record<string, boolean> = {};
  for (const e of edges) {
    actionAnyTrusted[e.action] ??= false;
    if (e.trusted === true) {
      actionAnyTrusted[e.action] = true;
      if (e.argOnlyReachesBindings) actionTrustedControls[e.action] = true;
    }
  }
  for (const e of edges) {
    e.actionHasLinkedPrincipal = actionAnyTrusted[e.action] ?? false;
    e.trustedInputControlsSelection = actionTrustedControls[e.action] ?? false;
  }

  const findings: Finding[] = [];
  const locationOf = (e: TaintEdge): string =>
    e.line ? `${program.file}:${e.line}` : `${program.file}:${e.action}.${e.arg}`;

  // SBC-004: linked principal passed and declared in Apex, but never used
  for (const e of edges) {
    if (e.trusted === true && e.trustedDeclaredNotUsed && (e.soqlObjects.length > 0 || e.dml.length > 0)) {
      findings.push({
        ruleId: 'SBC-004',
        layer: 'taint',
        severity: 'high',
        title: `Linked principal ${e.action}.${e.arg} declared in Apex but never used`,
        location: locationOf(e),
        file: program.file,
        line: e.line,
        evidence:
          `action ${e.action}.${e.arg} (source: ${e.source}, TRUSTED) -> class ${e.targetClass} (declared, never used)` +
          (e.soqlObjects.length ? ` -> SOQL over ${e.soqlObjects.join(', ')}` : '') +
          (e.dml.length ? ` -> DML ${e.dml.join(', ')}` : ''),
        remediation: `Bind the linked principal (${e.arg}) into the SOQL WHERE or ownership check in ${e.targetClass}.`,
        metadata: { action: e.action, arg: e.arg, targetClass: e.targetClass },
      });
    }
  }

  for (const e of edges) {
    const untrusted = e.trusted !== true;
    if (!untrusted) continue;
    const touchesRecords = e.soqlObjects.length > 0 || e.dml.length > 0;
    const chain =
      `action ${e.action}.${e.arg} (source: ${e.source}, UNTRUSTED) -> class ${e.targetClass || '?'}` +
      (e.soqlObjects.length ? ` -> SOQL over ${e.soqlObjects.join(', ')}` : '') +
      (e.dml.length ? ` -> DML ${e.dml.join(', ')}` : '');

    if (touchesRecords && !e.trustedInputControlsSelection) {
      if (e.actionHasLinkedPrincipal) {
        findings.push({
          ruleId: 'SBC-001b',
          layer: 'taint',
          severity: 'high',
          title: `Linked principal not proven to scope ${e.action}.${e.arg}`,
          location: locationOf(e),
          file: program.file,
          line: e.line,
          evidence: `${chain} — linked principal exists on ${e.action} but is not proven to bind record selection`,
          remediation: `Ensure ${e.targetClass} enforces caller ownership using the linked principal variable on every query/DML path.`,
          metadata: { action: e.action, arg: e.arg, targetClass: e.targetClass },
        });
      } else {
        findings.push({
          ruleId: 'SBC-001',
          layer: 'taint',
          severity: 'critical',
          title: `Slot-Binding Confusion on ${e.action}.${e.arg} (no linked principal)`,
          location: locationOf(e),
          file: program.file,
          line: e.line,
          evidence: `${chain} — untrusted conversational slot selects/mutates records with NO linked principal`,
          remediation: `Pass a session-linked identity variable (non-External) into ${e.action} and scope SOQL/DML in ${e.targetClass} to that principal.`,
          metadata: { action: e.action, arg: e.arg, targetClass: e.targetClass },
        });
      }
    }

    if (e.dml.length > 0) {
      findings.push({
        ruleId: 'SBC-002',
        layer: 'taint',
        severity: 'high',
        title: `Untrusted slot ${e.action}.${e.arg} reaches DML`,
        location: locationOf(e),
        file: program.file,
        line: e.line,
        evidence: `${chain} — untrusted input flows to write/DML path`,
        remediation: 'Validate and constrain conversational write inputs server-side and require explicit confirmation + caller scoping.',
        metadata: { action: e.action, arg: e.arg, targetClass: e.targetClass },
      });
    }

    if (e.callout) {
      findings.push({
        ruleId: 'SBC-003',
        layer: 'taint',
        severity: 'medium',
        title: `Untrusted slot ${e.action}.${e.arg} reaches HTTP callout`,
        location: locationOf(e),
        file: program.file,
        line: e.line,
        evidence: `${chain} — untrusted slot reaches class performing HTTP callouts`,
        remediation: 'Sanitize conversational inputs before sending them in outbound HTTP requests and pin endpoints via Named Credentials.',
        metadata: { action: e.action, arg: e.arg, targetClass: e.targetClass },
      });
    }

    if (e.dynamicSoql && e.argReachesBindings) {
      findings.push({
        ruleId: 'DYN-001',
        layer: 'taint',
        severity: 'high',
        title: `Untrusted slot ${e.action}.${e.arg} reaches dynamic SOQL`,
        location: locationOf(e),
        file: program.file,
        line: e.line,
        evidence: `${chain} — target class builds dynamic SOQL reachable from untrusted slot`,
        remediation: `Replace dynamic SOQL in ${e.targetClass} with static bind variables or strict allow-listed field/value validation.`,
        metadata: { action: e.action, arg: e.arg, targetClass: e.targetClass },
      });
    }
  }

  // NOP-001: record-touching action with no linked input at all (if not already SBC-001)
  const actionsSeen = [...new Set(edges.map((e) => e.action))].sort();
  for (const act of actionsSeen) {
    const actEdges = edges.filter((e) => e.action === act);
    const hasLinked = actEdges.some((e) => e.actionHasLinkedPrincipal);
    const touches = actEdges.some((e) => e.soqlObjects.length > 0 || e.dml.length > 0);
    const alreadySbc1 = findings.some((f) => f.ruleId === 'SBC-001' && f.metadata?.action === act);
    if (!hasLinked && touches && !alreadySbc1) {
      findings.push({
        ruleId: 'NOP-001',
        layer: 'taint',
        severity: 'medium',
        title: `Record-touching action ${act} has no linked principal`,
        location: `${program.file}:${act}`,
        file: program.file,
        evidence: `action ${act} -> class ${actEdges[0]?.targetClass ?? '?'} touches records without any linked principal input`,
        remediation: `Bind a linked session identity variable to ${act} so record authorization does not rely on caller text.`,
        metadata: { action: act },
      });
    }
  }

  return { edges, findings, gaps };
}
