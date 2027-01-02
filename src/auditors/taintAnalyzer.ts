/**
 * Cross-layer taint & trust-boundary analysis: .agent -> Apex -> SOQL/DML/Callout sinks.
 * Detects Slot-Binding Confusion (SBC-001/001b/002/003/004/005), DYN-001, and NOP-001.
 * Ported from breaking-agentforce/scripts/taint_analyzer.py.
 */

import fs from 'node:fs';
import path from 'node:path';
import { ApexProject, originalNames, type LinkedApex } from '../core/apexCalls.js';
import { checksInput, recordScope, type OpenQuery } from '../core/apexScope.js';
import { findAction, type ProgramActionUse, ProgramModel, TaintFact, taintFacts } from '../core/agentProgram.js';
import { apexFix } from '../core/fixAdvice.js';
import { findVerifiedIdentity, isLiteral, namesCustomerData, words } from '../core/verifiedIdentity.js';
import { AuditGap, Finding } from '../types.js';
import { actionRisk } from './staticAgentScript.js';
import { collectApexDmlOperations, scanApexClass, stripComments } from './staticApex.js';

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
  /** Some dynamic SOQL is joined from values that are not constants (an AXJ-D3 finding, waived or not). */
  assembledSoql: boolean;
  callout: boolean;
  withSharing: boolean;
  /** Source without comments. */
  code: string;
}

export interface TaintEdge {
  scope: string;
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
  /** Every record the class touches belongs to the employee talking to the agent. */
  limitedToSignedInUser: boolean;
  /** Calls that pass chat input to code that can't be read. */
  unfollowedCalls: string[];
  /** Queries that are not limited to the verified customer. Undefined without the class. */
  openQueries?: OpenQuery[];
  line?: number;
}

/** An action's class together with the methods it calls in other classes. */
interface LinkedClass extends ParsedApexForTaint {
  linked: LinkedApex;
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
const APPROVAL_RE = /\bApproval\s*\.\s*(process|lock|unlock)\s*\(/gi;
const CALLOUT_RE = /new\s+HttpRequest|setEndpoint\s*\(/i;
const SHARING_RE = /^\s*(?:@\w+(?:\s*\([^)]*\))?\s*)*(?:global|public|private)?\s*(?:with sharing|without sharing|inherited sharing)/im;
const IDENTITY_INPUT_RE =
  /^(?:customer|contact|account|client|member|patient|user|employee|subscriber|guest|person|owner)(?:_?(?:id|ref|reference|number|no|key|email))?$/i;
const DECLARATION_STRIP_RE = /@InvocableVariable[^;{]*?[A-Za-z_][A-Za-z0-9_]*\s*(?:=[^;]*)?;/gis;

const EMPTY_CHECK_RE =
  /String\.is(?:Not)?(?:Blank|Empty)\s*\(\s*[\w.]+\s*\)|\b[\w.]+\s*[!=]=\s*null\b|\bnull\s*[!=]=\s*[\w.]+/gi;

function nameUsedOutsideDeclarations(text: string, name: string): boolean {
  // A null or blank check alone does not limit which records are read or written.
  const body = text.replace(DECLARATION_STRIP_RE, '').replace(EMPTY_CHECK_RE, ' ');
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

function assemblesSoql(text: string, fileLabel: string): boolean {
  const waived: Finding[] = [];
  const { findings } = scanApexClass(path.basename(fileLabel, '.cls'), text, fileLabel, {
    includeTests: true,
    onSuppressed: (f) => waived.push(f),
  });
  return [...findings, ...waived].some((f) => f.ruleId === 'AXJ-D3');
}

/** What the code reads and changes, and which invocable variables it uses for that. */
function recordFacts(
  code: string,
  invocableVariables: string[]
): Pick<ParsedApexForTaint, 'invocableVariablesUsed' | 'soqlObjects' | 'dml' | 'whereBindings' | 'dynamicSoql'> {
  const plain = maskStrings(code);
  const dynamicSoql = DYNAMIC_SOQL_RE.test(plain);
  const soqlText = extractSoqlSegments(code, plain, dynamicSoql).join('\n');
  const changes = collectApexDmlOperations(plain).map((op) => `${op.verb} ${op.operand.split(',')[0].trim()}`.trim());
  const approvals = [...plain.matchAll(APPROVAL_RE)].map((m) => `Approval.${m[1].toLowerCase()}`);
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
    invocableVariablesUsed: invocableVariables.filter((v) => nameUsedOutsideDeclarations(plain, v)),
    soqlObjects: [...new Set([...soqlText.matchAll(/FROM\s+([A-Za-z_][A-Za-z0-9_]*)/gi)].map((m) => m[1]))].sort(),
    dml: [...new Set([...changes, ...approvals])].sort(),
    whereBindings,
    dynamicSoql,
  };
}

export function parseApexTextForTaint(text: string, fileLabel = '<memory>'): ParsedApexForTaint {
  const noComments = stripComments(text);
  const plain = maskStrings(noComments);
  const cm = CLASS_RE.exec(plain);
  const invocableVariables = [...plain.matchAll(INVOCABLE_VAR_RE)].map((m) => m[1]);
  const facts = recordFacts(noComments, invocableVariables);
  return {
    file: fileLabel,
    className: cm ? cm[1] : path.basename(fileLabel, '.cls'),
    invocableMethods: [...plain.matchAll(INVOCABLE_METHOD_RE)].map((m) => m[1]),
    invocableVariables,
    ...facts,
    assembledSoql: facts.dynamicSoql && assemblesSoql(text, fileLabel),
    callout: CALLOUT_RE.test(plain),
    withSharing: SHARING_RE.test(plain),
    code: noComments,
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

interface TaintSlot extends TaintFact {
  /** Topic and action the input belongs to, so one topic's binding never vouches for another's. */
  scope: string;
}

/**
 * Reduces taint facts to one slot per topic, action and input.
 * A `with` binding replaces the declared input only when every call to that action binds it.
 * When calls disagree, the least trusted source wins.
 */
function resolveTaintSlots(program: ProgramModel, verified: Set<string>): TaintSlot[] {
  const ownerOf = (where: string): string => (where ?? '').split(':', 1)[0];
  const neverFilledByModel = (fact: TaintFact): boolean => {
    const def = findAction(program, fact.action, fact.owner);
    const calls = program.actionUses.filter(
      (u) => def !== undefined && findAction(program, u.ref ?? u.action, ownerOf(u.where)) === def
    );
    if (calls.length === 0) return false;
    // An optional input that a call leaves out stays empty.
    const optional = !fact.required && fact.source === 'declared';
    return calls.every((u) => fact.arg in u.args || optional);
  };

  const slots = new Map<string, TaintSlot>();
  for (const found of taintFacts(program)) {
    if (found.source.startsWith('declared') && neverFilledByModel(found)) continue;
    const variable = /^@variables\.(\w+)$/.exec(found.source.trim())?.[1];
    const fact = variable && verified.has(variable) ? { ...found, trusted: true } : found;
    const scope = `${ownerOf(fact.owner)}::${fact.action}`;
    const key = `${scope}::${fact.arg}`;
    const existing = slots.get(key);
    if (!existing || (existing.trusted === true && fact.trusted !== true)) {
      slots.set(key, { ...fact, scope });
    }
  }
  return [...slots.values()];
}

/** The invocable variables an agent input fills: the same name, or else a similar one. */
function apexVariablesFor(apex: ParsedApexForTaint, arg: string): string[] {
  const same = apex.invocableVariables.filter((v) => words(v).join() === words(arg).join());
  return same.length > 0 ? same : apex.invocableVariables.filter((v) => intersects(nameTokens(v), nameTokens(arg)));
}

const readsEveryCustomer = (q: OpenQuery): boolean => !q.filtered && namesCustomerData(`${q.object} ${q.selected}`);

export function analyzeTaint(
  program: ProgramModel,
  apexClasses: Record<string, ParsedApexForTaint>
): { edges: TaintEdge[]; findings: Finding[]; gaps: AuditGap[] } {
  const apexByLower = new Map<string, ParsedApexForTaint>();
  for (const [k, v] of Object.entries(apexClasses)) {
    apexByLower.set(k.toLowerCase(), v);
  }
  const project = new ApexProject(Object.values(apexClasses).map((c) => c.code));
  const linkedClasses = new Map<ParsedApexForTaint, LinkedClass>();
  const apexOf = (cls: string): LinkedClass | undefined => {
    const own = apexClasses[cls] ?? apexByLower.get(cls.toLowerCase());
    if (!own) return undefined;
    let found = linkedClasses.get(own);
    if (!found) {
      const linked = project.link(own.className, own.code);
      found = { ...own, ...recordFacts(originalNames(linked.code), own.invocableVariables), linked };
      linkedClasses.set(own, found);
    }
    return found;
  };
  const identity = findVerifiedIdentity(program, (definition, input) => {
    const apex = definition.type === 'apex' ? apexOf(definition.target) : undefined;
    if (!apex) return true;
    const names = apex.invocableVariables.filter((v) => words(v).join() === words(input).join());
    return names.length === 0 || names.some((v) => checksInput(apex.linked.own, v));
  });
  const slots = resolveTaintSlots(program, identity.variables);

  const edges: TaintEdge[] = [];
  const gaps: AuditGap[] = [];
  const reportedMissing = new Set<string>();
  for (const slot of slots) {
    const owner = slot.owner.split(':', 1)[0];
    const call = findAction(program, slot.action, owner);
    // A call under another name (`tidy: @actions.Cancel_Order`) takes its target from the definition
    const action = call?.type === 'use' ? (findAction(program, call.target, owner) ?? call) : call;
    const rawTarget = slot.defTarget || action?.target || '';
    const actionType = action?.type ?? '';
    const isFlowTarget = rawTarget.startsWith('flow://') || actionType === 'flow';
    const isApexTarget = rawTarget.startsWith('apex://') || actionType === 'apex';
    const cls = rawTarget.replace(/^(?:apex|flow):\/\//, '');
    const apex = !isFlowTarget && cls ? apexOf(cls) : undefined;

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
      scope: slot.scope,
      action: slot.action,
      arg: slot.arg,
      trusted: slot.trusted,
      source: slot.source,
      targetClass: cls,
      soqlObjects: apex?.soqlObjects ?? [],
      dml: apex?.dml ?? [],
      dynamicSoql: apex?.assembledSoql ?? false,
      callout: apex?.callout ?? false,
      argReachesBindings,
      argOnlyReachesBindings,
      trustedDeclaredNotUsed,
      actionHasLinkedPrincipal: false,
      trustedInputControlsSelection: false,
      limitedToSignedInUser: false,
      unfollowedCalls: [],
      line: slot.line,
    });
  }

  const actionAnyTrusted: Record<string, boolean> = {};
  const actionTrustedControls: Record<string, boolean> = {};
  const actionLimitedToUser: Record<string, boolean> = {};
  const actionUnfollowed: Record<string, string[]> = {};
  const actionOpenQueries: Record<string, OpenQuery[]> = {};
  const employeeAgent = program.agentType?.toLowerCase() === 'agentforceemployeeagent';
  for (const e of edges) {
    actionAnyTrusted[e.scope] ??= false;
    if (e.trusted === true) {
      actionAnyTrusted[e.scope] = true;
      if (e.argOnlyReachesBindings) actionTrustedControls[e.scope] = true;
    }
  }
  for (const scope of Object.keys(actionAnyTrusted)) {
    const inputs = edges.filter((e) => e.scope === scope);
    const apex = apexOf(inputs[0].targetClass);
    if (!apex) continue;
    const trustedVariables = inputs.filter((e) => e.trusted === true).flatMap((e) => apexVariablesFor(apex, e.arg));
    const reach = recordScope(apex.linked, trustedVariables, employeeAgent);
    actionUnfollowed[scope] = reach.unfollowed;
    actionOpenQueries[scope] = reach.openQueries;
    if (actionTrustedControls[scope]) actionTrustedControls[scope] = reach.limited;
    for (const { label } of apex.linked.handOffs) {
      gaps.push({ layer: 'taint', reason: `Apex class '${apex.className}' calls '${label}', which could not be followed, so its queries and changes were not checked` });
    }
    // In a service agent every customer runs as the same agent user, so UserInfo says nothing about the caller.
    actionLimitedToUser[scope] = employeeAgent && recordScope(apex.linked, [], true).limited;
  }
  for (const e of edges) {
    e.actionHasLinkedPrincipal = actionAnyTrusted[e.scope] ?? false;
    e.trustedInputControlsSelection = actionTrustedControls[e.scope] ?? false;
    e.limitedToSignedInUser = actionLimitedToUser[e.scope] ?? false;
    e.unfollowedCalls = actionUnfollowed[e.scope] ?? [];
    e.openQueries = actionOpenQueries[e.scope];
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

  // SBC-005: the check behind every "verified" variable can be passed by a stranger
  const identityChecks = new Set<string>();
  for (const check of identity.actions) {
    if (check.identityVariables.length === 0) continue;
    const apex = check.definition.type === 'apex' ? apexOf(check.definition.target) : undefined;
    // It has to find the customer from chat input. One that also changes records gets the usual checks.
    const strongerFlags = identity.actions.filter((c) => c.strong).flatMap((c) => c.variables);
    const gatedBy = (use: ProgramActionUse, flags: string[]): boolean =>
      flags.some((v) => new RegExp(`@variables\\.${v}\\b`).test(`${use.gate ?? ''} ${use.condition ?? ''}`));
    const dependents = program.actionUses.filter(
      (use) =>
        use !== check.use &&
        (check.identityVariables.some((v) => Object.values(use.args).includes(`@variables.${v}`)) || gatedBy(use, check.variables))
    );
    const reliesOnIt = dependents.some((use) => !gatedBy(use, strongerFlags));
    if (dependents.length > 0 && (!apex || apex.dml.every((op) => /^insert\b/i.test(op)))) {
      identityChecks.add(`${check.owner}::${check.name}`);
    }
    if (check.strong || check.chatInputs.length === 0 || !reliesOnIt) continue;
    const inputs = check.chatInputs.join(', ');
    findings.push({
      ruleId: 'SBC-005',
      layer: 'taint',
      severity: 'high',
      title: `Identity check ${check.name} asks only for ${inputs}`,
      location: `${program.file}:${check.use.line}`,
      file: program.file,
      line: check.use.line,
      evidence: `action ${check.name} sets ${check.identityVariables.join(', ')} from ${inputs}, typed in the chat, and other actions trust the result`,
      remediation:
        'Also require something only the real customer has, such as a one-time code sent to the contact details on file, or use a linked identity variable from a signed-in channel.',
      metadata: { action: check.name, arg: check.chatInputs[0], args: check.chatInputs, targetClass: check.definition.target },
    });
  }

  const fixFor = (e: TaintEdge, usual: string): string => {
    const code = apexOf(e.targetClass)?.linked.code;
    return code ? apexFix(code, usual, `${e.action} ${e.targetClass}`) : usual;
  };

  // One finding per rule and action, naming every chat input involved
  const untrustedByScope = new Map<string, TaintEdge[]>();
  for (const e of edges) {
    if (e.trusted === true || isLiteral(e.source)) continue;
    untrustedByScope.set(e.scope, [...(untrustedByScope.get(e.scope) ?? []), e]);
  }
  for (const [scope, group] of untrustedByScope) {
    const [e] = group;
    const args = (list: TaintEdge[]): string => list.map((x) => x.arg).join(', ');
    const inputs = `${e.action}.${args(group)}`;
    const chainFor = (list: TaintEdge[]): string =>
      `action ${e.action} (${list.map((x) => `${x.arg}: ${x.source}`).join('; ')}, UNTRUSTED) -> class ${e.targetClass || '?'}` +
      (e.soqlObjects.length ? ` -> SOQL over ${e.soqlObjects.join(', ')}` : '') +
      (e.dml.length ? ` -> DML ${e.dml.join(', ')}` : '') +
      (e.unfollowedCalls.length ? ` -> calls that could not be followed: ${e.unfollowedCalls.join(', ')}` : '');
    const chain = chainFor(group);
    const metadataFor = (list: TaintEdge[]): Finding['metadata'] => ({
      action: e.action,
      arg: list[0].arg,
      args: list.map((x) => x.arg),
      targetClass: e.targetClass,
    });
    const common = { layer: 'taint' as const, location: locationOf(e), file: program.file, line: e.line };
    const touchesRecords = e.soqlObjects.length > 0 || e.dml.length > 0;
    const definition = findAction(program, e.action, scope.split('::', 1)[0]);
    const target = definition?.type === 'use' ? (findAction(program, definition.target, definition.owner) ?? definition) : definition;
    // The identity check itself has no verified customer yet. SBC-005 judges it instead.
    const needsCaller = !identityChecks.has(scope);
    const callerLimits = e.trustedInputControlsSelection || e.limitedToSignedInUser;

    if (touchesRecords && needsCaller && !callerLimits) {
      if (e.actionHasLinkedPrincipal) {
        findings.push({
          ruleId: 'SBC-001b',
          ...common,
          severity: 'high',
          title: `Trusted customer ID not proven to scope ${inputs}`,
          evidence: `${chain} — ${e.action} receives a linked or verified ID, but it is not proven to limit every record selection`,
          remediation: fixFor(e, `Ensure ${e.targetClass} enforces caller ownership using the linked or verified ID on every query/DML path.`),
          metadata: metadataFor(group),
        });
      } else {
        findings.push({
          ruleId: 'SBC-001',
          ...common,
          severity: 'critical',
          title: `Slot-Binding Confusion on ${inputs} (no linked principal)`,
          evidence: `${chain} — untrusted conversational input selects/mutates records with NO linked or verified customer ID`,
          remediation: fixFor(e, `Pass a session-linked identity variable (non-External), or an ID set by a verification action, into ${e.action} and scope SOQL/DML in ${e.targetClass} to it.`),
          metadata: metadataFor(group),
        });
      }
    }

    // Nothing shows that records are read or changed, but nothing rules it out either. A check of a code
    // or PIN has to pass it on, so there the gap is enough.
    const verifies = identity.actions.some((c) => `${c.owner}::${c.name}` === scope);
    if (!touchesRecords && e.unfollowedCalls.length > 0 && !verifies) {
      const calls = e.unfollowedCalls.join(', ');
      findings.push({
        ruleId: e.actionHasLinkedPrincipal ? 'SBC-001b' : 'SBC-001',
        ...common,
        severity: target && actionRisk(target, false) === 'mutating' ? 'high' : 'medium',
        title: `Chat input ${inputs} is passed to code that could not be checked`,
        evidence: `${chain} — the records that this code reads or changes are unknown`,
        remediation: `Add the source of ${calls} to the project and run the check again, or limit the records in ${e.targetClass} before the call.`,
        metadata: { ...metadataFor(group), unfollowedCalls: e.unfollowedCalls },
      });
    }

    if (e.dml.length > 0 && needsCaller) {
      findings.push({
        ruleId: 'SBC-002',
        ...common,
        severity: callerLimits ? 'medium' : 'high',
        title: `Untrusted input ${inputs} reaches DML`,
        evidence:
          `${chain} — untrusted input flows to write/DML path` +
          (e.trustedInputControlsSelection
            ? '; the action also uses a linked or verified ID'
            : e.limitedToSignedInUser
              ? '; the action also uses the signed-in user'
              : ''),
        remediation: fixFor(e, 'Validate and constrain conversational write inputs server-side and require explicit confirmation + caller scoping.'),
        metadata: metadataFor(group),
      });
    }

    if (e.callout) {
      findings.push({
        ruleId: 'SBC-003',
        ...common,
        severity: 'medium',
        title: `Untrusted input ${inputs} reaches HTTP callout`,
        evidence: `${chain} — untrusted input reaches class performing HTTP callouts`,
        remediation: 'Sanitize conversational inputs before sending them in outbound HTTP requests and pin endpoints via Named Credentials.',
        metadata: metadataFor(group),
      });
    }

    const dynamic = group.filter((x) => x.dynamicSoql && x.argReachesBindings);
    if (dynamic.length > 0) {
      findings.push({
        ruleId: 'DYN-001',
        ...common,
        location: locationOf(dynamic[0]),
        line: dynamic[0].line,
        severity: 'high',
        title: `Untrusted input ${e.action}.${args(dynamic)} reaches dynamic SOQL`,
        evidence: `${chainFor(dynamic)} — target class builds dynamic SOQL reachable from untrusted input`,
        remediation: `Replace dynamic SOQL in ${e.targetClass} with static bind variables or strict allow-listed field/value validation.`,
        metadata: metadataFor(dynamic),
      });
    }
  }

  // A call that passes only trusted IDs has no chat input, but its class can still reach other records
  for (const scope of new Set(edges.map((e) => e.scope))) {
    const inputs = edges.filter((e) => e.scope === scope);
    const e = inputs.find((x) => x.trusted === true);
    const apex = e && apexOf(e.targetClass);
    if (!e || !apex || untrustedByScope.has(scope) || identityChecks.has(scope) || e.trustedInputControlsSelection || e.limitedToSignedInUser) continue;
    if (inputs.some((x) => x.trustedDeclaredNotUsed)) continue; // SBC-004 already says so
    const trustedVariables = inputs.filter((x) => x.trusted === true).flatMap((x) => apexVariablesFor(apex, x.arg));
    if (!recordScope(apex.linked, trustedVariables, employeeAgent).open) continue;
    findings.push({
      ruleId: 'SBC-001b',
      layer: 'taint',
      severity: 'high',
      title: `Trusted customer ID not proven to scope ${e.action}`,
      location: locationOf(e),
      file: program.file,
      line: e.line,
      evidence: `action ${e.action} passes only trusted IDs (${inputs.map((x) => `${x.arg}: ${x.source}`).join('; ')}), but class ${e.targetClass} reads or changes records that they are not proven to limit`,
      remediation: fixFor(e, `Ensure ${e.targetClass} enforces caller ownership using the linked or verified ID on every query/DML path.`),
      metadata: { action: e.action, arg: e.arg, args: [], targetClass: e.targetClass },
    });
  }

  // SBC-002 where the backing code can't be read (Flows, missing classes): judge by the input itself
  for (const e of edges) {
    const def = findAction(program, e.action, e.scope.split('::', 1)[0]);
    const target = def?.type === 'use' ? findAction(program, def.target, def.owner) : def;
    const known = apexByLower.has(e.targetClass.toLowerCase()) && target?.type === 'apex';
    if (known || e.source.trim() !== '...' || e.actionHasLinkedPrincipal || !IDENTITY_INPUT_RE.test(e.arg)) continue;
    if (!target || !['apex', 'flow'].includes(target.type) || actionRisk(target, false) !== 'mutating') continue;
    findings.push({
      ruleId: 'SBC-002',
      layer: 'taint',
      severity: 'high',
      title: `Caller chooses whose record ${e.action} changes (${e.arg})`,
      location: locationOf(e),
      file: program.file,
      line: e.line,
      evidence: `action ${e.action}.${e.arg} is filled from the chat and names the customer, and no linked variable is passed to ${target.type}://${target.target}`,
      remediation: `Pass a linked identity variable into ${e.action} instead of asking the caller who they are.`,
      metadata: { action: e.action, arg: e.arg, targetClass: e.targetClass },
    });
  }

  // NOP-001: record-touching action with no linked input at all (if not already SBC-001)
  const reportOpen = (scope: string, action: string, targetClass: string, apex: LinkedClass | undefined, always: boolean): void => {
    // In a service agent, an unfiltered query on customer data answers anyone with everyone's records.
    const exposed = employeeAgent || !apex ? undefined : recordScope(apex.linked, [], false).openQueries.find(readsEveryCustomer);
    if (!always && !exposed) return;
    findings.push({
      ruleId: 'NOP-001',
      layer: 'taint',
      severity: exposed ? 'high' : 'medium',
      title: exposed ? `Action ${action} reads every customer's ${exposed.object} records` : `Record-touching action ${action} has no linked principal`,
      location: `${program.file}:${action}`,
      file: program.file,
      evidence: `action ${action} -> class ${targetClass || '?'} touches records without any linked principal input${exposed ? `, and its query on ${exposed.object} has no filter` : ''}`,
      remediation: `Bind a linked or verified identity variable to ${action} and filter its records by it, so record authorization does not rely on caller text.`,
      metadata: { action, scope, targetClass },
    });
  };
  const scopesSeen = [...new Set(edges.map((e) => e.scope))].sort();
  for (const scope of scopesSeen) {
    const actEdges = edges.filter((e) => e.scope === scope);
    const act = actEdges[0].action;
    const hasLinked = actEdges.some((e) => e.actionHasLinkedPrincipal);
    const touches = actEdges.some((e) => e.soqlObjects.length > 0 || e.dml.length > 0);
    const alreadySbc1 = findings.some((f) => f.ruleId === 'SBC-001' && f.metadata?.action === act);
    const exempt = identityChecks.has(scope) || actEdges[0].limitedToSignedInUser;
    if (!hasLinked && touches && !alreadySbc1 && !exempt) {
      reportOpen(scope, act, actEdges[0].targetClass, apexOf(actEdges[0].targetClass), true);
    }
  }
  // Calls that bind nothing have no input to trace, but can still return records
  const reported = new Set(scopesSeen);
  for (const use of program.actionUses) {
    const scope = `${use.where.split(':', 1)[0]}::${use.action}`;
    const definition = findAction(program, use.ref ?? use.action, use.where.split(':', 1)[0]);
    const apex = definition?.type === 'apex' ? apexOf(definition.target) : undefined;
    if (reported.has(scope) || !definition || !apex || (apex.soqlObjects.length === 0 && apex.dml.length === 0)) continue;
    reported.add(scope);
    if (employeeAgent && recordScope(apex.linked, [], true).limited) continue;
    reportOpen(scope, use.action, definition.target, apex, Object.keys(definition.inputsDef ?? {}).length > 0);
  }

  return { edges, findings, gaps };
}
