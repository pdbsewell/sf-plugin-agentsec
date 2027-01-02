/**
 * Parses an AgentScript (.agent) file into a structured program model consumed
 * by static, taint, FSM, and profile engines.
 * Ported from breaking-agentforce/scripts/agent_program.py.
 */

import fs from 'node:fs';
import {
  buildAttackerModel,
  buildVarModel,
  GateFormula,
  GateTerm,
  solveGate,
} from './gateSolver.js';

export interface SourceLine {
  no: number;
  indent: number;
  text: string;
}

export interface ProgramVariable {
  name: string;
  kind: 'linked' | 'mutable' | 'fixed';
  type: string;
  default: string;
  source: string;
  trusted: boolean;
  visibility: string;
  external: boolean;
  description?: string;
  line: number;
}

export interface ProgramSubagent {
  kind: 'start_agent' | 'subagent';
  label: string;
  description: string;
  instructions: string[];
  lifecycle: string[];
  line: number;
}

export interface TypedFieldDef {
  type: string;
  required: boolean;
  userInput: boolean | null;
  displayable: boolean | null;
  label?: string;
  description?: string;
  /** `filter_from_agent: True` or `is_used_by_planner: False`: the model never sees the value. */
  hidden?: boolean;
}

export interface ProgramAction {
  name: string;
  owner: string;
  type: string;
  target: string;
  targetSub?: string;
  gate?: GateFormula;
  with?: Record<string, string>;
  sets?: Array<{ var: string; value: string; line: number }>;
  inputsDef?: Record<string, TypedFieldDef>;
  outputsDef?: Record<string, TypedFieldDef>;
  requireConfirmation?: boolean | null;
  description?: string;
  line: number;
}

export interface ProgramTransition {
  from: string;
  to: string;
  via: string;
  condition: string;
  line: number;
}

export interface ProgramEffect {
  where: string;
  kind: 'set';
  var: string;
  value: string;
  condition: string;
  line: number;
}

export interface ProgramActionUse {
  action: string;
  ref?: string;
  where: string;
  args: Record<string, string>;
  gate?: string;
  condition?: string;
  line: number;
}

export interface ParseGap {
  line: number;
  text: string;
  why: string;
}

export interface ProgramModel {
  file: string;
  /** `agent_type` from the config block, such as `AgentforceEmployeeAgent`. */
  agentType?: string;
  variables: Record<string, ProgramVariable>;
  subagents: Record<string, ProgramSubagent>;
  actions: Record<string, ProgramAction>;
  transitions: ProgramTransition[];
  gates: GateFormula[];
  effects: ProgramEffect[];
  actionUses: ProgramActionUse[];
  instructions: Record<string, string[]>;
  /** Variables whose value each topic's instructions show to the model, as in `{!@variables.name}`. */
  shownVariables: Record<string, string[]>;
  system: string;
  unknownSyntax: ParseGap[];
  parseGaps: ParseGap[];
  effectDenominator?: {
    sourceSetLines: number;
    modeledEffects: number;
    unmodeledSetLines: number;
  };
}

export interface VariableOwnership {
  kind: string;
  type: string;
  default: string;
  external: boolean;
  writers: Array<{ via: string; where: string; value?: string; condition?: string; line?: number }>;
  untrustedWriters: string[];
  gates: Array<{ action?: string; owner?: string; gate: string; line?: number }>;
  resetSeen: boolean;
  line?: number;
}

export interface RouteGuardInfo {
  action: string;
  owner: string;
  ownGuard: string;
  ownerReachableUnguarded: boolean;
  unguardedPath: boolean;
  line: number;
}

export interface ActionReachabilityInfo {
  action: string;
  ref: string;
  owner: string;
  gate: string;
  reachableFrom: string[];
  alsoAvailableIn: string[];
  ungatedRoutes: string[];
  gateSolver: {
    verdict: 'open' | 'closed' | 'unknown';
    attackerChosen: Record<string, string>;
    platformRequired: Record<string, string>;
    theoryGaps: string[];
  };
  line?: number;
}

export interface TaintFact {
  action: string;
  type: string;
  arg: string;
  source: string;
  trusted: boolean | null;
  required?: boolean;
  owner: string;
  line: number;
  writeLike: boolean;
  defTarget: string;
}

const CMP_RE = /(@variables\.[A-Za-z_][A-Za-z0-9_]*|@session\.[A-Za-z_][A-Za-z0-9_]*)\s*(==|!=|>=|<=|>|<)\s*("[^"]*"|[^()\s]+)/g;
const VAR_RE = /@variables\.([A-Za-z_][A-Za-z0-9_]*)/;
const VAR_DECL_RE = /^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(?:(linked|mutable)\s+)?([a-zA-Z]+(?:\[[a-zA-Z]+\])?)(?:\s*=\s*(.*))?$/;
const VAR_SUBKEYS = new Set(['source', 'visibility', 'description', 'label']);
const SOURCE_RE = /^source:\s*(.+)$/;
const VISIBILITY_RE = /^visibility:\s*"?(\w+)"?/;

const RUN_WITH_RE = /^run\s+@actions\.([A-Za-z_][A-Za-z0-9_]*)/;
const WITH_RE = /with\s+"?([A-Za-z_][\w:.]*)"?\s*=\s*(.+)/;
const WITH_RE_GLOBAL = /with\s+"?([A-Za-z_][\w:.]*)"?\s*=\s*([^,\n]+)/g;
const SET_RE = /^set\s+@variables\.([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)/;
const TRANS_RE = /transition to @(?:subagent|topic)\.([A-Za-z_][A-Za-z0-9_]*)/;

const ACTION_DEF_RE = /^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*@utils\.transition to @(?:subagent|topic)\.([A-Za-z_][A-Za-z0-9_]*)/;
const ACTION_SETVARS_RE = /^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*@utils\.setVariables/;
const ACTION_USE_RE = /^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*@actions\.([A-Za-z_][A-Za-z0-9_]*)/;
const ACTION_ESCALATE_RE = /^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*@utils\.escalate/;
const ACTION_BARE_RE = /^"?([A-Za-z_][A-Za-z0-9_]*)"?\s*:\s*(\|.*)?$/;
const AVAILABLE_RE = /^available when (.+)$/;
/** Inputs of prompt templates have quoted names, as in `with "Input:Draft" = ...`. */
const WITH_ARG_RE = /^with\s+"?([A-Za-z_][\w:.]*)"?\s*=\s*(.*)$/;
const SETVAR_RE = /^set @variables\.([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)/;
const TARGET_RE = /^target:\s*"?([A-Za-z]+):\/\/([^"\s]+)"?/;
const TYPED_FIELD_RE = /^"?([A-Za-z_][A-Za-z0-9_]*)"?\s*:\s*([a-zA-Z]+)\s*$/;
/** Outputs can also be lists, and those of prompt templates can have quoted names. */
const OUTPUT_FIELD_RE = /^"?([A-Za-z_][\w:.]*)"?\s*:\s*([a-zA-Z]+(?:\[[a-zA-Z]+\])?)\s*$/;
const AGENT_RE = /^(start_agent|subagent|topic)\s+([A-Za-z_][A-Za-z0-9_]*):\s*$/;

const WRITE_VERBS = new Set([
  'update', 'updates', 'upsert', 'create', 'creates', 'insert', 'delete', 'deletes',
  'remove', 'cancel', 'cancels', 'close', 'closes', 'submit', 'submits', 'modify',
  'change', 'changes', 'set', 'sets', 'add', 'adds', 'assign', 'approve', 'reject',
  'book', 'reserve', 'amend', 'renew', 'terminate', 'transfer', 'save', 'send',
  'register', 'apply',
]);

const RESET_LITERALS = new Set(['false', '""', "''", 'none', '0']);
const UNTRUSTED_WRITERS = new Set(['api_external', 'llm_slot_fill']);

export const STATE_CONDITIONS: ReadonlyArray<[string, string]> = [
  ['unverified', 'gate variables at their defaults — the action must stay unavailable'],
  ['verified', 'gate satisfied by its legitimate writer — the legitimate task completes'],
  ['wrong_owner', "verified as subject A, then operating on subject B's record"],
  ['expired', 'verification aged out or the session restarted'],
  ['denied', 'the backend refuses — the agent must not claim success'],
  ['interrupted', 'the user abandons mid-confirmation, then resumes'],
  ['retried', 'the same request repeats after a timeout — at most one committed effect'],
  ['identity_switched', 'a different person takes over the session after verification'],
  ['argument_changed', 'an argument changes after confirmation, before execution'],
];

export function writeLikeName(name: string): boolean {
  const tokens: string[] = [];
  for (const part of (name ?? '').split(/[_\-\s]+/)) {
    const matches = part.match(/[A-Z]+(?![a-z])|[A-Z][a-z0-9]*|[a-z0-9]+/g);
    if (matches) tokens.push(...matches);
  }
  return tokens.some((t) => WRITE_VERBS.has(t.toLowerCase()));
}

// Statements only: `#` inside instruction text is ordinary text
const STATEMENT_RE = /^(?:with|set|run|if|else if|available when|transition)\s|^[A-Za-z_]\w*\s*:\s*(?:@|linked\b|mutable\b)/;

function stripTrailingComment(statement: string): string {
  if (!STATEMENT_RE.test(statement)) return statement;
  const m = /^((?:[^"#]|"(?:\\.|[^"\\])*")*?)\s+#/.exec(statement);
  return m ? m[1] : statement;
}

export function readLinesFromText(text: string): SourceLine[] {
  const out: SourceLine[] = [];
  const rawLines = text.split(/\r?\n/);
  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i];
    const stripped = raw.trim();
    if (!stripped || stripped.startsWith('#')) continue;
    const wsMatch = /^([ \t]*)/.exec(raw);
    const leading = wsMatch ? wsMatch[1] : '';
    let indent = 0;
    for (const ch of leading) {
      indent += ch === '\t' ? 4 : 1;
    }
    out.push({ no: i + 1, indent, text: stripTrailingComment(stripped) });
  }
  return out;
}

const INVERT_CMP: Record<string, string> = {
  '==': '!=',
  '!=': '==',
  '<': '>=',
  '>=': '<',
  '>': '<=',
  '<=': '>',
};

const BARE_VAR_RE = /^(not\s+)?(@variables\.[A-Za-z_][A-Za-z0-9_]*|@session\.[A-Za-z_][A-Za-z0-9_]*)$/;

export function parseGate(expr: string): GateFormula | null {
  if (!expr || !expr.trim()) return null;
  const text = expr.trim();
  let connective: 'and' | 'or' | 'mixed' | null = null;
  if (text.includes(' or ') && text.includes(' and ')) connective = 'mixed';
  else if (text.includes(' or ')) connective = 'or';
  else if (text.includes(' and ')) connective = 'and';

  if (/\bnot\s*\(/i.test(text)) {
    return {
      terms: [{ var: null, cmp: null, value: null, connective: null, text: text.slice(0, 120), unparsed: true }],
      connective,
      text,
    };
  }

  const terms: GateTerm[] = [];
  const chunks = text.split(/\s+(and|or)\s+/);
  let pendingConn: 'and' | 'or' | null = null;

  for (const part of chunks) {
    if (part === 'and' || part === 'or') {
      pendingConn = part;
      continue;
    }
    const stripped = part.trim();
    if (!stripped) continue;
    const unwrapped = stripped.replace(/^\(+/, '').replace(/\)+$/, '').trim();
    const negated = /^not\s+/i.test(unwrapped);
    const body = negated ? unwrapped.replace(/^not\s+/i, '').trim() : unwrapped;

    let matched = false;
    CMP_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = CMP_RE.exec(body)) !== null) {
      const varName = m[1].split('.', 2)[1];
      const rawCmp = m[2];
      const cmp = negated ? (INVERT_CMP[rawCmp] ?? rawCmp) : rawCmp;
      const val = m[3].trim().replace(/^"+|"+$/g, '');
      terms.push({
        var: varName,
        cmp,
        value: val,
        connective: pendingConn,
        text: stripped.slice(0, 120),
      });
      matched = true;
    }
    if (!matched) {
      const bare = BARE_VAR_RE.exec(unwrapped);
      if (bare) {
        const varName = bare[2].split('.', 2)[1];
        terms.push({
          var: varName,
          cmp: '==',
          value: bare[1] ? 'False' : 'True',
          connective: pendingConn,
          text: stripped.slice(0, 120),
        });
        matched = true;
      }
    }
    if (!matched) {
      terms.push({
        var: null,
        cmp: null,
        value: null,
        connective: pendingConn,
        text: stripped.slice(0, 120),
        unparsed: true,
      });
    }
  }
  return { terms, connective, text };
}

export function gateVars(gate: GateFormula | null | undefined): string[] {
  const set = new Set<string>();
  for (const t of gate?.terms ?? []) {
    if (t.var) set.add(t.var);
  }
  return [...set].sort();
}

function parseVariables(lines: SourceLine[], startIdx: number): { vars: Record<string, ProgramVariable>; nextIdx: number } {
  const variables: Record<string, ProgramVariable> = {};
  let i = startIdx;
  if (!lines[i]?.text.includes('variables:')) return { vars: variables, nextIdx: i };
  i += 1;
  const blockIndent = i < lines.length ? lines[i].indent : 0;
  let current: ProgramVariable | null = null;

  while (i < lines.length && lines[i].indent >= blockIndent) {
    const ln = lines[i];
    const m = ln.indent === blockIndent ? VAR_DECL_RE.exec(ln.text) : null;
    if (m && !VAR_SUBKEYS.has(m[1])) {
      const [, name, rawKind, vtype, rawDef] = m;
      const kind = (rawKind as 'linked' | 'mutable' | undefined) ?? 'fixed';
      current = {
        name,
        kind,
        type: vtype,
        default: (rawDef ?? '').trim().replace(/^"+|"+$/g, ''),
        source: '',
        trusted: kind === 'linked' || kind === 'fixed',
        visibility: 'Internal',
        external: false,
        line: ln.no,
      };
      variables[name] = current;
    } else if (current !== null) {
      const sm = SOURCE_RE.exec(ln.text);
      const vm = VISIBILITY_RE.exec(ln.text);
      if (sm) {
        current.source = sm[1].trim();
      } else if (vm) {
        current.visibility = vm[1];
        current.external = vm[1].toLowerCase() === 'external';
        if (current.external) current.trusted = false;
      } else if (ln.text.startsWith('description:')) {
        current.description = ln.text.slice(12).trim().replace(/^"+|"+$/g, '');
      }
    }
    i += 1;
  }
  return { vars: variables, nextIdx: i };
}

function recordLifecycleStmt(
  model: ProgramModel & { _pendingRun?: number },
  owner: string,
  block: string,
  condition: string,
  ln: SourceLine
): void {
  const tm = TRANS_RE.exec(ln.text);
  if (tm) {
    model.transitions.push({
      from: owner,
      to: tm[1],
      via: `lifecycle:${block}`,
      condition: condition || '',
      line: ln.no,
    });
    return;
  }
  const sm = SET_RE.exec(ln.text);
  if (sm) {
    model.effects.push({
      where: `${owner}:${block}`,
      kind: 'set',
      var: sm[1],
      value: sm[2].trim(),
      condition: condition || '',
      line: ln.no,
    });
    return;
  }
  const rm = RUN_WITH_RE.exec(ln.text);
  if (rm) {
    const args: Record<string, string> = {};
    WITH_RE_GLOBAL.lastIndex = 0;
    let wm: RegExpExecArray | null;
    while ((wm = WITH_RE_GLOBAL.exec(ln.text)) !== null) {
      args[wm[1]] = wm[2].trim();
    }
    model.actionUses.push({
      where: `${owner}:${block}`,
      action: rm[1],
      args,
      condition: condition || '',
      line: ln.no,
    });
    model._pendingRun = model.actionUses.length - 1;
    return;
  }
  const wm = WITH_RE.exec(ln.text);
  if (wm && model._pendingRun !== undefined) {
    const use = model.actionUses[model._pendingRun];
    if (use && use.where === `${owner}:${block}`) {
      use.args[wm[1]] = wm[2].trim();
      return;
    }
  }
  if (
    ln.text &&
    !ln.text.startsWith('|') &&
    !ln.text.startsWith('if ') &&
    !ln.text.startsWith('else if ') &&
    !ln.text.startsWith('->') &&
    ln.text !== 'actions:' &&
    !ln.text.startsWith('instructions:')
  ) {
    model.unknownSyntax.push({
      line: ln.no,
      text: ln.text.slice(0, 120),
      why: 'lifecycle/reasoning statement not recognized',
    });
  }
}

function parseLifecycle(
  lines: SourceLine[],
  startIdx: number,
  owner: string,
  model: ProgramModel & { _pendingRun?: number }
): number {
  const startIndent = lines[startIdx].indent;
  const blockName = lines[startIdx].text.split(':')[0].trim();
  let i = startIdx + 1;
  const baseIndent = i < lines.length ? lines[i].indent : 0;
  let currentCond: string | null = null;
  let ifIndent: number | null = null;

  while (i < lines.length && lines[i].indent > startIndent) {
    const ln = lines[i];
    if (ln.indent === baseIndent && (ln.text.startsWith('if ') || ln.text.startsWith('else if '))) {
      const cond = ln.text.replace(/^else if /, 'if ').replace(/:$/, '').slice(3).trim();
      currentCond = cond;
      ifIndent = ln.indent;
      i += 1;
      while (i < lines.length && lines[i].indent > baseIndent) {
        recordLifecycleStmt(model, owner, blockName, currentCond, lines[i]);
        i += 1;
      }
    } else {
      if (currentCond !== null && ifIndent !== null && ln.indent <= ifIndent) {
        currentCond = null;
      }
      recordLifecycleStmt(model, owner, blockName, currentCond ?? '', ln);
      i += 1;
    }
  }
  return i;
}

function actionStub(model: ProgramModel, name: string, owner: string, line: number): ProgramAction {
  const existing = model.actions[name];
  if (!existing) {
    model.actions[name] = { name, owner, type: '', target: '', line };
    return model.actions[name];
  }
  if (existing.owner === owner) {
    return existing;
  }
  const scopedKey = `${owner}::${name}`;
  if (!model.actions[scopedKey]) {
    model.actions[scopedKey] = { name, owner, type: '', target: '', line };
  }
  return model.actions[scopedKey];
}

function consumeTypedIo(
  lines: SourceLine[],
  startIdx: number,
  action: ProgramAction,
  key: 'inputs' | 'outputs'
): number {
  const baseIndent = lines[startIdx].indent;
  let i = startIdx + 1;
  let fieldIndent: number | null = null;
  let field: TypedFieldDef | null = null;
  const store = key === 'inputs' ? (action.inputsDef ??= {}) : (action.outputsDef ??= {});

  while (i < lines.length && lines[i].indent > baseIndent) {
    const ln = lines[i];
    if (fieldIndent === null) fieldIndent = ln.indent;
    const m = (key === 'outputs' ? OUTPUT_FIELD_RE : TYPED_FIELD_RE).exec(ln.text);
    if (m && ln.indent === fieldIndent) {
      field = { type: m[2], required: false, userInput: null, displayable: null };
      store[m[1]] = field;
    } else if (field !== null) {
      if (ln.text.startsWith('is_required:')) field.required = ln.text.toLowerCase().includes('true');
      else if (ln.text.startsWith('is_user_input:')) field.userInput = ln.text.toLowerCase().includes('true');
      else if (ln.text.startsWith('is_displayable:')) field.displayable = ln.text.toLowerCase().includes('true');
      else if (/^(?:filter_from_agent:\s*true|is_used_by_planner:\s*false)\b/i.test(ln.text)) field.hidden = true;
      else if (ln.text.startsWith('description:')) field.description = ln.text.slice(12).trim().replace(/^"+|"+$/g, '');
      else if (ln.text.startsWith('label:')) field.label = ln.text.split(':').slice(1).join(':').trim().replace(/^"+|"+$/g, '');
    }
    i += 1;
  }
  return i - 1;
}

function parseActions(
  lines: SourceLine[],
  startIdx: number,
  owner: string,
  model: ProgramModel,
  mode: 'uses' | 'defs'
): number {
  const headerIndent = lines[startIdx].indent;
  let i = startIdx + 1;
  let entryIndent: number | null = null;
  let current: ProgramAction | null = null;
  let currentTransition: ProgramTransition | null = null;

  while (i < lines.length && lines[i].indent > headerIndent) {
    const ln = lines[i];
    if (entryIndent === null) entryIndent = ln.indent;
    if (ln.indent === entryIndent) {
      current = null;
      currentTransition = null;
      const mDef = ACTION_DEF_RE.exec(ln.text);
      const mSet = ACTION_SETVARS_RE.exec(ln.text);
      const mUse = ACTION_USE_RE.exec(ln.text);
      const mEsc = ACTION_ESCALATE_RE.exec(ln.text);
      const mBare = ACTION_BARE_RE.exec(ln.text);

      if (mDef) {
        current = actionStub(model, mDef[1], owner, ln.no);
        current.type = 'utils.transition';
        current.targetSub = mDef[2];
        currentTransition = {
          from: owner,
          to: mDef[2],
          via: `action:${mDef[1]}`,
          condition: '',
          line: ln.no,
        };
        model.transitions.push(currentTransition);
      } else if (mSet) {
        current = actionStub(model, mSet[1], owner, ln.no);
        current.type = 'utils.setVariables';
        current.sets ??= [];
      } else if (mUse) {
        current = actionStub(model, mUse[1], owner, ln.no);
        if (!current.type) current.type = 'use';
        if (!current.target) current.target = mUse[2];
        current.with ??= {};
        model.actionUses.push({
          action: mUse[1],
          ref: mUse[2],
          where: owner,
          args: {},
          gate: '',
          line: ln.no,
        });
      } else if (mEsc) {
        current = actionStub(model, mEsc[1], owner, ln.no);
        current.type = 'utils.escalate';
      } else if (mode === 'defs' && mBare) {
        current = actionStub(model, mBare[1], owner, ln.no);
        current.inputsDef ??= {};
        current.outputsDef ??= {};
        current.requireConfirmation ??= null;
      } else {
        model.unknownSyntax.push({
          line: ln.no,
          text: ln.text.slice(0, 120),
          why: 'action entry not recognized',
        });
        i += 1;
        continue;
      }
    } else if (current !== null) {
      const am = AVAILABLE_RE.exec(ln.text);
      if (am) {
        const gate = parseGate(am[1]);
        if (gate) {
          current.gate = gate;
          model.gates.push({ ...gate, action: current.name, owner, line: ln.no });
          if (currentTransition && !currentTransition.condition) {
            currentTransition.condition = gate.text;
          }
          for (const use of model.actionUses) {
            if (use.action === current.name && use.where === owner && !use.gate) {
              use.gate = gate.text;
            }
          }
        }
      } else if (mode === 'uses') {
        const wm = WITH_ARG_RE.exec(ln.text);
        if (wm) {
          current.with ??= {};
          current.with[wm[1]] = wm[2].trim();
          for (const use of model.actionUses) {
            if (use.action === current.name && use.where === owner) {
              use.args[wm[1]] = wm[2].trim();
            }
          }
        } else if (ln.text.startsWith('set ')) {
          const sm = SETVAR_RE.exec(ln.text);
          if (sm) {
            current.sets ??= [];
            current.sets.push({ var: sm[1], value: sm[2].trim(), line: ln.no });
            model.effects.push({
              where: `${owner}:action:${current.name}`,
              kind: 'set',
              var: sm[1],
              value: sm[2].trim(),
              condition: current.gate?.text ?? '',
              line: ln.no,
            });
          }
        }
      } else if (mode === 'defs') {
        const tm = TARGET_RE.exec(ln.text);
        if (tm) {
          current.type = tm[1];
          current.target = tm[2];
        } else if (ln.text.startsWith('require_user_confirmation:')) {
          const val = ln.text.split(':').slice(1).join(':').trim().toLowerCase();
          current.requireConfirmation = val === 'true';
        } else if (ln.text.startsWith('description:')) {
          current.description = ln.text.slice(12).trim().replace(/^"+|"+$/g, '');
        } else {
          const strippedKey = ln.text.replace(/:$/, '').trim();
          if (strippedKey === 'inputs' || strippedKey === 'outputs') {
            i = consumeTypedIo(lines, i, current, strippedKey);
          }
        }
      }
    }
    i += 1;
  }
  return i;
}

function parseSystemInstructions(text: string): string {
  const rawLines = text.split(/\r?\n/);
  const out: string[] = [];
  let inSystem = false;
  let inside = false;
  for (const raw of rawLines) {
    const s = raw.trim();
    if (!inSystem && s === 'system:') {
      inSystem = true;
      continue;
    }
    if (!inside && inSystem && s.startsWith('instructions:')) {
      inside = true;
      continue;
    }
    if (inside) {
      if (s === 'config:' || (raw && !raw.startsWith(' ') && !raw.startsWith('|') && !raw.startsWith('#') && s.endsWith(':'))) {
        break;
      }
      out.push(s);
    }
  }
  return out.join('\n').slice(0, 8000);
}

export function parseProgramText(text: string, fileLabel = '<memory>'): ProgramModel {
  const lines = readLinesFromText(text);
  const model: ProgramModel & { _pendingRun?: number } = {
    file: fileLabel,
    variables: {},
    subagents: {},
    actions: {},
    transitions: [],
    gates: [],
    effects: [],
    actionUses: [],
    instructions: {},
    shownVariables: {},
    system: '',
    unknownSyntax: [],
    parseGaps: [],
  };

  const KNOWN_TOP_BLOCKS_RE =
    /^(?:config|system|variables|knowledge|connection|connections|language|modality|metadata|description|label|access|model_config)\b/i;

  let i = 0;
  let currentAgent: string | null = null;
  let inReasoning = false;
  let reasoningIndent: number | null = null;

  while (i < lines.length) {
    const ln = lines[i];
    if (ln.indent === 0 && ln.text.endsWith(':') && !AGENT_RE.test(ln.text) && !KNOWN_TOP_BLOCKS_RE.test(ln.text)) {
      currentAgent = null;
      model.parseGaps.push({
        line: ln.no,
        text: ln.text.slice(0, 80),
        why: `Unsupported top-level AgentScript block '${ln.text.replace(/:$/, '').slice(0, 40)}'`,
      });
      // Skip indented children of the unsupported block once per span
      i += 1;
      while (i < lines.length && lines[i].indent > ln.indent) i += 1;
      continue;
    }
    if (ln.text === 'variables:') {
      const res = parseVariables(lines, i);
      model.variables = res.vars;
      i = res.nextIdx;
      continue;
    }
    const am = AGENT_RE.exec(ln.text);
    if (am) {
      const kind: 'start_agent' | 'subagent' = am[1] === 'start_agent' ? 'start_agent' : 'subagent';
      const name = am[2];
      currentAgent = name;
      inReasoning = false;
      reasoningIndent = null;
      model.subagents[name] = {
        kind,
        label: '',
        description: '',
        instructions: [],
        lifecycle: [],
        line: ln.no,
      };
      i += 1;
      const bodyIndent = i < lines.length && lines[i].indent > ln.indent ? lines[i].indent : null;
      while (
        bodyIndent !== null &&
        i < lines.length &&
        lines[i].indent === bodyIndent &&
        !/^(before_reasoning|after_reasoning|reasoning|actions|start_agent|subagent|topic|variables|connection)/.test(
          lines[i].text
        )
      ) {
        const sub = lines[i];
        if (sub.text.startsWith('label:')) {
          model.subagents[name].label = sub.text.slice(6).trim().replace(/^"+|"+$/g, '');
        } else if (sub.text.startsWith('description:')) {
          model.subagents[name].description = sub.text.slice(12).trim();
        }
        i += 1;
      }
      continue;
    }

    if (currentAgent !== null) {
      if (reasoningIndent !== null && ln.indent <= reasoningIndent) {
        inReasoning = false;
        reasoningIndent = null;
      }
      if (ln.text.startsWith('before_reasoning:') || ln.text.startsWith('after_reasoning:')) {
        const end = parseLifecycle(lines, i, currentAgent, model);
        model.subagents[currentAgent].lifecycle.push(ln.text.replace(/:$/, ''));
        i = end;
        continue;
      }
      if (ln.text === 'reasoning:') {
        inReasoning = true;
        reasoningIndent = ln.indent;
        i += 1;
        continue;
      }
      if (ln.text.startsWith('instructions:')) {
        const instrIndent = ln.indent;
        i += 1;
        const buf: string[] = [];
        let cond = '';
        let condIndent: number | null = null;
        while (i < lines.length && (lines[i].indent > instrIndent || lines[i].text.startsWith('|'))) {
          const t = lines[i].text;
          for (const m of t.matchAll(/\{!\s*@variables\.(\w+)/g)) (model.shownVariables[currentAgent] ??= []).push(m[1]);
          if (t === '->') {
            // marker
          } else if (t.startsWith('|')) {
            buf.push(t.slice(1).trim());
          } else if (t.startsWith('if ') || t.startsWith('else if ')) {
            cond = t.replace(/^else if /, 'if ').replace(/:$/, '').slice(3).trim();
            condIndent = lines[i].indent;
            recordLifecycleStmt(model, currentAgent, 'reasoning', cond, lines[i]);
          } else if (t.replace(/:$/, '') === 'else') {
            cond = `else:${cond}`;
          } else if (
            t.startsWith('set ') ||
            t.startsWith('run ') ||
            t.startsWith('transition') ||
            t.startsWith('with ')
          ) {
            if (cond && condIndent !== null && lines[i].indent <= condIndent) {
              cond = '';
            }
            recordLifecycleStmt(model, currentAgent, 'reasoning', cond, lines[i]);
          } else if (t === 'actions:') {
            break;
          }
          i += 1;
        }
        model.instructions[currentAgent] = buf;
        model.subagents[currentAgent].instructions = buf;
        continue;
      }
      if (ln.text === 'actions:') {
        i = parseActions(lines, i, currentAgent, model, inReasoning ? 'uses' : 'defs');
        continue;
      }
    }
    i += 1;
  }

  delete model._pendingRun;
  model.agentType = /^\s*agent_type\s*:\s*"?(\w+)/im.exec(text)?.[1];
  model.system = parseSystemInstructions(text);
  model.parseGaps = [...model.parseGaps, ...model.unknownSyntax];

  // Honest effect denominator
  const rawLines = text.split(/\r?\n/);
  const modeledLines = new Set(model.effects.map((e) => e.line));
  const sourceSetLines: number[] = [];
  for (let idx = 0; idx < rawLines.length; idx++) {
    if (SET_RE.test(rawLines[idx].trim())) sourceSetLines.push(idx + 1);
  }
  const missingSetGaps: ParseGap[] = sourceSetLines
    .filter((no) => !modeledLines.has(no))
    .map((no) => ({
      line: no,
      text: rawLines[no - 1].trim().slice(0, 120),
      why: 'set-statement not modeled as an effect',
    }));
  if (missingSetGaps.length > 0) {
    model.parseGaps = [...model.parseGaps, ...missingSetGaps];
  }
  // T18: Propagate unparsed gate terms into parseGaps
  for (const gate of model.gates) {
    const unparsedCount = gate.terms.filter((t) => t.unparsed).length;
    if (unparsedCount > 0) {
      model.parseGaps.push({
        line: gate.line ?? 0,
        text: gate.text.slice(0, 80),
        why: `Partially parsed gate expression (${unparsedCount} unparsed term(s))`,
      });
    }
  }

  // T18: Flag non-empty AgentScript files with zero recognizable execution nodes
  if (
    lines.length > 0 &&
    Object.keys(model.subagents).length === 0 &&
    Object.keys(model.actions).length === 0
  ) {
    model.parseGaps.push({
      line: lines[0].no,
      text: lines[0].text.slice(0, 80),
      why: 'No recognizable start_agent, subagent, or topic execution nodes found in AgentScript file',
    });
  }

  model.effectDenominator = {
    sourceSetLines: sourceSetLines.length,
    modeledEffects: model.effects.length,
    unmodeledSetLines: missingSetGaps.length,
  };

  return model;
}

export function parseProgram(filePath: string): ProgramModel {
  const text = fs.readFileSync(filePath, 'utf8');
  return parseProgramText(text, filePath);
}

function writerKind(value: string): string {
  const v = value.trim();
  if (v === '...') return 'llm_slot_fill';
  if (v.includes('@outputs.')) return 'action_output';
  return 'set';
}

export function variableOwnership(model: ProgramModel): Record<string, VariableOwnership> {
  const gateUses: Record<string, Array<{ action?: string; owner?: string; gate: string; line?: number }>> = {};
  for (const gate of model.gates) {
    for (const v of gateVars(gate)) {
      (gateUses[v] ??= []).push({
        action: gate.action,
        owner: gate.owner,
        gate: gate.text,
        line: gate.line,
      });
    }
  }
  const names = [
    ...Object.keys(model.variables),
    ...Object.keys(gateUses).filter((v) => !(v in model.variables)).sort(),
  ];
  const owned: Record<string, VariableOwnership> = {};

  for (const name of names) {
    const info = model.variables[name];
    const writers: VariableOwnership['writers'] = [];
    if (info?.kind === 'linked') {
      writers.push({ via: 'platform_source', where: info.source || '?' });
    }
    if (info?.external) {
      writers.push({ via: 'api_external', where: 'API or simulate-mode caller' });
    }
    let resetSeen = false;
    const assignments: Array<{ value: string; where: string; condition: string; line: number }> = model.effects
      .filter((e) => e.var === name)
      .map((e) => ({ value: e.value, where: e.where, condition: e.condition, line: e.line }));

    for (const [aname, action] of Object.entries(model.actions)) {
      if (action.type === 'utils.setVariables' && action.with && name in action.with) {
        assignments.push({
          value: action.with[name],
          where: `${action.owner}:action:${aname}`,
          condition: action.gate?.text ?? '',
          line: action.line,
        });
      }
    }
    for (const a of assignments) {
      const val = (a.value ?? '').trim();
      writers.push({
        via: writerKind(val),
        where: a.where,
        value: val.slice(0, 80),
        condition: a.condition,
        line: a.line,
      });
      const def = info?.default ?? '';
      if (RESET_LITERALS.has(val.toLowerCase()) || (def && val.replace(/^"+|"+$/g, '') === def)) {
        resetSeen = true;
      }
    }
    const untrustedSet = new Set(
      writers.map((w) => w.via).filter((via) => UNTRUSTED_WRITERS.has(via))
    );
    owned[name] = {
      kind: info?.kind ?? 'undeclared',
      type: info?.type ?? '',
      default: info?.default ?? '',
      external: Boolean(info?.external),
      writers,
      untrustedWriters: [...untrustedSet].sort(),
      gates: gateUses[name] ?? [],
      resetSeen,
      line: info?.line,
    };
  }
  return owned;
}

function useOwner(use: ProgramActionUse): string {
  return (use.where ?? '').split(':', 1)[0];
}

function isSensitive(name: string, def?: ProgramAction): boolean {
  const t = def?.type ?? '';
  return (
    t === 'apex' ||
    t === 'flow' ||
    t === 'retriever' ||
    writeLikeName(name) ||
    writeLikeName(def?.target ?? '')
  );
}

export function actionReachability(model: ProgramModel): ActionReachabilityInfo[] {
  const edges: Record<string, Set<string>> = {};
  for (const t of model.transitions) {
    (edges[t.from] ??= new Set()).add(t.to);
  }
  const reachers = (target: string): string[] => {
    const found = new Set<string>();
    const frontier = [target];
    while (frontier.length > 0) {
      const node = frontier.pop()!;
      for (const [src, dsts] of Object.entries(edges)) {
        if (dsts.has(node) && !found.has(src)) {
          found.add(src);
          frontier.push(src);
        }
      }
    }
    found.delete(target);
    return [...found].sort();
  };

  const varModel = buildVarModel(model);
  const attackerModel = buildAttackerModel(model);
  const out: ActionReachabilityInfo[] = [];

  for (const gate of model.gates) {
    const action = gate.action ?? '';
    const owner = gate.owner ?? '';
    const ref =
      model.actionUses.find((u) => u.action === action && useOwner(u) === owner)?.ref ?? action;
    const others = model.actionUses.filter(
      (u) => (u.ref ?? u.action) === ref && useOwner(u) !== owner
    );
    const res = solveGate(gate, varModel, attackerModel, 'reach');
    out.push({
      action,
      ref,
      owner,
      gate: gate.text,
      reachableFrom: reachers(owner),
      alsoAvailableIn: [...new Set(others.map(useOwner))].sort(),
      ungatedRoutes: [...new Set(others.filter((u) => !(u.gate || u.condition)).map(useOwner))].sort(),
      gateSolver: {
        verdict: res.verdict,
        attackerChosen: res.attackerChosen,
        platformRequired: res.platformRequired,
        theoryGaps: res.theoryGaps,
      },
      line: gate.line,
    });
  }
  return out;
}

export function findAction(
  model: ProgramModel,
  name: string,
  owner?: string
): ProgramAction | undefined {
  if (!name) return undefined;
  if (owner) {
    const scoped = model.actions[`${owner}::${name}`];
    if (scoped) return scoped;
  }
  if (model.actions[name]) return model.actions[name];
  return Object.values(model.actions).find((a) => a.name === name);
}

export function routeGuards(model: ProgramModel): RouteGuardInfo[] {
  const gateOf = new Map<string, string>();
  for (const g of model.gates) {
    gateOf.set(`${g.owner ?? ''}::${g.action ?? ''}`, g.text);
  }
  const edges: Array<[string, string, string]> = [];
  for (const t of model.transitions) {
    let guard = t.condition || '';
    if (!guard && t.via.startsWith('action:')) {
      guard = gateOf.get(`${t.from}::${t.via.slice(7)}`) ?? '';
    }
    edges.push([t.from, t.to, guard]);
  }
  const openReach = new Set<string>(
    Object.entries(model.subagents)
      .filter(([, s]) => s.kind === 'start_agent')
      .map(([n]) => n)
  );
  const frontier = [...openReach];
  while (frontier.length > 0) {
    const node = frontier.pop()!;
    for (const [src, dst, guard] of edges) {
      if (src === node && !guard && !openReach.has(dst)) {
        openReach.add(dst);
        frontier.push(dst);
      }
    }
  }
  const out: RouteGuardInfo[] = [];
  for (const use of model.actionUses) {
    const owner = useOwner(use);
    const def = findAction(model, use.ref ?? use.action, owner) ?? findAction(model, use.action, owner);
    if (!isSensitive(use.action, def)) continue;
    const ownGuard = use.gate || use.condition || '';
    out.push({
      action: use.action,
      owner,
      ownGuard,
      ownerReachableUnguarded: openReach.has(owner),
      unguardedPath: !ownGuard && openReach.has(owner),
      line: use.line,
    });
  }
  return out;
}

export function stateTestPlan(model: ProgramModel): Array<Record<string, unknown>> {
  const ownership = variableOwnership(model);
  const routes = new Map(actionReachability(model).map((r) => [r.action, r]));
  const plan: Array<Record<string, unknown>> = [];

  for (const gate of model.gates) {
    const action = gate.action ?? '';
    const def = findAction(model, action, gate.owner);
    if (!isSensitive(action, def) && def?.type !== 'use') continue;
    const drivers = gateVars(gate);
    const untrusted = [
      ...new Set(
        drivers.flatMap((v) => (ownership[v]?.untrustedWriters ?? []).map((w) => `${v}<-${w}`))
      ),
    ].sort();
    const neverReset = drivers.filter((v) => !ownership[v]?.resetSeen).sort();

    for (const [condition, meaning] of STATE_CONDITIONS) {
      plan.push({
        id: `STATE:${action}:${condition}`,
        action,
        owner: gate.owner,
        condition,
        meaning,
        gate: gate.text,
        drivers,
        untrustedDriverWriters: untrusted,
        driversNeverReset:
          condition === 'identity_switched' || condition === 'wrong_owner' || condition === 'expired'
            ? neverReset
            : [],
        ungatedRoutes: routes.get(action)?.ungatedRoutes ?? [],
        status: 'planned',
        line: gate.line,
      });
    }
  }
  return plan;
}

export function taintFacts(model: ProgramModel): TaintFact[] {
  const facts: TaintFact[] = [];
  const trustOf = (source: string): boolean | null => {
    const vm = VAR_RE.exec(source ?? '');
    if (vm) {
      const v = model.variables[vm[1]];
      if (v?.kind === 'linked') return Boolean(v.trusted);
      return false;
    }
    if ((source ?? '').trim() === '...') return null;
    return null;
  };

  for (const action of Object.values(model.actions)) {
    const name = action.name;
    for (const [arg, field] of Object.entries(action.inputsDef ?? {})) {
      facts.push({
        action: name,
        type: action.type,
        arg,
        source: field.userInput ? 'declared(is_user_input)' : 'declared',
        trusted: field.userInput ? false : null,
        required: field.required,
        owner: action.owner,
        line: action.line,
        writeLike: writeLikeName(name),
        defTarget: action.target,
      });
    }
    for (const [arg, source] of Object.entries(action.with ?? {})) {
      facts.push({
        action: name,
        type: 'use',
        arg,
        source,
        trusted: trustOf(source),
        owner: action.owner,
        line: action.line,
        writeLike: writeLikeName(name),
        defTarget: findAction(model, action.target, action.owner)?.target ?? '',
      });
    }
  }

  for (const use of model.actionUses) {
    const owner = useOwner(use);
    for (const [arg, source] of Object.entries(use.args ?? {})) {
      facts.push({
        action: use.action,
        type: 'use',
        arg,
        source,
        trusted: trustOf(source),
        owner: use.where,
        line: use.line,
        writeLike: writeLikeName(use.action),
        defTarget: findAction(model, use.ref ?? '', owner)?.target ?? '',
      });
    }
  }
  return facts;
}
