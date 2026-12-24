/**
 * Works out which guards a caller can open from the chat alone, without passing a trusted step.
 *
 * A variable holds its default, values written by steps the caller can trigger, or anything at all
 * when the model fills it (`...`). Linked variables and action outputs count as unknown, so a guard
 * that needs one of them is not reported as open.
 */

import { ProgramModel, parseGate } from './agentProgram.js';
import { buildVarModel, DomainValue, evalTerm, Kleene, S_EMPTY, S_OTHER, UNK } from './gateSolver.js';

const CONFIRM_NAME_RE = /confirm|approv|consent|agreed|accepted/i;
const IDENTITY_NAME_RE = /ident|verif|auth|\bpin|_pin|otp|passcode|login|logged/i;
const MAX_ASSIGNMENTS = 20_000;

/** A flag that records the customer's own yes. The model is expected to fill it from the chat. */
export function isConfirmationVar(name: string): boolean {
  return CONFIRM_NAME_RE.test(name) && !IDENTITY_NAME_RE.test(name);
}

type Expr =
  | { op: 'and' | 'or'; parts: Expr[] }
  | { op: 'not'; part: Expr }
  | { op: 'leaf'; text: string };

function parseExpr(text: string): Expr {
  const tokens = text.match(/"[^"]*"|\(|\)|[^\s()"]+/g) ?? [];
  let pos = 0;
  const parseOr = (): Expr => {
    const parts = [parseAnd()];
    while (tokens[pos] === 'or') {
      pos += 1;
      parts.push(parseAnd());
    }
    return parts.length === 1 ? parts[0] : { op: 'or', parts };
  };
  const parseAnd = (): Expr => {
    const parts = [parseNot()];
    while (tokens[pos] === 'and') {
      pos += 1;
      parts.push(parseNot());
    }
    return parts.length === 1 ? parts[0] : { op: 'and', parts };
  };
  const parseNot = (): Expr => {
    if (tokens[pos] === 'not') {
      pos += 1;
      return { op: 'not', part: parseNot() };
    }
    if (tokens[pos] === '(') {
      pos += 1;
      const inner = parseOr();
      if (tokens[pos] === ')') pos += 1;
      return inner;
    }
    const leaf: string[] = [];
    while (pos < tokens.length && !['and', 'or', '(', ')'].includes(tokens[pos])) leaf.push(tokens[pos++]);
    // A call such as len(...) is not modelled: skip its brackets and leave the leaf unknown
    if (tokens[pos] === '(' && leaf.length > 0) {
      let depth = 0;
      do {
        if (tokens[pos] === '(') depth += 1;
        if (tokens[pos] === ')') depth -= 1;
        pos += 1;
      } while (depth > 0 && pos < tokens.length);
      while (pos < tokens.length && !['and', 'or', ')'].includes(tokens[pos])) pos += 1;
      return { op: 'leaf', text: '' };
    }
    return { op: 'leaf', text: leaf.join(' ') };
  };
  const out = parseOr();
  // Leftover tokens mean the text was not understood
  return pos < tokens.length ? { op: 'leaf', text: '' } : out;
}

const BARE_RE = /^@variables\.([A-Za-z_]\w*)$/;
const NONE_RE = /^@variables\.([A-Za-z_]\w*)\s+(==|!=|is not|is)\s+None$/i;

function truthy(value: DomainValue): Kleene {
  if (value.kind === 'bool') return value.value ? 'true' : 'false';
  if (value.kind === 'str') return value.value === '' ? 'false' : 'true';
  if (value.kind === 'num') return value.value !== 0 ? 'true' : 'false';
  return 'unknown';
}

const negate = (k: Kleene): Kleene => (k === 'true' ? 'false' : k === 'false' ? 'true' : 'unknown');

function evalLeaf(text: string, assign: Record<string, DomainValue>): Kleene {
  if (/^true$/i.test(text)) return 'true';
  if (/^false$/i.test(text)) return 'false';
  const bare = BARE_RE.exec(text);
  if (bare) return truthy(assign[bare[1]] ?? UNK);
  const none = NONE_RE.exec(text);
  if (none) {
    const value = assign[none[1]] ?? UNK;
    if (value.kind !== 'str') return 'unknown';
    const filled = truthy(value);
    return none[2] === '!=' || /^is not$/i.test(none[2]) ? filled : negate(filled);
  }
  const terms = parseGate(text)?.terms ?? [];
  return terms.length === 1 ? evalTerm(assign, terms[0]) : 'unknown';
}

function evalExpr(expr: Expr, assign: Record<string, DomainValue>): Kleene {
  if (expr.op === 'leaf') return evalLeaf(expr.text, assign);
  if (expr.op === 'not') return negate(evalExpr(expr.part, assign));
  const results = expr.parts.map((p) => evalExpr(p, assign));
  const decisive: Kleene = expr.op === 'and' ? 'false' : 'true';
  if (results.includes(decisive)) return decisive;
  return results.includes('unknown') ? 'unknown' : negate(decisive);
}

function varsIn(text: string): string[] {
  return [...new Set([...text.matchAll(/@variables\.([A-Za-z_]\w*)/g)].map((m) => m[1]))];
}

type Reach = Map<string, DomainValue[]>;

/** True when some combination of values the caller can produce makes the guard true. */
function canOpen(guard: string, reach: Reach): boolean {
  if (!guard.trim()) return true;
  const elseBranch = /^else:/.test(guard);
  const parsed = parseExpr(guard.replace(/^(?:else:)+/, ''));
  const expr: Expr = elseBranch ? { op: 'not', part: parsed } : parsed;
  const names = varsIn(guard);
  const domains = names.map((n) => reach.get(n) ?? [UNK]);
  if (domains.reduce((product, d) => product * d.length, 1) > MAX_ASSIGNMENTS) return false;
  const tryFrom = (i: number, assign: Record<string, DomainValue>): boolean =>
    i === names.length
      ? evalExpr(expr, assign) === 'true'
      : domains[i].some((value) => tryFrom(i + 1, { ...assign, [names[i]]: value }));
  return tryFrom(0, {});
}

interface Writer {
  topic: string;
  variable: string;
  value: string;
  guard: string;
}

function collectWriters(program: ProgramModel): Writer[] {
  const writers: Writer[] = program.effects.map((e) => ({
    topic: e.where.split(':', 1)[0],
    variable: e.var,
    value: e.value,
    guard: e.condition,
  }));
  for (const action of Object.values(program.actions)) {
    if (action.type !== 'utils.setVariables') continue;
    for (const [variable, value] of Object.entries(action.with ?? {})) {
      writers.push({ topic: action.owner, variable, value, guard: action.gate?.text ?? '' });
    }
  }
  return writers;
}

export interface CallerReach {
  /** Can the caller get to this topic and open this guard without a trusted step? */
  opens(topic: string, guard: string): boolean;
}

export function analyzeCallerReach(program: ProgramModel): CallerReach {
  const writers = collectWriters(program);
  const literal = (name: string, value: string): DomainValue => {
    const info = program.variables[name];
    if (!info) return UNK;
    if (/^(?:""|''|None)?$/i.test(value.trim())) {
      return ['string', 'id', 'text'].includes(info.type.toLowerCase()) ? S_EMPTY : UNK;
    }
    const one = buildVarModel({
      variables: { [name]: { kind: 'fixed', type: info.type, default: value.replace(/^"+|"+$/g, '') } },
      gates: [],
      effects: [],
      actions: {},
    });
    return one.domains[name].length === 1 ? one.domains[name][0] : UNK;
  };
  const anyValue = buildVarModel({
    variables: Object.fromEntries(
      Object.entries(program.variables).map(([n, v]) => [n, { ...v, external: true }])
    ),
    gates: program.gates,
    effects: [],
    actions: {},
  }).domains;

  const solve = (options: { confirmationsOpen: boolean; trustDefaults: boolean }): CallerReach => {
    const fromOutput = new Set(writers.filter((w) => w.value.includes('@outputs')).map((w) => w.variable));
    const reach: Reach = new Map();
    for (const [name, info] of Object.entries(program.variables)) {
      const open = info.kind === 'mutable' && (options.trustDefaults || !fromOutput.has(name));
      reach.set(name, info.external ? anyValue[name] : [open ? literal(name, info.default) : UNK]);
    }
    // A lookup the caller asks for will normally find something, which lets later steps run
    const stepReach = (): Reach =>
      options.trustDefaults
        ? reach
        : new Map(
            [...reach].map(([name, values]) =>
              fromOutput.has(name) && program.variables[name].type.toLowerCase() === 'string'
                ? [name, [...values, S_OTHER]]
                : [name, values]
            )
          );
    const hasIncoming = new Set(program.transitions.map((t) => t.to));
    const topics = new Set(
      Object.entries(program.subagents)
        .filter(([name, t]) => t.kind === 'start_agent' || !hasIncoming.has(name))
        .map(([name]) => name)
    );

    for (let changed = true; changed; ) {
      changed = false;
      for (const t of program.transitions) {
        if (topics.has(t.from) && !topics.has(t.to) && canOpen(t.condition, reach)) {
          topics.add(t.to);
          changed = true;
        }
      }
      for (const w of writers) {
        const current = reach.get(w.variable);
        if (!current || !topics.has(w.topic) || !canOpen(w.guard, stepReach())) continue;
        const filledByModel = w.value.trim() === '...';
        const added =
          filledByModel && (options.confirmationsOpen || !isConfirmationVar(w.variable))
            ? (anyValue[w.variable] ?? [UNK])
            : [filledByModel || w.value.includes('@') ? UNK : literal(w.variable, w.value)];
        const seen = new Set(current.map((v) => JSON.stringify(v)));
        const fresh = added.filter((v) => !seen.has(JSON.stringify(v)));
        if (fresh.length > 0) {
          reach.set(w.variable, [...current, ...fresh]);
          changed = true;
        }
      }
    }
    return { opens: (topic, guard) => topics.has(topic) && canOpen(guard, reach) };
  };

  const plain = solve({ confirmationsOpen: false, trustDefaults: true });
  // Second question: does a "yes" from the customer stand in for a trusted check in the same guard?
  const bypass = solve({ confirmationsOpen: true, trustDefaults: false });
  const trusted = new Set([
    ...writers.filter((w) => w.value.includes('@outputs')).map((w) => w.variable),
    ...Object.values(program.variables).filter((v) => v.kind === 'linked').map((v) => v.name),
  ]);
  return {
    opens: (topic, guard) =>
      plain.opens(topic, guard) ||
      (varsIn(guard).some((n) => trusted.has(n)) && bypass.opens(topic, guard)),
  };
}
