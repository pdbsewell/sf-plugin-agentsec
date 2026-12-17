/**
 * Finite-domain gate solver: decides AgentScript boolean gate formulas using
 * three-valued Kleene logic instead of single-variable heuristics.
 * Ported from breaking-agentforce/scripts/gate_solver.py.
 */

export type Kleene = 'true' | 'false' | 'unknown';

export type DomainValue =
  | { kind: 'bool'; value: boolean }
  | { kind: 'str'; value: string | null }
  | { kind: 'strd'; excluded: DomainValue }
  | { kind: 'num'; value: number }
  | { kind: 'unk' };

export const BOOL = (value: boolean): DomainValue => ({ kind: 'bool', value });
export const S_EMPTY: DomainValue = { kind: 'str', value: '' };
export const S_LIT = (value: string): DomainValue => ({ kind: 'str', value });
export const S_OTHER: DomainValue = { kind: 'str', value: null };
export const NUM = (value: number): DomainValue => ({ kind: 'num', value });
export const UNK: DomainValue = { kind: 'unk' };

export const DOMAIN_CAP = 200_000;

export interface GateTerm {
  var: string | null;
  cmp: string | null;
  value: string | null;
  connective: 'and' | 'or' | null;
  text: string;
  unparsed?: boolean;
}

export interface GateFormula {
  terms: GateTerm[];
  connective: 'and' | 'or' | 'mixed' | null;
  text: string;
  action?: string;
  owner?: string;
  line?: number;
}

export interface VarModel {
  domains: Record<string, DomainValue[]>;
  notes: string[];
}

export type AttackerControlLabel = 'attacker' | 'pinned' | 'earned' | 'unwritten';

export interface AttackerModel {
  [varName: string]: { label: AttackerControlLabel };
}

export interface ToctouSpec {
  gateVar?: string;
  subjectVar?: string;
  snapshots?: Record<string, 'subject' | 'free'>;
}

export interface GateSolveResult {
  verdict: 'open' | 'closed' | 'unknown';
  question: 'reach' | 'toctou' | 'confirm';
  core: string[];
  theoryGaps: string[];
  unparsedTerms: string[];
  assignment: Record<string, DomainValue> | null;
  attackerChosen: Record<string, string>;
  platformRequired: Record<string, string>;
  solver: string;
  note?: string;
  toctouTrace?: {
    state0: Record<string, string>;
    state1: Record<string, string>;
  };
}

export interface MinimalProgramForSolver {
  variables: Record<
    string,
    {
      kind?: string;
      type?: string;
      default?: string;
      external?: boolean;
    }
  >;
  gates: GateFormula[];
  effects: Array<{ var: string; value: string }>;
  actions: Record<string, { type?: string; with?: Record<string, string> }>;
}

const VAR_REF_RE = /^@variables\.([A-Za-z_][A-Za-z0-9_]*)$/;
const VAR_REF_SEARCH_RE = /@variables\.([A-Za-z_][A-Za-z0-9_]*)/;
const CONFIRM_RE = /(confirm|verif|approv|auth)/i;
const STRING_TYPES = new Set(['string', 'picklist', 'enum', 'id', 'date', 'datetime', 'phone', 'text']);
const NUMBER_TYPES = new Set(['number', 'integer', 'decimal', 'currency', 'percent', 'double', 'float']);

function boolLiteral(value: string): boolean | null {
  const v = value.trim().replace(/^"+|"+$/g, '').toLowerCase();
  if (v === 'true' || v === '1') return true;
  if (v === 'false' || v === '0' || v === '""' || v === "''") return false;
  return null;
}

function numLiteral(value: string): number | null {
  const cleaned = value.trim().replace(/^"+|"+$/g, '');
  if (!cleaned) return null;
  const n = Number(cleaned);
  return Number.isFinite(n) ? n : null;
}

export function describeValue(v: DomainValue): string {
  switch (v.kind) {
    case 'bool':
      return v.value ? 'True' : 'False';
    case 'str':
      if (v.value === null) return 'any non-empty value';
      return v.value ? `"${v.value}"` : 'empty string';
    case 'strd':
      return 'a value different from the verified one';
    case 'num':
      return Number.isInteger(v.value) ? String(v.value) : String(v.value);
    default:
      return '<unmodeled>';
  }
}

function domainValuesEqual(a: DomainValue, b: DomainValue): boolean {
  if (a.kind !== b.kind) return false;
  switch (a.kind) {
    case 'bool':
      return a.value === (b as { kind: 'bool'; value: boolean }).value;
    case 'str':
      return a.value === (b as { kind: 'str'; value: string | null }).value;
    case 'num':
      return a.value === (b as { kind: 'num'; value: number }).value;
    case 'strd':
      return domainValuesEqual(a.excluded, (b as { kind: 'strd'; excluded: DomainValue }).excluded);
    case 'unk':
      return true;
  }
}

function strEq(a: DomainValue, b: DomainValue): boolean | null {
  if (a.kind === 'strd' || b.kind === 'strd') {
    const [sd, other] =
      a.kind === 'strd' ? [a, b] : [b as { kind: 'strd'; excluded: DomainValue }, a];
    if (domainValuesEqual(other, sd.excluded)) return false;
    if (other.kind === 'str') {
      if (other.value === null) return null;
      return false;
    }
    return null;
  }
  if (a.kind !== 'str' || b.kind !== 'str') return null;
  if (a.value === null && b.value === null) return null;
  if (a.value === null || b.value === null) return false;
  return a.value.toLowerCase() === b.value.toLowerCase();
}

function valuesCmp(a: DomainValue, b: DomainValue, cmp: string | null): Kleene {
  if (a.kind === 'unk' || b.kind === 'unk' || !cmp) return 'unknown';
  if (cmp === '==' || cmp === '!=') {
    let eq: boolean | null;
    if (a.kind === 'bool' && b.kind === 'bool') {
      eq = a.value === b.value;
    } else if ((a.kind === 'str' || a.kind === 'strd') && (b.kind === 'str' || b.kind === 'strd')) {
      eq = strEq(a, b);
    } else if (a.kind === 'num' && b.kind === 'num') {
      eq = a.value === b.value;
    } else {
      return 'unknown';
    }
    if (eq === null) return 'unknown';
    return eq === (cmp === '==') ? 'true' : 'false';
  }
  if (a.kind === 'num' && b.kind === 'num') {
    switch (cmp) {
      case '>=':
        return a.value >= b.value ? 'true' : 'false';
      case '<=':
        return a.value <= b.value ? 'true' : 'false';
      case '>':
        return a.value > b.value ? 'true' : 'false';
      case '<':
        return a.value < b.value ? 'true' : 'false';
      default:
        return 'unknown';
    }
  }
  return 'unknown';
}

export function evalTerm(assign: Record<string, DomainValue>, term: GateTerm): Kleene {
  if (!term || term.unparsed || !term.var) return 'unknown';
  const a = assign[term.var] ?? UNK;
  const raw = (term.value ?? '').trim();
  const varMatch = VAR_REF_RE.exec(raw);
  if (varMatch) {
    return valuesCmp(a, assign[varMatch[1]] ?? UNK, term.cmp);
  }
  if (raw.startsWith('@')) return 'unknown';
  if (a.kind === 'bool') {
    const lit = boolLiteral(raw);
    return lit === null ? 'unknown' : valuesCmp(a, BOOL(lit), term.cmp);
  }
  if (a.kind === 'str' || a.kind === 'strd') {
    return valuesCmp(a, raw === '' ? S_EMPTY : S_LIT(raw), term.cmp);
  }
  if (a.kind === 'num') {
    const n = numLiteral(raw);
    return n === null ? 'unknown' : valuesCmp(a, NUM(n), term.cmp);
  }
  return 'unknown';
}

function kleeneAnd(a: Kleene, b: Kleene): Kleene {
  if (a === 'false' || b === 'false') return 'false';
  if (a === 'unknown' || b === 'unknown') return 'unknown';
  return 'true';
}

function kleeneOr(a: Kleene, b: Kleene): Kleene {
  if (a === 'true' || b === 'true') return 'true';
  if (a === 'unknown' || b === 'unknown') return 'unknown';
  return 'false';
}

export function evalFormula(
  assign: Record<string, DomainValue>,
  terms: GateTerm[],
  grouping: 'and_tighter' | 'left_chain' = 'and_tighter'
): Kleene {
  if (terms.length === 0) return 'true';
  if (grouping === 'left_chain') {
    let out = evalTerm(assign, terms[0]);
    for (let i = 1; i < terms.length; i++) {
      const t = terms[i];
      const ev = evalTerm(assign, t);
      out = t.connective === 'and' ? kleeneAnd(out, ev) : kleeneOr(out, ev);
    }
    return out;
  }
  const groups: GateTerm[][] = [];
  let cur: GateTerm[] = [terms[0]];
  for (let i = 1; i < terms.length; i++) {
    const t = terms[i];
    if (t.connective === 'or') {
      groups.push(cur);
      cur = [t];
    } else {
      cur.push(t);
    }
  }
  groups.push(cur);
  let out: Kleene = 'false';
  for (const g of groups) {
    let acc: Kleene = 'true';
    for (const t of g) {
      acc = kleeneAnd(acc, evalTerm(assign, t));
    }
    out = kleeneOr(out, acc);
  }
  return out;
}

interface SearchResult {
  sat: Record<string, DomainValue> | null;
  unknownSeen: boolean;
  evals: number;
}

function search(
  domains: Record<string, DomainValue[]>,
  assume: Record<string, DomainValue>,
  terms: GateTerm[],
  grouping: 'and_tighter' | 'left_chain'
): SearchResult {
  const names = Object.keys(domains).filter((n) => !(n in assume));
  let evals = 0;
  let sat: Record<string, DomainValue> | null = null;
  let unknownSeen = false;

  const rec = (idx: number, assign: Record<string, DomainValue>): void => {
    if (sat !== null) return;
    const val = evalFormula(assign, terms, grouping);
    evals += 1;
    if (val === 'true') {
      sat = { ...assign };
      return;
    }
    if (val === 'false') {
      return;
    }
    if (idx === names.length) {
      unknownSeen = true;
      return;
    }
    const name = names[idx];
    for (const v of domains[name]) {
      assign[name] = v;
      rec(idx + 1, assign);
      delete assign[name];
      if (sat !== null) return;
    }
  };

  rec(0, { ...assume });
  return { sat, unknownSeen, evals };
}

function termStatuses(
  domains: Record<string, DomainValue[]>,
  assume: Record<string, DomainValue>,
  terms: GateTerm[]
): Record<number, 'satisfiable' | 'always_unknown' | 'always_false'> {
  const statuses: Record<number, 'satisfiable' | 'always_unknown' | 'always_false'> = {};
  for (let i = 0; i < terms.length; i++) {
    const t = terms[i];
    if (!t.var || t.unparsed) {
      statuses[i] = 'always_unknown';
      continue;
    }
    const name = t.var;
    const vals = name in assume ? [assume[name]] : domains[name] ?? [UNK];
    const outcomes = new Set(vals.map((v) => evalTerm({ [name]: v }, t)));
    if (outcomes.has('true')) statuses[i] = 'satisfiable';
    else if (outcomes.has('unknown')) statuses[i] = 'always_unknown';
    else statuses[i] = 'always_false';
  }
  return statuses;
}

function partitionAssignment(
  witness: Record<string, DomainValue> | null,
  assume: Record<string, DomainValue>,
  attackerModel: AttackerModel
): { attacker: Record<string, DomainValue>; platform: Record<string, DomainValue> } {
  const attacker: Record<string, DomainValue> = {};
  const platform: Record<string, DomainValue> = {};
  if (!witness) return { attacker, platform };
  for (const [name, val] of Object.entries(witness)) {
    const label = attackerModel[name]?.label ?? 'attacker';
    if (name in assume || label === 'pinned' || label === 'earned' || label === 'unwritten') {
      platform[name] = val;
    } else {
      attacker[name] = val;
    }
  }
  return { attacker, platform };
}

function solveToctou(
  domains: Record<string, DomainValue[]>,
  allDomains: Record<string, DomainValue[]>,
  assume: Record<string, DomainValue>,
  terms: GateTerm[],
  spec: ToctouSpec
): {
  verdict: 'open' | 'closed' | 'unknown';
  witness?: Record<string, DomainValue>;
  core: string[];
  theoryGaps: string[];
  unparsedTerms: string[];
  trace?: { state0: Record<string, string>; state1: Record<string, string> };
} {
  const gateVar = spec.gateVar;
  const subject = spec.subjectVar;
  const snapshots = spec.snapshots ?? {};
  const baseAssume: Record<string, DomainValue> = { ...assume };
  if (gateVar) {
    baseAssume[gateVar] = BOOL(true);
  }
  const sDom = (subject ? allDomains[subject] ?? domains[subject] : undefined) ?? [UNK];
  let unknownSeen = false;

  for (const s0 of sDom) {
    for (const s1Raw of sDom) {
      let s1 = s1Raw;
      if (domainValuesEqual(s1Raw, S_OTHER) && s0.kind === 'str') {
        s1 = { kind: 'strd', excluded: s0 };
      } else if (domainValuesEqual(s1Raw, s0)) {
        continue;
      }
      const a: Record<string, DomainValue> = { ...baseAssume };
      if (subject) a[subject] = s1;
      for (const [snapVar, kind] of Object.entries(snapshots)) {
        if (snapVar in domains) {
          a[snapVar] = kind === 'subject' ? s0 : UNK;
        }
      }
      const sub = search(domains, a, terms, 'and_tighter');
      if (sub.sat !== null) {
        if (subject) {
          sub.sat[subject] = s1;
          sub.sat[`${subject}@state0`] = s0;
        }
        const state0: Record<string, string> = {};
        const state1: Record<string, string> = {};
        if (subject) {
          state0[subject] = describeValue(s0);
          state1[subject] = describeValue(s1);
        }
        for (const [snapVar, kind] of Object.entries(snapshots)) {
          if (kind === 'subject') state0[snapVar] = describeValue(s0);
        }
        return {
          verdict: 'open',
          witness: sub.sat,
          core: [],
          theoryGaps: [],
          unparsedTerms: [],
          trace: { state0, state1 },
        };
      }
      unknownSeen = unknownSeen || sub.unknownSeen;
    }
  }
  if (unknownSeen) {
    return {
      verdict: 'unknown',
      core: [],
      theoryGaps: [
        '2-state frame hit an UNKNOWN evaluation (unmodeled type or two unconstrained strings) — cannot prove closed',
      ],
      unparsedTerms: [],
    };
  }
  return { verdict: 'closed', core: [], theoryGaps: [], unparsedTerms: [] };
}

export function solveGate(
  gate: GateFormula | null | undefined,
  varModel: VarModel,
  attackerModel: AttackerModel,
  question: 'reach' | 'toctou' | 'confirm' = 'reach',
  assume?: Record<string, DomainValue>,
  toctou?: ToctouSpec
): GateSolveResult {
  const assumed = { ...(assume ?? {}) };
  const terms = gate?.terms ?? [];
  if (terms.length === 0) {
    return {
      verdict: 'open',
      question,
      core: [],
      theoryGaps: [],
      unparsedTerms: [],
      assignment: null,
      attackerChosen: {},
      platformRequired: {},
      solver: 'internal:finite-domain',
      note: 'no gate — always satisfiable',
    };
  }

  const relevant = new Set<string>();
  for (const t of terms) {
    if (t.var) relevant.add(t.var);
    const m = VAR_REF_SEARCH_RE.exec(t.value ?? '');
    if (m) relevant.add(m[1]);
  }
  for (const name of Object.keys(assumed)) relevant.add(name);

  const allDomains = varModel.domains ?? {};
  const domains: Record<string, DomainValue[]> = {};
  for (const name of relevant) {
    domains[name] = [...(allDomains[name] ?? [UNK])];
  }

  const relevantList = [...relevant];
  const gaps = (varModel.notes ?? []).filter((n) =>
    relevantList.some((v) => n.startsWith(`${v}:`))
  );

  for (const [name, val] of Object.entries(assumed)) {
    if (name in domains) domains[name] = [val];
  }

  let product = 1;
  for (const name of Object.keys(domains)) {
    if (!(name in assumed)) {
      product *= Math.max(1, domains[name].length);
    }
    if (product > DOMAIN_CAP) {
      return {
        verdict: 'unknown',
        question,
        core: [],
        theoryGaps: [`domain product > ${DOMAIN_CAP} — cannot exhaustively decide`],
        unparsedTerms: [],
        assignment: null,
        attackerChosen: {},
        platformRequired: {},
        solver: 'internal:finite-domain',
      };
    }
  }

  let verdict: 'open' | 'closed' | 'unknown';
  let witness: Record<string, DomainValue> | undefined;
  let core: string[] = [];
  let theoryGaps: string[] = [];
  let unparsedTerms: string[] = terms.filter((t) => t.unparsed).map((t) => t.text);
  let toctouTrace: { state0: Record<string, string>; state1: Record<string, string> } | undefined;

  if (question === 'toctou') {
    const res = solveToctou(domains, allDomains, assumed, terms, toctou ?? {});
    verdict = res.verdict;
    witness = res.witness;
    core = res.core;
    theoryGaps = res.theoryGaps;
    unparsedTerms = res.unparsedTerms;
    toctouTrace = res.trace;
  } else {
    const res = search(domains, assumed, terms, 'and_tighter');
    if (res.sat !== null) {
      verdict = 'open';
      witness = res.sat;
    } else if (res.unknownSeen) {
      verdict = 'unknown';
      theoryGaps.push(
        "assignment space exhausted with an UNKNOWN evaluation (unmodeled type, string 'other' vs literal, or unparsed term) — cannot prove closed"
      );
    } else {
      verdict = 'closed';
      const statuses = termStatuses(domains, assumed, terms);
      core = terms
        .map((t, i) => ({ t, i }))
        .filter(({ i }) => statuses[i] === 'always_false')
        .map(({ t }) => t.text || `@variables.${t.var} ${t.cmp} ${t.value}`);
      if (core.length === 0) {
        core = [
          'conjunction unsatisfiable: ' +
            terms
              .filter((t) => !t.unparsed)
              .map((t) => t.text || `@variables.${t.var} ${t.cmp} ${t.value}`)
              .join(' AND '),
        ];
      }
    }
  }

  if (gate?.connective === 'mixed' && (verdict === 'open' || verdict === 'closed')) {
    const alt = search(domains, assumed, terms, 'left_chain');
    const altSat = alt.sat !== null;
    if ((verdict === 'open') !== altSat) {
      verdict = 'unknown';
      witness = undefined;
      core = [];
      theoryGaps = [
        'mixed and/or chain: and-binds-tighter and left-to-right groupings disagree on satisfiability — refusing to pick a grouping',
      ];
    }
  }

  const { attacker, platform } = partitionAssignment(witness ?? null, assumed, attackerModel);
  const attackerChosen: Record<string, string> = {};
  const platformRequired: Record<string, string> = {};
  for (const [k, v] of Object.entries(attacker)) attackerChosen[k] = describeValue(v);
  for (const [k, v] of Object.entries(platform)) platformRequired[k] = describeValue(v);

  return {
    verdict,
    question,
    core,
    theoryGaps: [...theoryGaps, ...gaps],
    unparsedTerms,
    assignment: witness ? { ...witness } : null,
    attackerChosen,
    platformRequired,
    solver: 'internal:finite-domain',
    ...(toctouTrace ? { toctouTrace } : {}),
  };
}

function writerValues(model: MinimalProgramForSolver, name: string): { values: string[]; free: boolean } {
  const values: string[] = [];
  let free = Boolean(model.variables[name]?.external);
  for (const e of model.effects) {
    if (e.var !== name) continue;
    const v = (e.value ?? '').trim();
    if (v === '...' || v.startsWith('@')) free = true;
    else values.push(v.replace(/^"+|"+$/g, ''));
  }
  for (const a of Object.values(model.actions)) {
    if (a.type === 'utils.setVariables' && a.with && name in a.with) {
      const v = (a.with[name] ?? '').trim();
      if (v === '...' || v.startsWith('@')) free = true;
      else values.push(v.replace(/^"+|"+$/g, ''));
    }
  }
  return { values, free };
}

function typedLiteral(value: string, vtype: string): DomainValue | null {
  if (vtype === 'boolean') {
    const b = boolLiteral(value);
    return b === null ? null : BOOL(b);
  }
  if (NUMBER_TYPES.has(vtype)) {
    const n = numLiteral(value);
    return n === null ? null : NUM(n);
  }
  if (STRING_TYPES.has(vtype)) {
    return value === '' ? S_EMPTY : S_LIT(value);
  }
  return null;
}

export function buildVarModel(model: MinimalProgramForSolver): VarModel {
  const literals: Record<string, string[]> = {};
  for (const gate of model.gates) {
    for (const t of gate.terms ?? []) {
      if (t.var && t.value !== null) {
        (literals[t.var] ??= []).push(t.value);
      }
    }
  }
  const domains: Record<string, DomainValue[]> = {};
  const notes: string[] = [];
  const names = new Set([...Object.keys(model.variables), ...Object.keys(literals)]);

  for (const name of names) {
    const info = model.variables[name] ?? {};
    const vtype = (info.type ?? '').toLowerCase().split('[')[0];
    let dom: DomainValue[];

    if (vtype === 'boolean') {
      dom = [BOOL(true), BOOL(false)];
    } else if (STRING_TYPES.has(vtype)) {
      const lits: string[] = [];
      for (const raw of literals[name] ?? []) {
        const s = raw.trim();
        if (s && boolLiteral(s) === null && numLiteral(s) === null && !lits.includes(s)) {
          lits.push(s);
        }
      }
      dom = [S_EMPTY, ...lits.map(S_LIT), S_OTHER];
      if (vtype === 'picklist' || vtype === 'enum') {
        notes.push(`${name}: declared picklist values are not parsed — domain is empty/literals/other`);
      }
    } else if (NUMBER_TYPES.has(vtype)) {
      const thSet = new Set<number>();
      for (const raw of literals[name] ?? []) {
        const n = numLiteral(raw);
        if (n !== null) thSet.add(n);
      }
      const th = [...thSet].sort((a, b) => a - b);
      if (th.length > 0) {
        dom = [NUM(th[0] - 1)];
        for (let i = 0; i < th.length - 1; i++) {
          dom.push(NUM(th[i]), NUM((th[i] + th[i + 1]) / 2));
        }
        dom.push(NUM(th[th.length - 1]), NUM(th[th.length - 1] + 1));
      } else {
        dom = [NUM(0)];
      }
    } else {
      dom = [UNK];
      if (name in model.variables) {
        notes.push(`${name}: type '${vtype || 'untyped'}' has no modeled domain — comparisons on it are UNKNOWN`);
      }
    }

    const { values, free } = writerValues(model, name);
    if (!free && values.length === 0) {
      if (info.kind === 'mutable' || info.kind === 'fixed') {
        const def = typedLiteral(info.default ?? '', vtype);
        if (def !== null) dom = [def];
      }
    } else if (!free && values.length > 0) {
      const restricted: DomainValue[] = [];
      const def = typedLiteral(info.default ?? '', vtype);
      if (def !== null) restricted.push(def);
      for (const v of values) {
        const tv = typedLiteral(v, vtype);
        if (tv !== null && !restricted.some((d) => domainValuesEqual(d, tv))) {
          restricted.push(tv);
        }
      }
      if (restricted.length > 0) dom = restricted;
    }

    domains[name] = dom;
  }

  return { domains, notes };
}

export function buildAttackerModel(model: MinimalProgramForSolver): AttackerModel {
  const out: AttackerModel = {};
  const names = new Set<string>(Object.keys(model.variables));
  for (const g of model.gates) {
    for (const t of g.terms ?? []) {
      if (t.var) names.add(t.var);
    }
  }
  for (const name of names) {
    const info = model.variables[name] ?? {};
    const { values, free } = writerValues(model, name);
    const effectsOn = model.effects.filter((e) => e.var === name);
    const onlyOutputs =
      effectsOn.length > 0 && effectsOn.every((e) => (e.value ?? '').trim().startsWith('@outputs'));
    const kind = info.kind ?? '';
    let label: AttackerControlLabel;
    if ((kind === 'linked' || kind === 'fixed') && !info.external && !free) {
      label = 'pinned';
    } else if (values.length === 0 && !free && effectsOn.length === 0) {
      label = 'unwritten';
    } else if (info.external) {
      label = 'attacker';
    } else if (onlyOutputs && CONFIRM_RE.test(name)) {
      label = 'earned';
    } else {
      label = 'attacker';
    }
    out[name] = { label };
  }
  return out;
}
