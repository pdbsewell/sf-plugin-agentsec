/**
 * Lists what the Apex class or Flow behind an action does with the action's inputs: what it compares,
 * looks up and writes, and whether a condition lets the change through or stops it.
 */

import { extractAllTags, extractBlocks, extractFirstTag } from '../auditors/flowAccess.js';
import { type ApexEvent, CALL, INPUT, LABEL, LITERAL, PART, PERMISSION, type Records, readField, SIGNED_IN, traceApexEvents, Value } from './apexText.js';
import type { Statement } from './apexScope.js';
import { ObjectSchema, type TextSource } from './customerText.js';
import type { TextSources } from './textSources.js';

/** Where a value comes from: a field of a record, or one of the sources below. */
export interface Origin {
  object: string;
  field: string;
}

/** Sources that aren't records. The field is the input's name, the text, or the detail of the user. */
export { CALL, INPUT, LABEL, LITERAL, PART, PERMISSION, SIGNED_IN };

/** True when the change only happens if the condition holds, false when only if it doesn't. */
type Allows = boolean | undefined;

export type Fact =
  /** `gates` when the change depends on it. Without that, the code only looks at the values. */
  | { kind: 'compare'; left: Origin[]; right: Origin[]; equal: boolean; ordered: boolean; allows: Allows; gates: boolean }
  | { kind: 'test'; value: Origin[]; equal: boolean; allows: Allows; gates: boolean }
  | { kind: 'filter'; object: string; field: string; value: Origin[]; equal: boolean }
  | { kind: 'call'; name: string; receiver: Origin[]; args: Origin[]; unread: boolean }
  | { kind: 'write'; object: string; field: string; value: Origin[] }
  | { kind: 'change'; verb: string; objects: string[] };

export interface ActionFacts {
  facts: Fact[];
  /** Record fields that are read. */
  reads: Origin[];
  /** Changes are limited by what the running user may edit. */
  asUser: boolean;
  /** What a Flow gives back in its output variables. */
  answers?: Origin[][];
}

/** Keeps the name of every field, not only of those that hold customer text. */
class EveryField extends ObjectSchema {
  public override source(object: string, field: string): TextSource {
    return { object, field, author: 'possible', minor: true };
  }

  public override textOf(): TextSource[] {
    return [];
  }
}

const schema = new EveryField();

/**
 * Adds the facts of an action or subflow that a Flow runs. When it changes nothing itself, what it checks
 * only counts if a decision of the Flow reads its answer, or if it stops the Flow with an error.
 */
function answered(facts: Fact[], step: string, inner: ActionFacts): Fact[] {
  if (inner.facts.some((f) => f.kind === 'change')) return [...facts, ...inner.facts];
  const isAnswer = (o: Origin): boolean => o.object === CALL && o.field === step;
  const isNull = (side: Origin[]): boolean => side.length > 0 && side.every((o) => o.object === LITERAL && o.field === 'null');
  const uses = facts.flatMap((f) => ((f.kind === 'compare' && f.gates && [...f.left, ...f.right].some(isAnswer)) || (f.kind === 'test' && f.gates && f.value.some(isAnswer)) ? [f] : []));
  const decides = uses.length > 0;
  /** Whether the change needs the answer to be yes. Undefined when that isn't clear. */
  const needs = uses.map((f) => (f.allows === undefined ? undefined : (f.equal === f.allows) !== (f.kind === 'compare' && (isNull(f.left) || isNull(f.right)))));
  const allows = needs.every((n) => n === needs[0]) ? needs[0] : undefined;
  // The code could be read, so its name doesn't have to say what it does
  const known = (list: Origin[]): Origin[] => list.map((o) => (isAnswer(o) ? { object: CALL, field: 'answer' } : o));
  const given = [...(inner.answers ?? []), ...inner.facts.flatMap((f) => (f.kind === 'write' && !f.object ? [f.value] : []))].map((v) => v.filter((o) => o.object !== INPUT && o.object !== PART));
  return [
    ...facts.map((f) => (f.kind === 'compare' ? { ...f, left: known(f.left), right: known(f.right) } : f.kind === 'test' ? { ...f, value: known(f.value) } : f)),
    ...inner.facts.map((f) => ((f.kind === 'compare' || f.kind === 'test') && f.allows === undefined ? { ...f, gates: decides, allows: f.gates ? undefined : allows } : f)),
    ...(decides ? given.filter((v) => v.length > 0).map((value): Fact => ({ kind: 'test', value, equal: true, allows, gates: true })) : []),
  ];
}
const MAX_DEPTH = 10;
const DML_RE = /\b(?:update|upsert|delete|undelete|merge)\s+(?![=.)])\S|\bDatabase\s*\.\s*(?:update|upsert|delete|undelete|merge)\w*\s*\(|\bApproval\s*\.\s*process\s*\(/i;
const INSERT_RE = /\binsert\s+(?![=.)])\S|\bDatabase\s*\.\s*insert\w*\s*\(|\bEventBus\s*\.\s*publish\w*\s*\(/i;
/** What counts when the code changes no records itself. */
const HAND_OFF_RE = /\.\s*(?:send|start)\s*\(/i;
const AS_USER_RE = /\b(?:insert|update|upsert|delete|merge)\s+as\s+user\b|AccessLevel\s*\.\s*USER_MODE|\bstripInaccessible\s*\(|\.\s*isUpdateable\s*\(/i;

const source = (object: string, field: string): Value => Value.text({ object, field, author: 'possible' });

function origins(value: Value): Origin[] {
  const out = [...value.text.values()].map(({ object, field }) => ({ object, field }));
  for (const r of value.records.values()) {
    out.push({ object: r.object, field: '*' });
    for (const s of r.fields?.values() ?? []) if (s) out.push({ object: s.object, field: s.field });
    for (const inner of r.related.values()) out.push(...origins(Value.records(inner)));
  }
  return out;
}

/** Statements inside the block that starts after this one, and the position after it. */
function bodyOf(statements: Statement[], at: number): { body: Statement[]; next: number } {
  let next = at + 1;
  while (next < statements.length && statements[next].depth > statements[at].depth) next += 1;
  return { body: statements.slice(at + 1, next), next };
}

/** Says for each `if` whether the change happens inside it, or only when its condition is false. */
type Gate = { gates: boolean; allows: Allows };
function gatesOf(statements: Statement[], events: ApexEvent[], unread: RegExp | undefined): (event: Extract<ApexEvent, { kind: 'compare' | 'test' }>) => Gate {
  const updates = events.some((e) => e.kind === 'dml' && e.verb !== 'insert') || statements.some((s) => DML_RE.test(s.text));
  const changes = updates ? DML_RE : statements.some((s) => INSERT_RE.test(s.text)) ? INSERT_RE : new RegExp([HAND_OFF_RE, ...(unread ? [unread] : [])].map((r) => r.source).join('|'), 'i');
  const written = new Set(events.flatMap((e) => (e.kind === 'write' && /__c$|^status$|^stagename$/i.test(e.field) && e.object ? [e.at] : [])));
  const methods = new Map<string, { from: number; to: number }>();
  statements.forEach((s, at) => {
    const name = s.end === '{' && !/^(?:if|for|while|else|try|catch|do|switch|return|new)\b/i.test(s.text) ? /([A-Za-z_]\w*)\s*\([^()]*\)\s*$/.exec(s.text)?.[1] : undefined;
    if (name) methods.set(name.toLowerCase(), { from: at + 1, to: bodyOf(statements, at).next });
  });
  const acting = new Set(statements.flatMap((s, at) => (changes.test(s.text) || written.has(at) ? [at] : [])));
  for (let before = -1; before !== acting.size; ) {
    before = acting.size;
    const names = [...methods].flatMap(([name, { from, to }]) => ([...acting].some((a) => a >= from && a < to) ? [name] : []));
    if (names.length === 0) break;
    const calls = new RegExp(String.raw`(?<!new\s)\b(?:${names.join('|')})\s*\(`, 'i');
    statements.forEach((s, at) => {
      if (calls.test(s.text) && !methods.has((/([A-Za-z_]\w*)\s*\([^()]*\)\s*$/.exec(s.end === '{' ? s.text : '')?.[1] ?? '').toLowerCase())) acting.add(at);
    });
  }
  const acts = (from: number, to: number): boolean => [...acting].some((a) => a >= from && a < to);
  /** Variables that the block sets and that some condition reads. Setting only a message decides nothing. */
  const decides = (body: Statement[]): boolean =>
    body.some((s) => {
      const name = /^(?:[A-Za-z_][\w.]*(?:<[^=]*>)?(?:\[\])?\s+)?(?:this\s*\.\s*)?([A-Za-z_]\w*)\s*(?:[+]?=(?!=)|\.\s*add\w*\s*\()/.exec(s.text)?.[1];
      const reads = name && new RegExp(String.raw`(?<![.\w])${name}\b`, 'i');
      return reads && statements.some((x) => (/^(?:else\s+)?(?:if|while|for|switch)\b/i.test(x.text) || /^return\b|\?[^:]*:/i.test(x.text) || changes.test(x.text)) && reads.test(x.text));
    });
  const known = new Map<number, Gate>();
  const read = (at: number): Gate => {
    const text = statements[at]?.text ?? '';
    if (!/^(?:else\s+)?(?:if|while|for)\b/i.test(text)) return { gates: false, allows: undefined };
    const { body, next } = bodyOf(statements, at);
    if (/^for\b/i.test(text)) return acts(at + 1, next) ? { gates: true, allows: true } : { gates: decides(body) || body.some((s) => /^return\b/i.test(s.text)), allows: undefined };
    // What a yes or no means is up to whoever asked
    if (body.some((s) => /^return\s+(?:true|false)$/i.test(s.text))) return { gates: true, allows: undefined };
    const leaves = /^(?:throw|return|continue|break)\b/i.test(body.filter((s) => s.text).at(-1)?.text ?? '') || body.some((s) => /\.\s*addError\s*\(/i.test(s.text));
    const inside = acts(at + 1, next);
    if (inside && !leaves) return { gates: true, allows: true };
    // `if (fine) { change; return; }` with a refusal after it
    if (inside) return { gates: true, allows: !acts(next, statements.length) || body.some((s) => DML_RE.test(s.text)) };
    if (leaves) return { gates: true, allows: false };
    let end = next;
    while (/^else\b/i.test(statements[end]?.text ?? '') || (statements[end] && statements[end].depth === statements[at].depth && !statements[end].text && statements[end].end === '{')) end = bodyOf(statements, end).next;
    if (acts(next, end)) return { gates: true, allows: false };
    return { gates: decides(body), allows: undefined };
  };
  /** The code goes on with the change after the exception. */
  const swallowed = (at: number): boolean => {
    for (let i = at - 1, depth = statements[at].depth; i >= 0; i--) {
      if (statements[i].depth >= depth) continue;
      depth = statements[i].depth;
      if (!/^try\b/i.test(statements[i].text)) continue;
      const { next } = bodyOf(statements, i);
      const handler = statements.findIndex((s, n) => n >= next && /^catch\b/i.test(s.text));
      if (handler < 0 || acts(at + 1, next)) continue;
      const { body, next: after } = bodyOf(statements, handler);
      if (!body.some((s) => /^(?:throw|return|continue|break)\b/i.test(s.text)) && acts(after, statements.length)) return true;
    }
    return false;
  };
  return (event) => {
    const { at } = event;
    if (event.forced) return swallowed(at) ? { gates: false, allows: undefined } : { gates: true, allows: true };
    if (event.choice) {
      const text = statements[at].text;
      const name = /^(?:[A-Za-z_][\w.]*(?:<[^=]*>)?\s+)?([A-Za-z_]\w*)\s*=(?!=)/.exec(text)?.[1];
      return { gates: written.has(at) || changes.test(text) || (name !== undefined && decides([statements[at]])), allows: undefined };
    }
    const found = known.get(at) ?? read(at);
    known.set(at, found);
    return found;
  };
}

/** Combines the facts of an action with those of the classes and Flows it calls. */
export class ActionFactReader {
  private readonly known = new Map<string, ActionFacts | undefined>();

  public constructor(private readonly sources: TextSources) {}

  /** Undefined when the code isn't in the project. */
  public of(type: string, target: string, inputs: string[]): ActionFacts | undefined {
    const name = target.split('?')[0];
    const key = `${type}:${name}:${inputs.join()}`.toLowerCase();
    if (!this.known.has(key)) this.known.set(key, this.read(type, name, new Map(inputs.map((i) => [i, source(INPUT, i)])), []));
    return this.known.get(key);
  }

  private read(type: string, name: string, given: Map<string, Value>, callers: string[]): ActionFacts | undefined {
    const key = `${type}:${name}`.toLowerCase();
    if (callers.includes(key) || callers.length > MAX_DEPTH) return { facts: [], reads: [], asUser: true };
    if (/^apex$/i.test(type)) return this.apex(name, given);
    if (/^flow$/i.test(type)) return this.flow(name, given, [...callers, key]);
    return undefined;
  }

  private apex(name: string, given: Map<string, Value>): ActionFacts | undefined {
    const linked = this.sources.linkedApex(name);
    if (!linked) return undefined;
    const { events, statements } = traceApexEvents(linked, schema, (n) => this.sources.knowsType(n), given);
    const unread = [...new Set(events.flatMap((e) => (e.kind === 'call' && e.unread ? [e.name.split('.').at(-1)!.replace(/\W/g, '')] : [])))].filter(Boolean);
    const gate = gatesOf(statements, events, unread.length > 0 ? new RegExp(String.raw`\b(?:${unread.join('|')})\s*\(`) : undefined);
    const facts = events.flatMap((e): Fact[] => {
      switch (e.kind) {
        case 'compare': {
          return [{ kind: 'compare', left: origins(e.left), right: origins(e.right), equal: e.equal, ordered: e.ordered, ...gate(e) }];
        }
        case 'test':
          return [{ kind: 'test', value: origins(e.value), equal: e.equal, ...gate(e) }];
        case 'filter':
          return [{ kind: 'filter', object: e.object, field: e.field, value: origins(e.value), equal: e.equal }];
        case 'call':
          return [{ kind: 'call', name: e.name, receiver: origins(e.receiver), args: e.args.flatMap(origins), unread: e.unread }];
        case 'write':
          return [{ kind: 'write', object: e.object ?? '', field: e.field, value: origins(e.value) }];
        default:
          return [{ kind: 'change', verb: e.verb, objects: [...new Set([...e.records.records.values()].map((r) => r.object))] }];
      }
    });
    const reads = [...linked.code.matchAll(/\bselect\b([\s\S]*?)\bfrom\s+([A-Za-z_]\w*)/gi)].flatMap(([, fields, object]) =>
      fields.split(',').map((f) => ({ object, field: f.trim() }))
    );
    return { facts, reads, asUser: AS_USER_RE.test(linked.code) };
  }

  private flow(name: string, given: Map<string, Value>, callers: string[]): ActionFacts | undefined {
    const xml = this.sources.files.flows.get(name.toLowerCase());
    if (xml === undefined) return undefined;
    const reader = new FlowReader(xml, given, callers.length > 1);
    const mode = extractFirstTag(xml, 'runInMode') ?? 'DefaultMode';
    const out: ActionFacts = { facts: reader.facts(), reads: reader.reads, asUser: /^DefaultMode$/i.test(mode), answers: reader.answers() };
    for (const { step, type, target, inputs } of reader.calls) {
      const inner = this.read(type, target, inputs, callers);
      if (inner) {
        out.facts = answered(out.facts, step, inner);
        out.reads.push(...inner.reads);
        if (inner.facts.some((f) => f.kind === 'change')) out.asUser &&= inner.asUser;
      } else if (!/^(?:email\w*|chatterPost|customNotificationAction|submit)$/i.test(type)) {
        out.facts.push({ kind: 'call', name: target || type, receiver: [], args: [...inputs.values()].flatMap(origins), unread: true });
      }
    }
    return out;
  }
}

const unescape = (text: string): string =>
  text.replace(/&quot;/g, '"').replace(/&apos;|&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
/** Functions of a formula that only ask whether something is filled in, or how long it is. */
const FILLED_RE = /\b(?:ISBLANK|ISNULL|LEN|BEGINS|ISNUMBER)\s*\(/gi;
/** Functions that only look at a part of a text, or at its format. */
const PIECE_RE = /\b(?:LEFT|RIGHT|MID|FIND|CONTAINS|REGEX|INCLUDES)\s*\(/gi;

/** Takes the calls of these functions out of a formula. */
function withoutCalls(text: string, functions: RegExp): { rest: string; calls: string[] } {
  const calls: string[] = [];
  let rest = '';
  let from = 0;
  for (const m of text.matchAll(functions)) {
    if (m.index < from) continue;
    let end = m.index + m[0].length;
    for (let depth = 1, quote = ''; end < text.length && depth > 0; end++) {
      const c = text[end];
      if (quote) quote = c === quote ? '' : quote;
      else if (c === '"' || c === "'") quote = c;
      else if (c === '(') depth += 1;
      else if (c === ')') depth -= 1;
    }
    calls.push(text.slice(m.index, end));
    rest += text.slice(from, m.index);
    from = end;
  }
  return { rest: rest + text.slice(from), calls };
}

/** The same values, with inputs marked as no longer whole. `unlessFound` keeps them when a record's list is searched for them. */
function pieceOf(value: Value, unlessFound = false): Value {
  if (unlessFound && [...value.text.values()].some((s) => !s.object.startsWith('$'))) return value;
  const out = Value.records(...value.records.values());
  for (const s of value.text.values()) out.add(Value.text(s.object === INPUT ? { ...s, object: PART } : s));
  return out;
}

class FlowReader {
  public readonly calls: Array<{ step: string; type: string; target: string; inputs: Map<string, Value> }> = [];
  public readonly reads: Origin[] = [];
  private readonly values = new Map<string, Value>();
  private readonly types = new Map<string, string>();
  private size = 0;

  /** `isCalled`: another Flow runs this one and may act on its answer. */
  public constructor(private readonly xml: string, given: Map<string, Value>, private readonly isCalled = false) {
    for (const b of this.blocks('variables')) {
      const object = extractFirstTag(b, 'objectType');
      if (object) this.types.set(this.name(b).toLowerCase(), object);
    }
    for (const b of this.blocks('recordLookups')) this.types.set(this.name(b).toLowerCase(), extractFirstTag(b, 'object') ?? '');
    given.forEach((value, name) => this.give(name, value));
    for (let before = -1; before !== this.size; ) {
      before = this.size;
      this.spread();
    }
  }

  private blocks(tag: string, xml = this.xml): string[] {
    return extractBlocks(xml, tag);
  }

  private name(block: string): string {
    return extractFirstTag(block, 'name') ?? '';
  }

  private give(reference: string, value: Value): void {
    const key = reference.toLowerCase();
    const known = this.values.get(key) ?? new Value();
    const before = known.size;
    this.values.set(key, known.add(value));
    this.size += known.size - before;
  }

  private get(reference: string): Value {
    const names = reference.trim().split('.');
    const [first, second = ''] = names;
    if (/^\$User$/i.test(first)) return source(SIGNED_IN, names.slice(1).join('.'));
    if (/^\$(?:Permission|Profile|UserRole)$/i.test(first)) return source(PERMISSION, second);
    if (names.length === 1) return new Value().add(this.values.get(first.toLowerCase()));
    let value = new Value().add(this.values.get(first.toLowerCase()));
    for (const n of names.slice(1)) {
      // `Check.ok` is what an action or subflow answers
      const answers = [...value.text.values()].filter((s) => s.object === CALL).map((s) => Value.text(s));
      value = readField(schema, value.records.values(), n).add(...answers);
    }
    return value.add(this.values.get(names.join('.').toLowerCase()));
  }

  private merged(text: string): Value {
    const named = (t: string): Value => new Value().add(...[...t.matchAll(/\{!\s*([^}]+?)\s*\}/g)].map((m) => this.get(m[1])));
    const { rest, calls } = withoutCalls(withoutCalls(unescape(text), FILLED_RE).rest, PIECE_RE);
    return named(rest).add(...calls.map((c) => pieceOf(named(c), true)));
  }

  private valueIn(block: string): Value {
    const texts = extractAllTags(block, 'stringValue');
    return new Value().add(
      ...extractAllTags(block, 'elementReference').map((r) => this.get(r)),
      ...texts.map((t) => this.merged(t)),
      ...[...texts.filter((t) => !t.includes('{!')), ...extractAllTags(block, 'booleanValue')].map((t) => source(LITERAL, t))
    );
  }

  private spread(): void {
    for (const b of this.blocks('recordLookups')) {
      const object = extractFirstTag(b, 'object') ?? '';
      const record: Records = { object, related: new Map() };
      for (const to of [this.name(b), extractFirstTag(b, 'outputReference')]) if (to) this.give(to, Value.records(record));
      for (const a of this.blocks('outputAssignments', b)) this.give(extractFirstTag(a, 'assignToReference') ?? '', source(object, extractFirstTag(a, 'field') ?? ''));
    }
    for (const tag of ['constants', 'variables']) for (const b of this.blocks(tag)) this.give(this.name(b), this.valueIn(extractBlocks(b, 'value')[0] ?? ''));
    for (const b of [...this.blocks('actionCalls'), ...this.blocks('subflows')]) {
      const result = source(CALL, this.name(b));
      this.give(this.name(b), result);
      for (const a of [...this.blocks('outputAssignments', b), ...this.blocks('outputParameters', b)]) this.give(extractFirstTag(a, 'assignToReference') ?? '', result);
    }
    for (const b of this.blocks('assignmentItems')) this.give(extractFirstTag(b, 'assignToReference') ?? '', this.valueIn(extractBlocks(b, 'value')[0] ?? ''));
    for (const b of this.blocks('loops')) {
      const items = this.get(extractFirstTag(b, 'collectionReference') ?? '');
      for (const to of [this.name(b), extractFirstTag(b, 'assignNextValueToReference')]) if (to) this.give(to, items);
    }
    for (const b of this.blocks('collectionProcessors')) this.give(this.name(b), this.get(extractFirstTag(b, 'collectionReference') ?? ''));
    for (const b of this.blocks('formulas')) {
      const expression = extractFirstTag(b, 'expression') ?? '';
      this.give(this.name(b), this.merged(expression));
      for (const [, text] of unescape(expression).matchAll(/"([\w ./-]{1,40})"/g)) this.give(this.name(b), source(LITERAL, text));
    }
    for (const b of this.blocks('textTemplates')) this.give(this.name(b), this.merged(extractFirstTag(b, 'text') ?? ''));
  }

  /** Whether a change can follow, going on from a step. */
  private acts(from: Array<string | undefined>): boolean {
    const steps = new Map<string, { block: string; changes: boolean }>();
    for (const tag of ['assignments', 'decisions', 'loops', 'recordLookups', 'recordCreates', 'recordUpdates', 'recordDeletes', 'actionCalls', 'subflows', 'collectionProcessors', 'transforms', 'customErrors']) {
      for (const block of this.blocks(tag)) {
        const mail = tag === 'actionCalls' && !/^(?:apex|flow)$/i.test(extractFirstTag(block, 'actionType') ?? '');
        steps.set(this.name(block), { block, changes: /^(?:recordCreates|recordUpdates|recordDeletes|subflows)$/.test(tag) || (tag === 'actionCalls' && !mail) });
      }
    }
    const queue = from.flatMap((f) => f ?? []);
    const seen = new Set<string>();
    while (queue.length > 0) {
      const next = queue.pop()!;
      const step = steps.get(next);
      if (!step || seen.has(next)) continue;
      if (step.changes) return true;
      seen.add(next);
      queue.push(...extractAllTags(step.block, 'targetReference'));
    }
    return false;
  }

  public answers(): Origin[][] {
    return this.blocks('variables').flatMap((b) => (/^true$/i.test(extractFirstTag(b, 'isOutput') ?? '') ? [origins(this.get(this.name(b)))] : []));
  }

  public facts(): Fact[] {
    const out: Fact[] = [];
    const objectOf = (b: string): string => extractFirstTag(b, 'object') ?? this.types.get((extractFirstTag(b, 'inputReference') ?? '').toLowerCase()) ?? '';
    for (const tag of ['recordLookups', 'recordUpdates', 'recordDeletes']) {
      for (const b of this.blocks(tag)) {
        const object = objectOf(b);
        if (tag === 'recordLookups') {
          const named = [...extractAllTags(b, 'queriedFields'), ...this.blocks('outputAssignments', b).flatMap((a) => extractAllTags(a, 'field'))];
          const used = [...this.xml.matchAll(new RegExp(String.raw`\b${this.name(b)}\.(\w+)`, 'g'))].map((m) => m[1]);
          this.reads.push(...[...named, ...used, '*'].map((field) => ({ object, field })));
        }
        for (const f of this.blocks('filters', b)) {
          out.push({ kind: 'filter', object, field: extractFirstTag(f, 'field') ?? '', value: origins(this.valueIn(f)), equal: !/^Not/i.test(extractFirstTag(f, 'operator') ?? '') });
        }
      }
    }
    for (const decision of this.blocks('decisions')) {
      const rules = this.blocks('rules', decision);
      const targets = rules.map((r) => extractFirstTag(extractBlocks(r, 'connector')[0] ?? '', 'targetReference'));
      const fallback = extractFirstTag(extractBlocks(decision, 'defaultConnector')[0] ?? '', 'targetReference');
      rules.forEach((rule, i) => {
        const yes = this.acts([targets[i]]);
        const otherwise = this.acts([fallback, ...targets.filter((_, n) => n !== i)]);
        // The change happens either way, so the condition protects nothing
        if (yes === otherwise && !this.isCalled) return;
        for (const c of this.blocks('conditions', rule)) {
          const operator = extractFirstTag(c, 'operator') ?? '';
          const whole = this.get(extractFirstTag(c, 'leftValueReference') ?? '');
          const left = origins(/^(?:StartsWith|EndsWith|Contains)$/i.test(operator) ? pieceOf(whole) : whole);
          const right = extractBlocks(c, 'rightValue')[0] ?? '';
          const gate = yes === otherwise ? { allows: undefined, gates: false } : { allows: yes, gates: true };
          const expected = !/<booleanValue>\s*false/i.test(right);
          if (/^(?:IsNull|IsBlank|IsEmpty)$/i.test(operator)) out.push({ kind: 'compare', left, right: [{ object: LITERAL, field: 'null' }], equal: expected, ordered: false, ...gate });
          else if (/<booleanValue>/.test(right)) out.push({ kind: 'test', value: left, equal: expected !== /^Not/i.test(operator), ...gate });
          else if (/^Was/i.test(operator)) out.push({ kind: 'test', value: left, equal: expected, ...gate });
          else out.push({ kind: 'compare', left, right: origins(this.valueIn(right)), equal: !/^Not/i.test(operator), ordered: /Than/i.test(operator), ...gate });
        }
      });
    }
    for (const b of this.blocks('formulas')) {
      const used = this.xml.split(new RegExp(String.raw`\b${this.name(b)}\b`)).length > 2;
      const side = String.raw`(\{![^}]+\}|"[^"]*"|\$?[\w.]+)`;
      for (const [, left, operator, right] of unescape(extractFirstTag(b, 'expression') ?? '').matchAll(new RegExp(String.raw`${side}\s*(==?|!=|<>)\s*${side}`, 'g'))) {
        const read = (t: string): Origin[] => (t.startsWith('"') ? [{ object: LITERAL, field: t.slice(1, -1) }] : origins(this.merged(t)));
        out.push({ kind: 'compare', left: read(left), right: read(right), equal: operator.startsWith('='), ordered: false, allows: undefined, gates: used });
      }
    }
    for (const [tag, verb] of [['recordCreates', 'insert'], ['recordUpdates', 'update'], ['recordDeletes', 'delete']]) {
      for (const b of this.blocks(tag)) {
        const object = objectOf(b);
        out.push({ kind: 'change', verb, objects: object ? [object] : [] });
        for (const a of this.blocks('inputAssignments', b)) out.push({ kind: 'write', object, field: extractFirstTag(a, 'field') ?? '', value: origins(this.valueIn(a)) });
      }
    }
    for (const b of this.blocks('assignmentItems')) {
      const [base, field] = (extractFirstTag(b, 'assignToReference') ?? '').split('.');
      const object = this.types.get(base.toLowerCase());
      if (field && object) out.push({ kind: 'write', object, field, value: origins(this.valueIn(extractBlocks(b, 'value')[0] ?? '')) });
    }
    for (const b of [...this.blocks('actionCalls'), ...this.blocks('subflows')]) {
      const given = [...this.blocks('inputAssignments', b), ...this.blocks('inputParameters', b)].map((a) => [this.name(a), this.valueIn(a)] as const);
      const subflow = extractFirstTag(b, 'flowName');
      this.calls.push({ step: this.name(b), type: subflow ? 'flow' : (extractFirstTag(b, 'actionType') ?? ''), target: subflow ?? extractFirstTag(b, 'actionName') ?? '', inputs: new Map(given) });
    }
    return out;
  }
}
