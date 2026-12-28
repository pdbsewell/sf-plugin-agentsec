/**
 * Follows customer-written text through an Apex class, from the queries that read it to the outputs
 * that the agent receives.
 *
 * It ignores the order of statements, so a value counts as carrying the text if any path could put it
 * there. Facts about the text, such as its length or whether it is empty, don't carry it.
 */

import { originalNames, type LinkedApex } from './apexCalls.js';
import { argumentsAt, DECLARATION_RE, endOf, GENERIC, LOOP_RE, splitTop, statementsOf } from './apexScope.js';
import type { ObjectSchema, TextSource } from './customerText.js';

/** Records from a query. Without a field list, any field can be read. */
export interface Records {
  object: string;
  fields?: Map<string, TextSource | undefined>;
  /** Records reached through a relationship, by its name. */
  related: Map<string, Records>;
}

/** What a value can hold. */
export class Value {
  public readonly text = new Map<string, TextSource>();
  public readonly records = new Map<string, Records>();
  /** Code or data behind the value that could not be read. */
  public readonly unread = new Set<string>();

  public get size(): number {
    return this.text.size + this.records.size + this.unread.size;
  }

  public add(...others: Array<Value | undefined>): this {
    for (const other of others) {
      if (!other || other === this) continue;
      other.text.forEach((s, k) => this.text.set(k, s));
      other.records.forEach((r, k) => this.records.set(k, r));
      other.unread.forEach((u) => this.unread.add(u));
    }
    return this;
  }

  public static text(...sources: Array<TextSource | undefined>): Value {
    const value = new Value();
    for (const s of sources) if (s) value.text.set(`${s.object}.${s.field}`.toLowerCase(), s);
    return value;
  }

  public static records(...all: Records[]): Value {
    const value = new Value();
    for (const r of all) value.records.set(describe(r), r);
    return value;
  }

  public static unread(label: string): Value {
    const value = new Value();
    value.unread.add(label);
    return value;
  }
}

function describe(r: Records): string {
  const related = [...r.related].map(([name, inner]) => `${name}:${describe(inner)}`);
  return `${r.object.toLowerCase()}(${r.fields ? [...r.fields.keys(), ...related].join() : '*'})`;
}

/** Everything written by customers in the records, for code that returns them whole. */
function textIn(schema: ObjectSchema, r: Records): TextSource[] {
  const own = r.fields ? [...r.fields.values()].flatMap((s) => s ?? []) : schema.textOf(r.object);
  return [...own, ...[...r.related.values()].flatMap((inner) => textIn(schema, inner))];
}

/** The value as text: records turned into a string or returned as they are. */
export function asText(schema: ObjectSchema, value: Value): Value {
  const out = Value.text(...value.text.values(), ...[...value.records.values()].flatMap((r) => textIn(schema, r)));
  value.unread.forEach((u) => out.unread.add(u));
  return out;
}

/** What reading a field of these records gives. */
export function readField(schema: ObjectSchema, records: Iterable<Records>, field: string): Value {
  const out = new Value();
  const key = field.toLowerCase();
  for (const r of records) {
    const inner = r.related.get(key);
    if (inner) out.add(Value.records(inner));
    else if (r.fields) out.add(Value.text(r.fields.get(key) ?? (r.fields.has('*') ? schema.source(r.object, field) : undefined)));
    else if (/__r$/i.test(field) || /^(?:Parent|Case|Contact|Account|CaseComments|Emails|EmailMessages)$/i.test(field)) {
      out.add(Value.records({ object: schema.related(r.object, field), related: new Map() }));
    } else out.add(Value.text(schema.source(r.object, field)));
  }
  return out;
}

/** Reads `SELECT ... FROM ...`. Undefined when the fields or object are only known at run time. */
export function readSelect(schema: ObjectSchema, soql: string, parent?: string): Records | undefined {
  const [head, tail = ''] = splitTop(soql, /\bfrom\b/);
  const selected = /^\s*select\b([\s\S]*)$/i.exec(head)?.[1];
  const [, from, alias] = /^\s*([A-Za-z_][\w.]*)(?:\s+(?:as\s+)?(?!(?:where|with|order|group|having|limit|offset|for|all|using)\b)([A-Za-z_]\w*))?/i.exec(tail) ?? [];
  if (selected === undefined || !from || UNKNOWN_RE.test(selected + from) || /\btypeof\b/i.test(selected)) return undefined;
  const object = parent ? schema.related(parent, from) : from;
  const out: Records = { object, fields: new Map(), related: new Map() };
  for (const part of splitTop(selected, /,/).map((p) => p.trim())) {
    if (part.startsWith('(')) {
      const inner = readSelect(schema, part.slice(1, -1), object);
      const name = /\bfrom\s+([A-Za-z_]\w*)/i.exec(part)?.[1];
      if (inner && name) out.related.set(name.toLowerCase(), inner);
      continue;
    }
    if (/^FIELDS\s*\(/i.test(part)) {
      schema.textOf(object).forEach((s) => out.fields!.set(s.field.toLowerCase(), s));
      out.fields!.set('*', undefined);
      continue;
    }
    const names = (/^[\w.]+/.exec(part)?.[0] ?? '').split('.');
    if (alias && names.length > 1 && [alias, from].some((a) => a.toLowerCase() === names[0].toLowerCase())) names.shift();
    let at = out;
    for (const relationship of names.slice(0, -1)) {
      const key = relationship.toLowerCase();
      const next = at.related.get(key) ?? { object: schema.related(at.object, relationship), fields: new Map(), related: new Map() };
      at.related.set(key, next);
      at = next;
    }
    const field = names.at(-1)!;
    if (field) at.fields!.set(field.toLowerCase(), schema.source(at.object, field));
  }
  return out;
}

/** `FIND ... RETURNING Case(Id, Description), Contact` */
function readSearch(schema: ObjectSchema, sosl: string): Records[] {
  const [, returning = ''] = splitTop(sosl, /\breturning\b/);
  return splitTop(returning, /,/).flatMap((part) => {
    const m = /^\s*([A-Za-z_]\w*)\s*(?:\(([\s\S]*)\))?/.exec(part);
    const [fields = ''] = splitTop(m?.[2] ?? '', /\b(?:where|order\s+by|limit)\b/);
    return m ? (readSelect(schema, `SELECT ${fields.trim() || 'Id'} FROM ${m[1]}`) ?? []) : [];
  });
}

/** Stands for part of a dynamic query that is only known at run time. */
const UNKNOWN = '\u0001';
const UNKNOWN_RE = /\u0001/;
/** Pieces of a dynamic query that are read before it counts as unknown. */
const MAX_QUERY_PARTS = 5000;
const NAME = String.raw`[A-Za-z_]\w*`;
const CAST_RE = new RegExp(String.raw`^\(\s*[A-Za-z_][\w.]*(?:\s*${GENERIC})?(?:\s*\[\s*\])*\s*\)\s*(?=[A-Za-z_('\[])`);
/** Methods whose result says something about a value without containing it. */
const FACT_RE =
  /^(?:size|length|isEmpty|isBlank|isNotBlank|isNotEmpty|isNumeric|isAlpha\w*|contains\w*|equals\w*|startsWith\w*|endsWith\w*|indexOf\w*|lastIndexOf\w*|matches|find|hitEnd|lookingAt|countMatches|compareTo|hashCode|hasNext|charAt|codePointAt|getLevenshteinDistance|getSObjectType|getDescribe|isSet|isAccessible|isSuccess|getId|debug|generateDigest|now|today|valueOfGmt)$/i;
const FILL_RE = /^(?:add|addAll|put|putAll|putSObject|set|append|write\w*|addError)$/i;
const DYNAMIC_QUERY_RE = /^Database\.(?:query|queryWithBinds|getQueryLocator|getQueryLocatorWithBinds|getCursor)$/i;
/** Types that can't hold text a customer wrote. */
const VALUE_TYPE_RE = /^(?:Boolean|Integer|Long|Double|Decimal|Date|Datetime|Time|Id)$/i;
const MODIFIERS = String.raw`(?:(?:public|private|global|protected|static|final|transient|override|virtual)\s+)*`;
const TYPE = String.raw`[A-Za-z_][\w.]*(?:\s*${GENERIC})?(?:\s*\[\s*\])*`;
const DECLARED_RE = new RegExp(String.raw`^${MODIFIERS}(${TYPE})\s+(${NAME})\s*=(?!=)([\s\S]*)$`, 'i');
const ASSIGNED_RE = /^([^=!<>+'"]+?)\s*\+?=(?!=)([\s\S]*)$/;
const FIELD_RE = new RegExp(String.raw`^${MODIFIERS}${TYPE}\s+(${NAME})\s*(?:=(?!=)|,|$)`, 'i');
/** A declaration without a value, or with one only for the last name. */
const UNSET_RE = new RegExp(String.raw`^${MODIFIERS}${TYPE}\s+(${NAME}(?:\s*,\s*${NAME})*)\s*(?:=(?!=)([\s\S]+))?$`, 'i');
const PROPERTY_RE = new RegExp(String.raw`^${MODIFIERS}${TYPE}\s+(${NAME})$`, 'i');

interface Part {
  name: string;
  args?: string[];
}

export interface ApexText {
  /** What an output holds, or everything the class returns when it has no output of that name. */
  output(name: string): Value;
  /** Names of the outputs that can hold text. */
  outputs: string[];
}

interface Assignment {
  scope: number;
  kind: 'set';
  target: string;
  value: string;
}
interface Returned {
  scope: number;
  kind: 'return';
  from: string;
  value: string;
}
interface Run {
  scope: number;
  kind: 'run';
  value: string;
}
type Step = Assignment | Returned | Run;

class ApexTracer {
  private readonly variables = new Map<string, Value>();
  /** Fields of the project's own classes, by name. */
  private readonly members = new Map<string, Value>();
  private readonly returned = new Map<string, Value>();
  private readonly methods = new Map<string, Array<{ parameters: string[]; scope: number }>>();
  /** Names declared in each method. The same name in another method is another variable. */
  private readonly locals: Array<Set<string>> = [new Set()];
  /** Method that the step being read belongs to. */
  private scope = 0;
  private readonly constructors = new Set<string>();
  private readonly properties = new Set<string>();
  private readonly dynamic = new Map<string, Value>();
  /** Variables whose object is filled after it was assigned or passed in. */
  private readonly filled = new Set<string>();
  /** Fields of the classes in the text, which their own methods set without naming the object. */
  private readonly ownFields = new Set<string>();
  private readonly queries: Value[] = [];
  private readonly steps: Step[] = [];
  private readonly unfollowed: Set<string>;
  private size = 0;

  public constructor(
    private readonly linked: LinkedApex,
    private readonly schema: ObjectSchema,
    /** What the inputs hold, by name. */
    inputs: Map<string, Value>,
    /** Name of the invocable method. */
    private readonly entry: string,
    private readonly knowsType: (name: string) => boolean
  ) {
    this.unfollowed = new Set(linked.handOffs.map((h) => h.label.toLowerCase()));
    this.readSteps(this.takeQueries(linked.inPlace));
    for (const [name, value] of inputs) {
      this.grow(this.members, name, value);
      this.grow(this.variables, name, value);
      this.locals.forEach((names, scope) => {
        if (names.has(name.toLowerCase()) && this.isEntryScope(scope)) this.grow(this.variables, this.inScope(name, scope), value);
      });
    }
  }

  public run(): void {
    const backwards = [...this.steps].reverse();
    for (let before = -1, round = 0; before !== this.size; round++) {
      before = this.size;
      // Arguments mostly travel down the text and results up, so take turns
      for (const s of round % 2 === 0 ? this.steps : backwards) {
        this.scope = s.scope;
        if (s.kind === 'set') this.assign(s.target, this.evaluate(s.value));
        else if (s.kind === 'return') this.grow(this.returned, s.from, this.evaluate(s.value));
        else this.evaluate(s.value);
      }
    }
  }

  public field(name: string): Value {
    const key = name.toLowerCase();
    const out = new Value().add(this.members.get(key), this.variables.get(key));
    for (const [variable, value] of this.variables) if (new RegExp(`^${key}_zz\\d+c_$`).test(variable)) out.add(value);
    return asText(this.schema, out);
  }

  /** The name under which a variable is kept, which includes the method that declares it. */
  private inScope(name: string, scope = this.scope): string {
    const key = name.toLowerCase();
    return this.locals[scope].has(key) ? `${key}#${scope}` : key;
  }

  private isEntryScope(scope: number): boolean {
    return (this.methods.get(this.entry) ?? []).some((m) => m.scope === scope);
  }

  private variable(name: string): Value {
    const property = this.properties.has(name.toLowerCase()) ? this.returned.get(name.toLowerCase()) : undefined;
    const key = this.inScope(name);
    // A field can be set from outside the class, through the object
    return new Value().add(this.variables.get(key), property, this.ownFields.has(key) ? this.members.get(key) : undefined);
  }

  public result(method: string): Value {
    return asText(this.schema, this.returned.get(method.toLowerCase()) ?? new Value());
  }

  private grow(map: Map<string, Value>, name: string, value: Value): void {
    const key = name.toLowerCase();
    const known = map.get(key) ?? new Value();
    const before = known.size;
    known.add(value);
    map.set(key, known);
    this.size += known.size - before;
  }

  /** Replaces every query in brackets with a name, so that the rest is plain expressions. */
  private takeQueries(code: string): string {
    let out = '';
    for (let i = 0; i < code.length; ) {
      if (code[i] === "'") {
        const from = i;
        i += 1;
        while (i < code.length && code[i] !== "'") i += code[i] === '\\' ? 2 : 1;
        i += 1;
        out += code.slice(from, i);
      } else if (code[i] === '[' && /^\[\s*(?:select|find)\b/i.test(code.slice(i, i + 40))) {
        const end = endOf(code, i);
        const query = code.slice(i + 1, end - 1);
        const records = /^\s*find\b/i.test(query) ? readSearch(this.schema, query) : [readSelect(this.schema, query)].flatMap((r) => r ?? []);
        const value = records.length > 0 ? Value.records(...records) : Value.unread('a query that could not be read');
        out += `query${this.queries.length}_zzq`;
        this.queries.push(value);
        i = end;
      } else {
        out += code[i];
        i += 1;
      }
    }
    return out;
  }

  private readSteps(code: string): void {
    let method = '';
    let scope = 0;
    const local = (name: string): void => {
      this.locals[scope].add(name.toLowerCase());
    };
    const step = (s: { kind: 'set'; target: string; value: string } | { kind: 'return'; from: string; value: string } | { kind: 'run'; value: string }): void => {
      this.steps.push({ ...s, scope });
    };
    /** `a = b = c` gives both the last value. */
    const assignment = (target: string, value: string): void => {
      const parts = splitTop(value, /(?<![=!<>+\-*/])=(?![=>])/);
      for (const t of [target, ...parts.slice(0, -1)]) step({ kind: 'set', target: t.replace(/\+$/, '').trim(), value: parts.at(-1)! });
    };
    const classes: number[] = [];
    /** Directly in a class. Fields that were joined from other classes stand outside any class. */
    const isMember = (depth: number): boolean => (classes.at(-1) ?? -1) === depth - 1;
    for (const { text, end, depth } of statementsOf(code)) {
      if (!text) continue;
      while (classes.length > 0 && classes.at(-1)! >= depth) classes.pop();
      if (end === '{' && /\b(?:class|interface|enum)\s+\w+/i.test(text)) classes.push(depth);
      else if (isMember(depth)) {
        const field = FIELD_RE.exec(text)?.[1];
        if (field) this.ownFields.add(field.toLowerCase());
        // Between methods, names are fields
        scope = 0;
      }
      if (end === '{' && !/^(?:return|new|else|throw|if|for|while|do|try|catch|switch|when)\b/i.test(text)) {
        const declared = DECLARATION_RE.exec(text);
        const constructor = /^(?:(?:public|private|global|protected)\s+)*([A-Za-z_]\w*)\s*(?=\()/i.exec(text);
        const m = declared ?? constructor;
        if (m) {
          method = m[1].toLowerCase();
          const names = argumentsAt(text, m[0].length).flatMap((p) => /([A-Za-z_]\w*)\s*$/.exec(p)?.[1].toLowerCase() ?? []);
          scope = this.locals.push(new Set()) - 1;
          names.forEach(local);
          if (constructor) this.constructors.add(method);
          this.methods.set(method, [...(this.methods.get(method) ?? []), { parameters: names, scope }]);
          continue;
        }
        const property = PROPERTY_RE.exec(text);
        if (property && !/\b(?:class|interface|enum)\b/i.test(text)) {
          method = property[1].toLowerCase();
          this.properties.add(method);
          scope = this.locals.push(new Set(['value'])) - 1;
          // Its setter receives what is assigned to it
          step({ kind: 'set', target: 'value', value: property[1] });
        }
        continue;
      }
      const loop = LOOP_RE.exec(text);
      if (loop) {
        local(loop[1]);
        step({ kind: 'set', target: loop[1], value: loop[2] });
        continue;
      }
      const returned = /^return\b([\s\S]+)$/i.exec(text);
      if (returned) {
        step({ kind: 'return', from: method, value: returned[1] });
        continue;
      }
      const inside = /^(?:if|while|for|switch\s+on)\s*(?=\()/i.exec(text);
      if (inside) {
        step({ kind: 'run', value: text.slice(inside[0].length) });
        continue;
      }
      const declared = DECLARED_RE.exec(text);
      if (declared) {
        const isField = isMember(depth);
        if (!isField) local(declared[2]);
        const [first, ...more] = splitTop(declared[3].replace(new RegExp(GENERIC, 'g'), ''), /,/);
        if (VALUE_TYPE_RE.test(declared[1].trim())) step({ kind: 'run', value: declared[3] });
        else {
          assignment(declared[2], first);
          for (const m of more) {
            const next = /^\s*([A-Za-z_]\w*)\s*(?:=(?!=)([\s\S]+))?$/.exec(m);
            if (next && !isField) local(next[1]);
            if (next?.[2]) assignment(next[1], next[2]);
          }
        }
        continue;
      }
      const plain = UNSET_RE.exec(text);
      if (plain && !/^(?:return|throw|insert|update|upsert|delete|undelete|merge|new|else)\b/i.test(text)) {
        if (!isMember(depth)) plain[1].split(',').forEach((n) => local(/^\s*(\w+)/.exec(n)![1]));
        // `String a, b = text`
        const last = plain[2] === undefined ? undefined : plain[1].split(',').at(-1)!.trim();
        if (last) assignment(last, plain[2]);
        continue;
      }
      const assigned = ASSIGNED_RE.exec(text);
      // The name of an `f(a = b)` argument isn't assigned
      if (assigned && (assigned[1].match(/\(/g) ?? []).length === (assigned[1].match(/\)/g) ?? []).length) assignment(assigned[1], assigned[2]);
      else step({ kind: 'run', value: text });
    }
  }

  /** Puts a value in a variable or in the field at the end of a path, and in the object that holds it. */
  private assign(target: string, value: Value): void {
    if (value.size === 0) return;
    const parts = this.parts(target.trim());
    if (!parts || parts.length === 0) return;
    const last = parts.at(-1)!;
    const [head] = parts;
    if (parts.length === 1) {
      const name = head.name.toLowerCase();
      this.grow(this.variables, this.inScope(name), value);
      // Joined code has `line = line` for `this.line = line`, so this can be the field
      if (this.ownFields.has(name) && this.locals[this.scope].has(name)) {
        this.grow(this.variables, name, value);
        this.grow(this.members, name, value);
      }
      return;
    }
    if (!last.args) {
      this.grow(this.members, last.name, value);
      // Inside its own class, a field is read without naming the object
      if (/^this(?:_zz\d+s_)?$/i.test(head.name)) this.grow(this.variables, last.name, value);
    }
    if (!/^this$/i.test(head.name)) {
      const key = this.inScope(head.name);
      this.grow(this.variables, key, asText(this.schema, value));
      if (last.args) this.grow(this.variables, key, value);
      this.filled.add(key);
    }
  }

  private evaluate(expression: string): Value {
    let text = expression.trim();
    if (!text) return new Value();
    const picks = splitTop(text.replace(new RegExp(GENERIC, 'g'), ''), /(?<!\?)\?(?![.?])/);
    if (picks.length > 1) {
      // The condition only decides which value it is
      this.evaluate(picks[0]);
      const [first, ...rest] = splitTop(picks.slice(1).join('?'), /:/);
      return new Value().add(this.evaluate(first), this.evaluate(rest.join(':')));
    }
    text = text.replace(new RegExp(GENERIC, 'g'), '');
    const compared = splitTop(text, /&&|\|\||[=!]==?|<>|[<>]=?|\binstanceof\b/);
    if (compared.length > 1 || text.startsWith('!')) {
      compared.forEach((c) => this.evaluate(c.replace(/^\s*!/, '')));
      return new Value();
    }
    const joined = splitTop(text, /\?\?|[+\-*/]/);
    if (joined.length > 1) return new Value().add(...joined.map((j) => asText(this.schema, this.evaluate(j))));
    for (let cast = CAST_RE.exec(text); cast; cast = CAST_RE.exec(text)) text = text.slice(cast[0].length);
    const parts = this.parts(text);
    if (parts && parts.length > 0) return this.follow(parts);
    // Not understood, so any value named in it could come through
    return new Value().add(...(text.match(/[A-Za-z_]\w*/g) ?? []).map((n) => this.variable(n)));
  }

  /** Splits `a.b(c)[0].d` into its names and calls. A group or a literal comes first as `(...)`. */
  private parts(text: string): Part[] | undefined {
    const out: Part[] = [];
    let i = 0;
    const space = (): void => {
      while (/\s/.test(text[i] ?? '')) i += 1;
    };
    if (text[0] === '(') {
      i = endOf(text, 0);
      out.push({ name: '(', args: [text.slice(1, i - 1)] });
    } else if (text[0] === "'") {
      i = 1;
      while (i < text.length && text[i] !== "'") i += text[i] === '\\' ? 2 : 1;
      i += 1;
      out.push({ name: "'", args: [] });
    }
    for (space(); i < text.length; space()) {
      const dot = /^\??\.\s*/.exec(text.slice(i));
      if (dot) i += dot[0].length;
      if (text[i] === '[') {
        i = endOf(text, i);
        continue;
      }
      let name = /^\w+/.exec(text.slice(i))?.[0];
      if (!name || (out.length > 0 && !dot)) return undefined;
      i += name.length;
      if (/^new$/i.test(name) && out.length === 0) {
        const type = /^\s+([A-Za-z_][\w.]*)(?:\s*\[[^\]]*\])?/.exec(text.slice(i));
        if (!type) return undefined;
        i += type[0].length;
        name = `new ${type[1]}`;
      }
      space();
      if (text[i] === '(' || (name.startsWith('new ') && text[i] === '{')) {
        const close = endOf(text, i);
        const args = argumentsAt(text, i);
        i = close;
        // `new List<String>(){ ... }`
        space();
        if (name.startsWith('new ') && text[i] === '{') {
          args.push(...argumentsAt(text, i));
          i = endOf(text, i);
        }
        out.push({ name, args: args.filter(Boolean) });
      } else out.push({ name });
    }
    return out;
  }

  private follow(parts: Part[]): Value {
    const [head, ...rest] = parts;
    let value: Value;
    let label = head.name;
    if (head.name === '(') value = this.evaluate(head.args![0]);
    else if (head.name === "'") value = new Value();
    else if (head.name.startsWith('new ')) value = this.construct(head);
    else if (head.args) value = this.call(head.name, head.args, new Value(), label);
    else {
      const query = /^query(\d+)_zzq$/.exec(head.name);
      value = query ? this.queries[Number(query[1])] : this.variable(head.name);
      // `Missing.latestText`: a class that isn't there
      const first = rest[0];
      if (!query && first && !first.args && !/^(?:this|super|null)$/i.test(head.name) && this.isUnknownClass(head.name)) value.unread.add(`${head.name}.${first.name}`);
    }
    let path = head.name;
    rest.forEach((part, i) => {
      label = originalNames(`${label}.${part.name}`);
      path = `${path}.${part.name}`;
      if (!part.args) {
        const holder = value;
        const key = part.name.toLowerCase();
        value = readField(this.schema, holder.records.values(), part.name).add(this.members.get(key), this.ownFields.has(key) ? this.variables.get(key) : undefined, this.properties.has(key) ? this.returned.get(key) : undefined);
        holder.unread.forEach((u) => value.unread.add(u));
        return;
      }
      if (DYNAMIC_QUERY_RE.test(path) || /^Search\.query$/i.test(path)) {
        value = this.dynamicQuery(part.args[0] ?? '');
        return;
      }
      if (FILL_RE.test(part.name) && i === rest.length - 1) {
        const given = new Value().add(...part.args.map((a) => this.evaluate(a)));
        this.fill(parts.slice(0, -1), given);
      }
      value = this.call(part.name, part.args, value, label);
      // Feeds, prompt templates and Data Cloud queries return text that others wrote
      if (/^ConnectApi\./i.test(path)) value = new Value().add(value, Value.unread(path));
    });
    return value;
  }

  private isUnknownClass(name: string): boolean {
    const known = this.locals[this.scope].has(name.toLowerCase()) || this.ownFields.has(name.toLowerCase()) || this.linked.variables.has(name.toLowerCase());
    return !known && !/_zz/.test(name) && !this.knowsType(name) && /^[A-Z]/.test(name);
  }

  private fill(receiver: Part[], value: Value): void {
    if (value.size === 0) return;
    const fields = receiver.filter((p, i) => i > 0 && !p.args);
    if (fields.length > 0) this.grow(this.members, fields.at(-1)!.name, value);
    const [head] = receiver;
    if (head.args || /^this$/i.test(head.name)) return;
    this.grow(this.variables, this.inScope(head.name), value);
    this.filled.add(this.inScope(head.name));
  }

  private construct({ name, args = [] }: Part): Value {
    const type = name.slice(4);
    const key = type.split('.').at(-1)!.toLowerCase();
    if (this.constructors.has(key)) this.pass(key, args, args.map((a) => this.evaluate(a)));
    const out = new Value();
    for (const a of args) {
      // `new Case(Description = text)`, `new Map<Id, String>{ id => text }`
      const [first, second] = splitTop(a, /=>|=(?!=)/);
      out.add(this.evaluate(second ?? first));
    }
    if (this.unfollowed.has(`new ${type}`.toLowerCase())) out.unread.add(`new ${type}`);
    return out;
  }

  /** Gives the arguments to the methods of that name. False when there is none. */
  private pass(key: string, args: string[], values: Value[]): boolean {
    const overloads = (this.methods.get(key) ?? []).filter((m) => m.parameters.length === args.length);
    for (const { parameters, scope } of overloads) {
      parameters.forEach((name, i) => {
        const p = this.inScope(name, scope);
        this.grow(this.variables, p, values[i]);
        // A list that the method adds to is the caller's own list
        const argument = args[i].trim();
        if (this.filled.has(p) && /^[A-Za-z_]\w*$/.test(argument)) this.assign(argument, this.variables.get(p) ?? new Value());
      });
    }
    return overloads.length > 0;
  }

  private call(name: string, args: string[], receiver: Value, label: string): Value {
    const key = name.toLowerCase();
    const values = args.map((a) => this.evaluate(a));
    if (/^(?:this|super)$/.test(key)) for (const c of this.constructors) this.pass(c, args, values);
    if (this.pass(key, args, values)) return new Value().add(this.returned.get(key));
    if (FACT_RE.test(name)) return new Value();
    const out = new Value().add(receiver, ...values);
    const unread = this.unfollowed.has(label.toLowerCase());
    if (unread) out.unread.add(label);
    if (/^getBody(?:AsBlob|Document)?$/i.test(name)) out.unread.add('a response from another system');
    if (receiver.records.size > 0 && /^(?:get|getSObjects?)$/i.test(name)) {
      const field = /^'(\w+)'$/.exec(args[0]?.trim() ?? '')?.[1];
      if (field) return readField(this.schema, receiver.records.values(), field);
      // `byId.get(id)` is a record from a map, and `record.get(name)` can be any of its fields
      return out;
    }
    return /^(?:serialize\w*|valueOf|format|join|escape\w*|toString)$/i.test(name) ? asText(this.schema, out) : out;
  }

  /**
   * Every string that the expression can be, with unknown parts marked. `seen` holds the variables being
   * read, because `q = q + '...'` only adds to what is already there.
   */
  private literal(expression: string, seen: string[], budget: { left: number }): string {
    if (budget.left <= 0) return UNKNOWN;
    return splitTop(expression, /\+/)
      .map((part) => {
        budget.left -= 1;
        const text = part.trim();
        if (/^'[\s\S]*'$/.test(text)) return text.slice(1, -1).replace(/\\'/g, "'");
        const format = /^String\s*\.\s*format\s*(?=\()/i.exec(text);
        if (format) return this.literal(argumentsAt(text, format[0].length)[0] ?? '', seen, budget).replace(/\{\d+\}/g, UNKNOWN);
        const name = /^(?:this\s*\.\s*)?([A-Za-z_]\w*)$/.exec(text)?.[1];
        const key = name && this.inScope(name);
        if (!key) return UNKNOWN;
        if (seen.includes(key)) return '';
        const builds = this.steps.flatMap((s) => (s.kind === 'set' && this.inScope(s.target.replace(/^this\s*\.\s*/i, ''), s.scope) === key ? [s] : []));
        if (builds.length === 0) return UNKNOWN;
        const { scope } = this;
        const values = builds.map((b) => {
          this.scope = b.scope;
          return this.literal(b.value, [...seen, key], budget);
        });
        this.scope = scope;
        return values.join(' ');
      })
      .join('');
  }

  private dynamicQuery(argument: string): Value {
    const key = `${this.scope}:${argument}`;
    let value = this.dynamic.get(key);
    if (!value) {
      const budget = { left: MAX_QUERY_PARTS };
      const soql = this.literal(argument, [], budget);
      const records = /^\s*find\b/i.test(soql) ? readSearch(this.schema, soql) : soql.split(/(?=\bselect\b)/i).reduce<string[]>(joinSubqueries, []).flatMap((q) => readSelect(this.schema, q) ?? []);
      value = records.length > 0 && budget.left > 0 ? Value.records(...records) : Value.unread('a query built at run time');
      this.dynamic.set(key, value);
    }
    return value;
  }
}

/** Keeps `SELECT a, (SELECT b FROM c) FROM d` in one piece. */
function joinSubqueries(done: string[], next: string): string[] {
  const last = done.at(-1);
  const open = last ? (last.match(/\(/g) ?? []).length - (last.match(/\)/g) ?? []).length : 0;
  if (last !== undefined && (open > 0 || !/\bselect\b/i.test(last))) return [...done.slice(0, -1), last + next];
  return [...done, next];
}

/** Traces an action's class, joined with the methods it calls in other classes. */
export function traceApexText(
  linked: LinkedApex,
  schema: ObjectSchema,
  knowsType: (name: string) => boolean,
  /** Values passed in, by the name of the input. */
  given = new Map<string, Value>()
): ApexText {
  const fields = [...linked.own.matchAll(new RegExp(String.raw`@InvocableVariable\s*(?:\((?:'(?:\\.|[^'\\])*'|[^')])*\))?\s*${MODIFIERS}(${TYPE})\s+(${NAME})`, 'gi'))].map((m) => ({ type: m[1], name: m[2] }));
  const element = (type: string): string => /<\s*(?:\w+\s*,\s*)?([\w.]+)\s*>$/.exec(type)?.[1] ?? type.replace(/\s*\[\s*\]$/, '');
  const [, entry = '', open = ''] = /@InvocableMethod\b(?:\s*\((?:'(?:\\.|[^'\\])*'|[^')])*\))?[^;{}(]*?([A-Za-z_]\w*)\s*(\()/i.exec(linked.own) ?? [];
  const signature = open ? new RegExp(String.raw`\b${entry}\s*\(([^()]*)\)`, 'i').exec(linked.own)?.[1] ?? '' : '';
  const [, received = '', parameter = ''] = new RegExp(String.raw`^\s*(?:final\s+)?(${TYPE})\s+(${NAME})\s*$`, 'i').exec(signature) ?? [];
  // Records can arrive as inputs, as in the data provider of a prompt template
  const request = element(received);
  const start = request ? new RegExp(String.raw`\bclass\s+${request.split('.').at(-1)}\b[^{]*(?=\{)`, 'i').exec(linked.own) : null;
  const body = start ? linked.own.slice(start.index, endOf(linked.own, start.index + start[0].length)) : '';
  const isObject = (type: string): boolean => /__c$/i.test(type) || schema.textOf(type).length > 0;
  const requested = fields.filter((f) => new RegExp(String.raw`\s${f.name}\s*[;{=]`).test(body)).map((f) => ({ name: f.name, type: element(f.type) }));
  const inputs = new Map<string, Value>();
  for (const { name, type } of [...requested, ...(parameter ? [{ name: parameter, type: request }] : [])]) {
    const passed = name === parameter ? [...given.values()] : [...given].filter(([n]) => n.toLowerCase() === name.toLowerCase()).map(([, v]) => v);
    const value = new Value().add(isObject(type) ? Value.records({ object: type, related: new Map() }) : undefined);
    // A list of plain values receives them itself. A request class has a field for each.
    if (!VALUE_TYPE_RE.test(type) && (name !== parameter || requested.length === 0)) value.add(...passed);
    if (value.size > 0) inputs.set(name, value);
  }
  // The request can be a class of another file, whose fields aren't listed here
  for (const [name, value] of given) if (!fields.some((f) => f.name.toLowerCase() === name.toLowerCase())) inputs.set(name, value);
  const tracer = new ApexTracer(linked, schema, inputs, entry.toLowerCase(), knowsType);
  tracer.run();
  // Without the parent class, it is not known what its constructor keeps
  const parent = linked.handOffs.some((h) => /^super$/i.test(h.label)) ? Value.unread('the constructor of a parent class') : undefined;
  const named = new Map(fields.map((f) => [f.name.toLowerCase(), f]));
  return {
    outputs: fields.filter((f) => !VALUE_TYPE_RE.test(element(f.type))).map((f) => f.name),
    output(name) {
      const known = named.get(name.toLowerCase());
      if (known) return VALUE_TYPE_RE.test(element(known.type)) ? new Value() : tracer.field(name).add(parent);
      return tracer.result(entry).add(tracer.field(name), parent);
    },
  };
}
