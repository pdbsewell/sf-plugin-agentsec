/**
 * Checks whether an Apex class only reads and changes records that belong to one person: the trusted
 * customer ID an agent passes in, or the signed-in user.
 *
 * It clears a class only when every query and change can be shown to be limited, including those in
 * the methods it calls in other classes (see apexCalls.ts). Code it can't follow counts as not limited.
 */

import { OWN_END, OWN_START, type LinkedApex } from './apexCalls.js';

const SIGNED_IN_USER_RE = /^UserInfo\s*\.\s*getUser(?:Id|Email|Name)\s*\(\s*\)$/i;
const IGNORED_STATEMENT_RE = /@InvocableVariable|\bSystem\s*\.\s*debug\s*\(/i;
const EMPTY_CHECK_RE =
  /String\s*\.\s*is(?:Not)?(?:Blank|Empty)\s*\(\s*[\w.]+\s*\)|\b[\w.]+\s*[!=]=\s*null\b|\bnull\s*[!=]=\s*[\w.]+/gi;
const EXIT_RE = /^\s*(?:throw|return|continue)\b/i;
/** Setup and catalogue data that says nothing about a customer. */
const REFERENCE_OBJECT_RE =
  /__mdt$|^(?:RecordType|Organization|Group|QueueSobject|BusinessHours|Holiday|Product2|Pricebook2|PricebookEntry|CurrencyType|EntityDefinition|FieldDefinition|EmailTemplate|OrgWideEmailAddress)$/i;
/** Fields of someone's own record that still identify only them. */
const OWN_FIELD_RE = /\.\s*(?:Id|Email|Username|EmployeeNumber|FederationIdentifier)$/i;

export interface Statement {
  text: string;
  /** What ended it: `;`, `{` or `}`. */
  end: string;
  depth: number;
}

interface Query {
  /** Stands in for the query inside statements. */
  token: string;
  object: string;
  selected: string;
  /** WHERE clause, or empty when there is none or it could not be read. */
  where: string;
  /** Index of the statement that runs the query. */
  at: number;
}

export interface OpenQuery {
  object: string;
  selected: string;
  filtered: boolean;
  /** WHERE clause, or empty when there is none or it could not be read. */
  where: string;
}

export interface RecordScope {
  /** Every query and change is limited, and at least one depends on the person. */
  limited: boolean;
  /** Some query or change can be shown not to be, or can't be followed. */
  open: boolean;
  /** Queries on business data that are not limited. */
  openQueries: OpenQuery[];
  /** Calls that can't be followed and receive a value from the chat. */
  unfollowed: string[];
}

/** End of the bracketed or quoted section that starts at `open`, exclusive. */
export function endOf(text: string, open: number): number {
  let depth = 0;
  let quoted = false;
  for (let i = open; i < text.length; i++) {
    if (quoted && text[i] === '\\') i += 1;
    else if (text[i] === "'") quoted = !quoted;
    else if (!quoted && '([{'.includes(text[i])) depth += 1;
    else if (!quoted && ')]}'.includes(text[i])) {
      depth -= 1;
      if (depth === 0) return i + 1;
    }
  }
  return text.length;
}

/** Splits on a separator outside brackets and quotes. */
export function splitTop(text: string, separator: RegExp): string[] {
  const out: string[] = [];
  let from = 0;
  let i = 0;
  while (i < text.length) {
    if ('([{'.includes(text[i])) {
      i = endOf(text, i);
    } else if (text[i] === "'") {
      i += 1;
      while (i < text.length && text[i] !== "'") i += text[i] === '\\' ? 2 : 1;
      i += 1;
    } else {
      const m = new RegExp(separator.source, 'iy');
      m.lastIndex = i;
      const found = m.exec(text);
      if (found) {
        out.push(text.slice(from, i));
        i += found[0].length;
        from = i;
      } else i += 1;
    }
  }
  return [...out, text.slice(from)];
}

/** `<Id, List<Order>>`, up to four levels deep. Stops at the matching bracket. */
export const GENERIC = Array.from({ length: 3 }).reduce<string>((inner) => String.raw`<(?:[\w\s.,]|${inner})*>`, String.raw`<[\w\s.,]*>`);

/** Arguments of a call whose opening bracket is at `open`. Commas inside `Map<Id, String>` don't split. */
export function argumentsAt(text: string, open: number): string[] {
  const inside = text.slice(open + 1, endOf(text, open) - 1).replace(new RegExp(GENERIC, 'g'), (g) => g.replace(/,/g, ' '));
  return splitTop(inside, /,/).map((a) => a.trim());
}

/** Gives `for (...) update x;` the same shape as `for (...) { update x; }`. */
function splitHeader(s: Statement): Statement[] {
  const m = /^(?:else\s+)?(?:if|for|while)\s*(?=\()|^else\b/i.exec(s.text);
  if (!m) return [s];
  const close = s.text[m[0].length] === '(' ? endOf(s.text, m[0].length) : m[0].length;
  const body = s.text.slice(close).trim();
  if (!body) return [s];
  return [{ text: s.text.slice(0, close), end: '{', depth: s.depth }, ...splitHeader({ ...s, text: body, depth: s.depth + 1 })];
}

export function statementsOf(code: string): Statement[] {
  const out: Statement[] = [];
  let start = 0;
  let depth = 0;
  let round = 0;
  for (let i = 0; i < code.length; i++) {
    const c = code[i];
    if (c === "'") {
      i += 1;
      while (i < code.length && code[i] !== "'") i += code[i] === '\\' ? 2 : 1;
    } else if (c === '(') round += 1;
    else if (c === ')') round -= 1;
    else if (c === '{' && /(?:>|\])\s*$/.test(code.slice(start, i)) && !/\b(?:class|interface)\b/i.test(code.slice(start, i))) {
      i = endOf(code, i) - 1; // `new Set<Id>{ a, b }`
    } else if (c === '{' || c === '}' || (c === ';' && round <= 0)) {
      out.push({ text: code.slice(start, i).trim(), end: c, depth });
      start = i + 1;
      if (c === '{') depth += 1;
      if (c === '}') depth -= 1;
      round = 0;
    }
  }
  out.push({ text: code.slice(start).trim(), end: '', depth });
  // Declaring or logging a value does not limit anything.
  return out.flatMap(splitHeader).map((s) => (IGNORED_STATEMENT_RE.test(s.text) ? { ...s, text: '' } : s));
}

/** Reads object, selected fields and WHERE clause of `SELECT ...`, ignoring subqueries. */
export function readSoql(soql: string): Pick<Query, 'object' | 'selected' | 'where'> {
  const [selected, afterFrom = ''] = splitTop(soql, /\bfrom\b/);
  const object = /^\s*([A-Za-z_]\w*)/.exec(afterFrom)?.[1] ?? '';
  const [, afterWhere = ''] = splitTop(afterFrom, /\bwhere\b/);
  const [where] = splitTop(afterWhere, /\b(?:with\s+(?:user_mode|system_mode|security_enforced|data\s+category)|order\s+by|group\s+by|having|limit|offset|for\s+(?:update|view|reference)|all\s+rows)\b/);
  return { object, selected, where };
}

/** Turns `'... = \'' + x + '\''` into `... = :x`. Anything else joined in is marked as unreadable. */
function soqlFromExpression(expression: string): string {
  return splitTop(expression, /\+/)
    .map((part) => {
      const text = part.trim();
      return text.startsWith("'") && text.endsWith("'") ? text.slice(1, -1) : `\u0001${text}\u0002`;
    })
    .join('')
    .replace(/\\'\u0001([^\u0002]*)\u0002\\'/g, ':$1')
    .replace(/\\'/g, "'")
    .replace(/\u0001[^\u0002]*\u0002/g, ' {unreadable} ');
}

/** Replaces every query with a token, so that later steps see plain expressions. */
function extractQueries(code: string): { statements: Statement[]; queries: Query[] } {
  const queries: Query[] = [];
  const pending: Array<Omit<Query, 'at'>> = [];
  let text = '';
  for (let i = 0; i < code.length; ) {
    if (code[i] === "'") {
      let j = i + 1;
      while (j < code.length && code[j] !== "'") j += code[j] === '\\' ? 2 : 1;
      text += code.slice(i, j + 1);
      i = j + 1;
    } else if (code[i] === '[' && /^\[\s*(?:select|find)\b/i.test(code.slice(i, i + 40))) {
      const end = endOf(code, i);
      const token = `soqlResult${pending.length}`;
      pending.push({ token, ...readSoql(code.slice(i + 1, end - 1)) });
      text += token;
      i = end;
    } else {
      text += code[i];
      i += 1;
    }
  }

  const statements = statementsOf(text);
  statements.forEach((s, at) => {
    for (const q of pending) if (new RegExp(`\\b${q.token}\\b`).test(s.text)) queries.push({ ...q, at });
  });

  // Dynamic queries: follow the string that is passed in back to where it was built.
  const dynamicCall = /\bDatabase\s*\.\s*(?:query|countQuery|getQueryLocator)(?:WithBinds)?\s*\(/i;
  statements.forEach((s, at) => {
    for (let m = dynamicCall.exec(s.text); m; m = dynamicCall.exec(s.text)) {
      const open = m.index + m[0].length - 1;
      const [argument = ''] = argumentsAt(s.text, open);
      const token = `soqlResult${pending.length + queries.length}x${at}`;
      if (/^soqlResult\d+$/.test(argument)) {
        s.text = s.text.slice(0, m.index) + argument + s.text.slice(endOf(s.text, open));
        continue;
      }
      const [first, ...rest] = splitTop(argument, /\+/);
      const name = /^\s*([A-Za-z_]\w*)\s*$/.exec(first)?.[1];
      let soql = '';
      if (name) {
        const builds = statements.flatMap((b, i) => {
          const set = new RegExp(`(?:^|\\s)${name}\\s*(\\+?=)(?!=)([\\s\\S]*)$`, 'i').exec(b.text);
          return set && i < at ? [{ append: set[1] === '+=', value: set[2], depth: b.depth }] : [];
        });
        const start = builds.findIndex((b) => !b.append);
        if (start >= 0 && builds.filter((b) => !b.append).length === 1) {
          soql = soqlFromExpression(builds[start].value);
          for (const b of builds.slice(start + 1)) {
            const more = soqlFromExpression(b.value);
            // Text added only sometimes can't be relied on to limit the query, but it could widen it.
            if (b.depth === builds[start].depth) soql += more;
            else if (/\bor\b|\{unreadable\}/i.test(more)) soql += ' {unreadable} ';
          }
          soql += rest.map((r) => soqlFromExpression(r)).join('');
        }
      } else soql = soqlFromExpression(argument);
      queries.push({ token, ...readSoql(soql), at });
      s.text = s.text.slice(0, m.index) + token + s.text.slice(endOf(s.text, open));
    }
  });
  return { statements, queries };
}

interface Method {
  name: string;
  parameters: string[];
  at: number;
}

export const DECLARATION_RE =
  /^(?:@\w+(?:\s*\([^)]*\))?\s*)*(?:(?:public|private|global|protected|static|virtual|override)\s+)*[A-Za-z_][\w.]*(?:\s*<[^()]*>)?(?:\[\])?\s+([A-Za-z_]\w*)\s*(?=\()/i;
const ASSIGNMENT_RE =
  /^(?:(?:public|private|global|protected|static|final|transient)\s+)*(?:[A-Za-z_][\w.]*(?:\s*<[^=;()]*>)?(?:\s*\[\s*\])?\s+)?(?:this\s*\.\s*)?([A-Za-z_]\w*)\s*=(?!=)\s*([\s\S]*)$/i;
export const LOOP_RE = /\bfor\s*\(\s*[A-Za-z_][\w.]*(?:\s*<[^()]*>)?\s+([A-Za-z_]\w*)\s*:\s*([\s\S]*)\)$/i;

/** Marks a value that the action's class read back from an object of another class. It is never trusted. */
const READ_BACK = 'readBack_zz0_';
/** Marks any other value that the action's class works out from a member of something. */
const IN_ACTION = 'inAction_zz0_';
const withoutMark = (value: string): string => {
  const mark = [READ_BACK, IN_ACTION].find((m) => value.startsWith(`${m}(`));
  return mark ? value.slice(mark.length + 1, -1) : value;
};

/** A variable, or an element of a collection, as the name of the variable. */
const variableIn = (expression: string): string | undefined =>
  /^([A-Za-z_]\w*)(?:\s*\[\s*\w+\s*\]|\s*\.\s*(?:values|clone)\s*\(\s*\)|\s*\.\s*get\s*\([^()]*\))*$/.exec(withoutMark(expression))?.[1].toLowerCase();

export function recordScope({ code, requests, inputs, variables, contents, handOffs }: LinkedApex, trusted: string[], signedInUser: boolean): RecordScope {
  const { statements, queries } = extractQueries(code);
  const names = new Set(trusted.map((t) => t.toLowerCase()));

  const methods: Method[] = statements.flatMap((s, at) => {
    const m = s.end === '{' && !/^(?:return|new|else|throw)\b/i.test(s.text) ? DECLARATION_RE.exec(s.text) : null;
    if (!m) return [];
    const parameters = argumentsAt(s.text, m[0].length).map((p) => (/([A-Za-z_]\w*)$/.exec(p)?.[1] ?? '').toLowerCase());
    return [{ name: m[1].toLowerCase(), parameters, at }];
  });

  /** Every value each variable can take: assignments, loop elements, added items and call arguments. */
  const values = new Map<string, string[]>();
  const give = (name: string, value: string): void => {
    const key = name.toLowerCase();
    if (value.trim().toLowerCase() !== key) values.set(key, [...(values.get(key) ?? []), value.trim()]);
  };
  const returned = new Map<string, string[]>();
  const inserted = new Set<string>();
  const changed: Array<{ operand: string; byId?: boolean }> = [];
  /** Items added to each collection, and the variables that name the same object as another. */
  const items = new Map<string, string[]>();
  const sameObject: Array<[string, string]> = [];
  let inserts = false;
  /** Statements with the filters of their queries, which can call methods too. */
  const texts = statements.map((s, at) => [s.text, ...queries.filter((q) => q.at === at).map((q) => q.where)].join(' '));
  /**
   * Fields of other classes that hold more than a constant. The action can change what such an object holds in
   * too many ways to follow, so a value it reads back from one is not trusted. The object's own methods can use it.
   */
  const filled = new Set<string>();
  for (const { text } of statements) {
    const set = /(?:^|\s)(\w+_zz\d+c_)\s*(\.|\[|\+?=(?!=))\s*([\s\S]*)$/i.exec(text);
    const constant = set?.[2] === '=' && !/[A-Za-z_]/.test(set[3].replace(/'(?:\\.|[^'\\])*'|\bnew\s+[\w.]+(?:\s*<[\w\s.,<>]*>)?|\b(?:null|true|false)\b/gi, ''));
    if (set && !constant) filled.add(set[1].toLowerCase());
    // Another name for the field, or a method it is passed to, can fill it as well
    for (const [, field] of text.matchAll(/[(,=]\s*(\w+_zz\d+c_)\s*(?=[,)]|$)/gi)) filled.add(field.toLowerCase());
  }
  const ownStart = methods.find((m) => m.name === OWN_START)?.at ?? 0;
  const ownEnd = methods.find((m) => m.name === OWN_END)?.at ?? statements.length;
  /** Methods of other classes that use such a field, directly or through another method. */
  const users = new Set<string>();
  const readsField = (text: string): boolean =>
    (text.match(/\w+_zz\d+(?:c_(?!\w)|_(?=\s*\())/g) ?? []).some((n) => filled.has(n.toLowerCase()) || users.has(n.toLowerCase()));
  const bodies = methods.map((m, i) => ({ name: m.name, text: texts.slice(m.at + 1, methods[i + 1]?.at).join('\n') }));
  for (let size = -1; size !== users.size; ) {
    size = users.size;
    for (const { name, text } of bodies) if (!users.has(name) && readsField(text)) users.add(name);
  }
  const mark = (value: string, at: number): string => {
    if (at <= ownStart || at >= ownEnd) return value;
    if (readsField(value)) return `${READ_BACK}(${value.trim()})`;
    return value.includes('.') ? `${IN_ACTION}(${value.trim()})` : value;
  };

  statements.forEach((s, at) => {
    const body = s.text;
    const assigned = ASSIGNMENT_RE.exec(body);
    if (assigned) {
      // `String a = 'x', b = r.orderNumber`
      const [first, ...others] = splitTop(assigned[2], /,/);
      give(assigned[1], mark(first, at));
      for (const other of others) {
        const m = /^\s*([A-Za-z_]\w*)\s*=(?!=)\s*([\s\S]+)$/.exec(other);
        if (m) give(m[1], mark(m[2], at));
      }
    }
    // `text += r.orderNumber` or `list[0] = r.orderNumber`
    const part = /^([A-Za-z_]\w*)\s*(?:\+=|\[[^\]]*\]\s*=(?!=))\s*([\s\S]+)$/.exec(body);
    if (part) give(part[1], mark(/\+=/.test(body.slice(0, body.length - part[2].length)) ? `${part[1]} + ${part[2]}` : part[2], at));
    const loop = LOOP_RE.exec(s.text);
    if (loop) give(loop[1], mark(loop[2], at));
    const added = /^([A-Za-z_]\w*)\s*\.\s*(?:add|addAll|put|set)\s*(?=\()/i.exec(body);
    if (added) {
      const item = mark(argumentsAt(body, added[0].length).at(-1) ?? '', at);
      give(added[1], item);
      items.set(added[1].toLowerCase(), [...(items.get(added[1].toLowerCase()) ?? []), item]);
    }
    for (const method of methods) {
      if (method.at === at) continue;
      for (const call of texts[at].matchAll(new RegExp(`\\b${method.name}\\s*(?=\\()`, 'gi'))) {
        argumentsAt(texts[at], call.index + call[0].length).forEach((a, i) => {
          if (!method.parameters[i]) return;
          give(method.parameters[i], mark(a, at));
          if (/^[A-Za-z_]\w*$/.test(a)) sameObject.push([method.parameters[i], a.toLowerCase()]);
        });
      }
    }
    const result = /^return\s+([\s\S]+)$/i.exec(body);
    const owner = methods.filter((m) => m.at < at).at(-1);
    if (result && owner) returned.set(owner.name, [...(returned.get(owner.name) ?? []), mark(result[1].trim(), at)]);

    // Approving, rejecting, submitting and locking a record change it
    for (const approval of body.matchAll(/\bApproval\s*\.\s*(?:process|lock|unlock)\s*(?=\()/gi)) {
      changed.push({ operand: mark(argumentsAt(body, approval.index + approval[0].length)[0] ?? '', at), byId: true });
    }

    const plain = /^(insert|update|upsert|delete|undelete|merge)\s+(?![=.])([\s\S]+)$/i.exec(body);
    const viaDatabase = /\bDatabase\s*\.\s*(insert|update|upsert|delete|undelete|merge)\w*\s*(?=\()/i.exec(s.text);
    const verb = (plain?.[1] ?? viaDatabase?.[1] ?? '').toLowerCase();
    if (!verb) return;
    const operand = plain
      ? plain[2].replace(/^as\s+(?:user|system)\s+/i, '').trim()
      : (argumentsAt(s.text, viaDatabase!.index + viaDatabase![0].length)[0] ?? '');
    if (verb === 'insert') {
      inserts = true;
      inserted.add(operand.toLowerCase());
    } else {
      // Without an Id or key field, an upsert of a new record only creates it.
      if (plain && verb === 'upsert') inserted.add(operand.toLowerCase());
      changed.push({ operand: mark(operand, at) });
    }
  });
  // `record.Id = value` picks which record a later change hits.
  const setIds = new Map<string, string[]>();
  const setFields = new Map<string, string[]>();
  const record = (map: Map<string, string[]>, key: string, value: string): void => {
    map.set(key.toLowerCase(), [...(map.get(key.toLowerCase()) ?? []), value]);
  };
  for (const [at, { text }] of statements.entries()) {
    const m = /^([A-Za-z_]\w*)(?:\s*\[[^\]]*\])?\s*\.\s*([A-Za-z_]\w*)\s*=(?!=)\s*([\s\S]+)$/.exec(text);
    if (m) record(setFields, `${m[1]}.${m[2]}`, mark(m[3].trim(), at));
    if (m && /^Id$/i.test(m[2])) record(setIds, m[1], mark(m[3], at));
    const nested = /^([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\.\s*(?:add|addAll|put|set)\s*(?=\()/i.exec(text);
    if (nested) record(setFields, `${nested[1]}.${nested[2]}`, mark(argumentsAt(text, nested[0].length).at(-1) ?? '', at));
    const chosen = /^([A-Za-z_]\w*)\s*\.\s*(?:setWorkitemId|setObjectId)\s*(?=\()/i.exec(text);
    if (chosen) record(setIds, chosen[1], mark(argumentsAt(text, chosen[0].length)[0] ?? '', at));
  }
  // `other.who = x` also sets the field that the methods of the class read as `who`. There are too many ways
  // to write a field from outside to follow them all, so such a value is never trusted.
  const shared = new Set([...contents.values()].flat());
  for (const { text } of statements) {
    const set = /^([A-Za-z_]\w*)([\s\S]*?)\.\s*([A-Za-z_]\w*)\s*(?:\+?=(?!=)\s*([\s\S]+)|\.\s*(?:add|addAll|put|set)\s*(\([\s\S]*))$/i.exec(text);
    if (!set || !shared.has(set[3].toLowerCase())) continue;
    const [, root, between, field, value, call] = set;
    // A plain `order.who = x` on a record or another class is a different field
    const direct = /^\s*(?:\[[^\]]*\]\s*)?$/.test(between);
    if (direct && variables.has(root.toLowerCase()) && !contents.get(root.toLowerCase())?.includes(field.toLowerCase())) continue;
    give(field, `argument_zz0_(${value ?? argumentsAt(call, 0).at(-1) ?? ''})`);
  }
  // What a method does to a collection or record it is given also happens to the caller's variable.
  const addedTo = new Map(items);
  for (let passes = 0, changes = true; changes && passes < 50; passes++) {
    changes = false;
    const pass = (map: Map<string, string[]>, from: string, to: string, also?: (value: string) => void): void => {
      for (const value of map.get(from) ?? []) {
        if (map.get(to)?.includes(value)) continue;
        record(map, to, value);
        also?.(value);
        changes = true;
      }
    };
    for (const [inner, outer] of sameObject) pass(addedTo, inner, outer, (value) => give(outer, value));
    for (const [name, given] of values) {
      for (const outer of new Set(given.map((v) => variableIn(v)))) {
        if (!outer || outer === name) continue;
        pass(setIds, name, outer);
        if (given.some((v) => withoutMark(v.trim()).toLowerCase() === outer)) pass(addedTo, name, outer, (value) => give(outer, value));
        for (const key of [...setFields.keys()]) {
          if (key.startsWith(`${name}.`)) pass(setFields, key, `${outer}.${key.slice(name.length + 1)}`);
        }
      }
    }
  }

  const identities = new Set<string>();
  const owned = new Set<string>();
  const limited = new Set<string>();

  const unwrap = (expression: string): string => {
    let e = expression.trim();
    if (e.startsWith(`${IN_ACTION}(`)) e = withoutMark(e);
    for (let before = ''; before !== e; ) {
      before = e;
      e = e.replace(/^\(\s*[A-Za-z_][\w.]*(?:<[\w\s.,<>]*>)?\s*\)\s*(?=[A-Za-z_])/, '');
      if (e.startsWith('(') && endOf(e, 0) === e.length) e = e.slice(1, -1).trim();
      const call = /^(?:String\s*\.\s*(?:valueOf|escapeSingleQuotes)|Id\s*\.\s*valueOf)\s*(?=\()/i.exec(e);
      if (call && endOf(e, call[0].length) === e.length) e = argumentsAt(e, call[0].length)[0] ?? '';
      e = e.replace(/\s*\.\s*(?:trim|toLowerCase|toUpperCase|to15|to18)\s*\(\s*\)$/i, '').trim();
    }
    return e;
  };
  /** Contents of `new Set<Id>{ a, b }` or `new Map<Id, Order>(orders)`, or null for anything else. */
  const collection = (e: string): string[] | null => {
    const m = /^new\s+(?:Set|List|Map)\s*<[\w\s.,<>]*>\s*(?=[({])|^new\s+[\w.]+\s*\[\s*\]\s*(?=\{)/i.exec(e);
    return m && endOf(e, m[0].length) === e.length ? argumentsAt(e, m[0].length).filter(Boolean).map((a) => a.replace(/^[\s\S]*=>/, '')) : null;
  };
  const isNothing = (e: string): boolean => /^(?:null|'')$/i.test(e) || collection(e)?.length === 0;

  /** Whether the expression being checked is in the action's own class. */
  let inAction = false;
  const during = (own: boolean, test: () => boolean): boolean => {
    const before = inAction;
    inAction = own;
    const result = test();
    inAction = before;
    return result;
  };

  /** Whether everything a method returns passes the check. A recursive call adds nothing new. */
  const checking = new Set<string>();
  const returnsOnly = (method: string, kind: 'identity' | 'owned', test: (value: string) => boolean): boolean => {
    const key = `${kind}:${method}`;
    if (checking.has(key)) return true;
    const results = (returned.get(method) ?? []).filter((r) => !isNothing(unwrap(r)));
    checking.add(key);
    const passed = results.length > 0 && during(false, () => results.every(test));
    checking.delete(key);
    return passed;
  };

  /**
   * Whether a field of a request, or of an object that passes its values on, always holds the ID. The action's
   * class can overwrite a field of an object it made in too many ways to follow, so there only a request counts.
   */
  const resolving = new Set<string>();
  const fieldIsIdentity = (variable: string, field: string): boolean => {
    const key = `${variable}.${field}`;
    if (resolving.has(key)) return true;
    resolving.add(key);
    const set = setFields.get(key) ?? [];
    const given = (values.get(variable) ?? []).filter((v) => !isNothing(unwrap(v)));
    const result =
      set.every(isIdentity) &&
      (inputs.has(variable) ? requests.has(variable) && names.has(field) : given.length > 0) &&
      given.every((v) => {
        const e = unwrap(v);
        const outer = variableIn(e);
        if (outer) return fieldIsIdentity(outer, field);
        return !inAction && /^new\s+[A-Za-z_][\w.]*\s*\(\s*\)$/i.test(e) && set.length > 0;
      });
    resolving.delete(key);
    return result;
  };

  const isIdentity = (expression: string): boolean => {
    if (expression.startsWith(`${IN_ACTION}(`)) return during(true, () => isIdentity(withoutMark(expression)));
    const e = unwrap(expression);
    if (signedInUser && SIGNED_IN_USER_RE.test(e)) return true;
    if (/^[A-Za-z_]\w*$/.test(e)) return identities.has(e.toLowerCase());
    const input = /^([A-Za-z_]\w*)\s*(?:\[\s*\w+\s*\]|\.\s*get\s*\(\s*\w+\s*\))?\s*\.\s*([A-Za-z_]\w*)$/.exec(e);
    if (input && fieldIsIdentity(input[1].toLowerCase(), input[2].toLowerCase())) return true;
    const called = /^([A-Za-z_]\w*)\s*(?=\()/.exec(e);
    if (called && endOf(e, called[0].length) === e.length) return returnsOnly(called[1].toLowerCase(), 'identity', isIdentity);
    const parts = collection(e);
    if (parts && parts.length > 0) return parts.every(isIdentity);
    return OWN_FIELD_RE.test(e) && isOwned(e.replace(OWN_FIELD_RE, ''));
  };
  function isOwned(expression: string): boolean {
    if (expression.startsWith(`${IN_ACTION}(`)) return during(true, () => isOwned(withoutMark(expression)));
    const e = unwrap(expression)
      .replace(/(?:\s*\[\s*\w+\s*\]|\s*\.\s*(?:values|clone|keySet)\s*\([^()]*\)|\s*\.\s*get\s*\([^()]*(?:\([^()]*\))?[^()]*\))+$/i, '');
    if (/^[A-Za-z_]\w*$/.test(e)) return owned.has(e.toLowerCase()) || limited.has(e);
    const parts = collection(e);
    if (parts && parts.length > 0) return parts.every(isOwned);
    const [, choices] = splitTop(e, /\?/);
    if (choices) {
      const options = splitTop(choices, /:/).map((o) => o.trim());
      const real = options.filter((o) => !isNothing(o));
      return real.length > 0 && real.every(isOwned);
    }
    const made = /^new\s+[A-Za-z_]\w*\s*(?=\()/i.exec(e);
    if (made) {
      const id = argumentsAt(e, made[0].length).map((a) => /^Id\s*=\s*([\s\S]+)$/i.exec(a)?.[1]).find(Boolean);
      return id !== undefined && isIdentity(id);
    }
    const call = /(?:^|\.)\s*([A-Za-z_]\w*)\s*(?=\()/.exec(e);
    return Boolean(call) && returnsOnly(call![1].toLowerCase(), 'owned', isOwned);
  }

  /** A condition limits the rows when no row of someone else's can match it. */
  const limits = (condition: string, at: number): boolean => {
    const c = condition.trim();
    if (c.startsWith('(') && endOf(c, 0) === c.length) return limits(c.slice(1, -1), at);
    const either = splitTop(c, /\bor\b/);
    if (either.length > 1) return either.every((e) => limits(e, at));
    const all = splitTop(c, /\band\b/);
    if (all.length > 1) return all.some((e) => limits(e, at));
    const nested = /^[\w.]+\s+in\s*\(\s*(select\b[\s\S]*)\)$/i.exec(c);
    if (nested) return limits(readSoql(nested[1]).where, at);
    const bound = /^([\w.]+)\s*(?:=|\bin\b)\s*:\s*([\s\S]+)$/i.exec(c);
    if (!bound) return false;
    const value = mark(bound[2], at);
    return isIdentity(value) || (/^\w+\s*(?:=|in)/i.test(c) && isOwned(value));
  };

  const following = new Set<string>();
  /** `if (order.ContactId != r.contactId) throw ...`, before anything else uses the record. */
  const checkedAfterwards = (q: { token: string; at: number }): boolean => {
    /** The check can also be where the method that returns the record was called, if only one place calls it. */
    const checkedByCaller = (at: number): boolean => {
      const method = methods.filter((m) => m.at < at).at(-1);
      if (!method) return false;
      const call = new RegExp(`\\b${method.name}\\s*(?=\\()`, 'gi');
      const from = statements.flatMap((_, i) => (methods.some((m) => m.at === i) ? [] : [...texts[i].matchAll(call)].map(() => i)));
      return from.length === 1 && from[0] !== at && !following.has(method.name) && follow(method.name, from[0]);
    };
    const follow = (name: string, at: number): boolean => {
      following.add(name);
      const checked = checkedAfterwards({ token: name, at });
      following.delete(name);
      return checked;
    };
    if (new RegExp(`^return\\s+${q.token}\\b(?:\\s*\\([\\s\\S]*\\))?$`, 'i').test(statements[q.at].text)) return checkedByCaller(q.at);
    const holder = new RegExp(`(?:^|\\s)([A-Za-z_]\\w*)\\s*(?:=|:)\\s*${q.token}\\b`, 'i').exec(statements[q.at].text)?.[1];
    if (!holder || (values.get(holder.toLowerCase())?.length ?? 0) !== 1) return false;
    const uses = new RegExp(`\\b${holder}\\b`, 'i');
    for (let i = q.at + 1; i < statements.length; i++) {
      const { text, end, depth } = statements[i];
      if (depth < statements[q.at].depth) return false;
      if (new RegExp(`^return\\s+(?:${holder}\\s*\\.\\s*isEmpty\\(\\s*\\)\\s*\\?\\s*null\\s*:\\s*)?${holder}(?:\\s*\\[\\s*0\\s*\\])?$`, 'i').test(text)) return depth === statements[q.at].depth && checkedByCaller(i);
      const m = /^if\s*(?=\()/i.exec(text);
      if (!m) {
        if (uses.test(text)) return false;
        continue;
      }
      const close = endOf(text, m[0].length);
      const condition = text.slice(m[0].length + 1, close - 1);
      let leaves = false;
      if (end === '{') {
        let last = i;
        while (last + 1 < statements.length && statements[last + 1].depth > depth) last += 1;
        const inside = statements.slice(i + 1, last + 1).filter((s) => s.text);
        leaves = EXIT_RE.test(inside.at(-1)?.text ?? '') && inside.at(-1)?.depth === depth + 1;
      }
      // An `if` nested in another block may not run at all.
      const always = depth === statements[q.at].depth + (statements[q.at].end === '{' ? 1 : 0);
      const field = new RegExp(`^${holder}(?:\\s*\\[\\s*0\\s*\\]|\\s*\\.\\s*get\\s*\\(\\s*0\\s*\\))?\\s*\\.\\s*[\\w.]+$`, 'i');
      const differs = splitTop(condition, /\|\|/).some((part) => {
        const [left, right, more] = splitTop(part, /!==?/).map((p) => p.trim());
        if (!right || more) return false;
        return (field.test(left) && isIdentity(mark(right, i))) || (field.test(right) && isIdentity(mark(left, i)));
      });
      if (always && leaves && differs) return true;
    }
    return false;
  };

  /** The values behind a variable, through the variables it was copied from. A recursive call can lead back to it. */
  const sourcesOf = (name: string, seen = new Set<string>()): string[] => {
    seen.add(name);
    const given = inputs.has(name) ? [name] : [];
    return [...given, ...(values.get(name) ?? [])].flatMap((v) => {
      const e = unwrap(v);
      const other = e.toLowerCase();
      if (v === name) return [v];
      if (isNothing(e) || seen.has(other)) return [];
      return /^[A-Za-z_]\w*$/.test(e) && values.has(other) && !queries.some((q) => q.token === e) ? sourcesOf(other, seen) : [v];
    });
  };
  for (let size = -1; size !== identities.size + owned.size + limited.size; ) {
    size = identities.size + owned.size + limited.size;
    for (const q of queries) if (limits(q.where, q.at) || checkedAfterwards(q)) limited.add(q.token);
    for (const [name, given] of values) {
      // `c = [SELECT ... WHERE Id = :c.Id]` only reads the same record again.
      const reload = new RegExp(`^\\s*Id\\s*=\\s*:\\s*${name}\\s*\\.\\s*Id\\s*$`, 'i');
      const real = given.filter((v) => !isNothing(unwrap(v)) && !queries.some((q) => q.token === v && reload.test(q.where)));
      const plain = real.map(withoutMark);
      if (real.length === 0) continue;
      const sources = sourcesOf(name);
      if (sources.length > 0 && sources.every(isIdentity)) identities.add(name);
      const ids = setIds.get(name) ?? [];
      const created = inserted.has(name) && plain.every((v) => /^new\s+[A-Za-z_]\w*\s*\((?!\s*Id\s*=)(?![\s\S]*,\s*Id\s*=)/i.test(v));
      const made = ids.length > 0 && plain.every((v) => /^new\s+[A-Za-z_][\w.]*\s*\(\s*\)$/i.test(v));
      if ((created || made || real.every(isOwned)) && ids.every(isIdentity)) owned.add(name);
    }
  }

  /** Values that end up somewhere in a variable: `q.order.id = x`, `generator.writeString(x)` or `map.put(x, y)`. */
  const touched: Array<[string, string]> = [];
  const written = new Set<string>();
  for (const text of texts) {
    const set = /^([A-Za-z_]\w*)\s*(?:\.\s*\w+|\[[^\]]*\]|\s)*(?:\.\s*\w+|\])\s*\+?=(?!=)\s*([\s\S]+)$/.exec(text);
    if (set && variables.has(set[1].toLowerCase())) touched.push([set[1].toLowerCase(), set[2]]);
    for (const call of text.matchAll(/(?<![\w.])([A-Za-z_]\w*)(?:\s*\??\.\s*\w+|\s*\[[^\]]*\])*?\s*\??\.\s*([A-Za-z_]\w*)\s*(?=\()/g)) {
      const name = call[1].toLowerCase();
      if (!variables.has(name) || /^(?:contains|get|equals|startsWith|endsWith|indexOf|lastIndexOf|is[A-Z]|has[A-Z]|matches)/.test(call[2])) continue;
      for (const value of argumentsAt(text, call.index + call[0].length)) touched.push([name, value]);
    }
    // `((Map<String, Object>) body.get('order')).put('id', x)`
    for (const call of text.matchAll(/\)\s*\??\.\s*(?:add|put|set|write|append)\w*\s*(?=\()/gi)) {
      const holders = (text.slice(0, call.index).match(/(?<![\w.])[A-Za-z_]\w*/g) ?? []).map((n) => n.toLowerCase()).filter((n) => variables.has(n));
      for (const value of argumentsAt(text, call.index + call[0].length)) for (const name of holders) touched.push([name, value]);
    }
  }
  /** Whether the value comes from the chat, or can't be told apart from it. */
  const tainted = new Set(inputs);
  const fromChat = (expression: string): boolean => {
    if (isIdentity(expression)) return false;
    const plain = unwrap(expression.replace(/'(?:\\.|[^'\\])*'/g, "''"));
    return [...plain.matchAll(/(?<![\w.])([A-Za-z_]\w*)((?:\s*\[\s*\w+\s*\]|\s*\.\s*get\s*\([^()]*\))?\s*\.\s*[A-Za-z_]\w*)?/g)].some(
      ([, name, member = '']) => tainted.has(name.toLowerCase()) && !isIdentity(name) && !(member && isIdentity(name + member))
    );
  };
  for (let size = -1; size !== tainted.size; ) {
    size = tainted.size;
    for (const [name, given] of [...values, ...returned]) if (given.some(fromChat)) tainted.add(name);
    for (const [name, value] of touched) {
      if (written.has(name) || !fromChat(value)) continue;
      written.add(name);
      tainted.add(name);
    }
    // `Dto copy = dto; copy.id = x` changes `dto` too, and so does changing a part taken from it
    for (const name of written) {
      for (const value of values.get(name) ?? []) {
        const whole = /^[A-Za-z_]\w*/.exec(unwrap(withoutMark(value)))?.[0].toLowerCase();
        if (!whole || !variables.has(whole)) continue;
        written.add(whole);
        tainted.add(whole);
      }
    }
    for (const [name, fields] of contents) if (fields.some((f) => tainted.has(f))) tainted.add(name);
    for (const [inner, outer] of sameObject) if (tainted.has(inner)) tainted.add(outer);
  }
  const unfollowed = [...new Set(handOffs.filter((h) => h.always || h.args.some(fromChat)).map((h) => h.label))];

  const business = queries.filter((q) => !REFERENCE_OBJECT_RE.test(q.object));
  const open = business.filter((q) => !limited.has(q.token));
  // `new Case(ContactId = r.contactId)` or `newCase.ContactId = r.contactId`
  const setsIdentity =
    inserts &&
    statements.some(({ text }) => {
      const fields = [...text.matchAll(/\bnew\s+[A-Za-z_]\w*\s*(?=\()/gi)].flatMap((m) => argumentsAt(text, m.index + m[0].length));
      return [...fields, text].some((f) => {
        const value = /^[\w.[\]]+\s*=(?!=)\s*([\s\S]+)$/.exec(f)?.[1];
        return (f !== text || /^\w+(?:\[\w+\])?\s*\./.test(f)) && value !== undefined && isIdentity(value);
      });
    });
  const touchesOthers = open.length > 0 || unfollowed.length > 0 || !changed.every((c) => isOwned(c.operand) || (c.byId && isIdentity(c.operand)));
  return {
    open: touchesOthers,
    limited:
      !touchesOthers &&
      (business.length > 0 || changed.length > 0 || setsIdentity),
    openQueries: open.map((q) => ({ object: q.object, selected: q.selected, filtered: q.where.trim() !== '', where: q.where })),
    unfollowed,
  };
}

/** Whether the code compares an input with something, looks it up, or hands it to another method. */
export function checksInput(code: string, input: string): boolean {
  const { statements, queries } = extractQueries(code);
  const name = input.toLowerCase();
  const aliases = new Set([name]);
  const mentions = (text: string): boolean => (text.match(/[A-Za-z_]\w*/g) ?? []).some((w) => aliases.has(w.toLowerCase()));
  for (const { text } of statements) {
    const m = ASSIGNMENT_RE.exec(text);
    if (m && /^[\w.[\]]+(?:\.(?:trim|toLowerCase|toUpperCase)\(\))?$/.test(m[2].trim()) && mentions(m[2])) aliases.add(m[1].toLowerCase());
  }
  // The bound value counts, not a field with the same name.
  if (queries.some((q) => [...q.where.matchAll(/:\s*([\w.()[\]]+)/g)].some((m) => mentions(m[1])))) return true;
  return statements.some(({ text }) => {
    const rest = text
      .replace(EMPTY_CHECK_RE, ' ')
      .replace(/[\w.]+\s*\.\s*(?:length|isNumeric|isAlphanumeric)\s*\(\s*\)(?:\s*[<>!=]=?\s*\d+)?/gi, ' ')
      .replace(/\b(?:Pattern\s*\.\s*matches|String\s*\.\s*is\w+)\s*\([^()]*\)/gi, ' ');
    if (!mentions(rest)) return false;
    if ([...rest.matchAll(/([\w.()[\]]+)\s*[!=]==?\s*([\w.()[\]]+)/g)].some((m) => mentions(m[0]))) return true;
    return [...rest.matchAll(/([A-Za-z_][\w.]*)\s*(?=\()/g)].some(
      (m) =>
        !/^(?:if|for|while|catch|switch)$|(?:^|\.)(?:log\w*|debug|print\w*|add|put)$/i.test(m[1]) &&
        !DECLARATION_RE.test(rest) &&
        argumentsAt(rest, m.index + m[0].length).some(mentions)
    );
  });
}
