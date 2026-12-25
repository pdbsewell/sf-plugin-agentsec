/**
 * Traces which values limit the records an Apex class reads: a trusted input, or the signed-in user.
 * A line-level approximation, not a full data-flow analysis.
 */

const DML_STATEMENT_RE = /^\s*(?:insert|update|upsert|delete|undelete|merge)\s|\bDatabase\s*\.\s*(?:insert|update|upsert|delete|undelete|merge)\w*\s*\(/i;
const IGNORED_STATEMENT_RE = /@InvocableVariable|\bSystem\s*\.\s*debug\s*\(/i;
const EMPTY_CHECK_RE =
  /String\.is(?:Not)?(?:Blank|Empty)\s*\(\s*[\w.]+\s*\)|\b[\w.]+\s*[!=]=\s*null\b|\bnull\s*[!=]=\s*[\w.]+/gi;
const SIGNED_IN_USER_RE = /UserInfo\s*\.\s*getUser(?:Id|Email|Name)\s*\(/i;

type Mentions = (text: string) => boolean;

/** Splits `a, b(c, d)` into `a` and `b(c, d)`, starting after an opening bracket and ending at its match. */
function argumentsAt(text: string, start: number): string[] {
  const out: string[] = [];
  let depth = 0;
  let from = start;
  for (let i = start; i < text.length; i++) {
    if ('([<'.includes(text[i])) depth += 1;
    else if (depth === 0 && text[i] === ')') return [...out, text.slice(from, i)];
    else if (')]>'.includes(text[i])) depth -= 1;
    else if (depth === 0 && text[i] === ',') {
      out.push(text.slice(from, i));
      from = i + 1;
    }
  }
  return out;
}

interface Method {
  name: string;
  parameters: string[];
  declaration: string;
}

function methodsOf(statements: string[]): Method[] {
  return statements.flatMap((declaration) => {
    const m = /^\s*(?:@\w+(?:\([^)]*\))?\s*)*(?:(?:public|private|global|protected|static|virtual|override|testMethod)\s+)*[A-Za-z_][\w.]*(?:<[^()]*>)?(?:\[\])?\s+([A-Za-z_]\w*)\s*\(/i.exec(declaration);
    if (!m || /^\s*(?:return|new|else|throw|insert|update|upsert|delete)\b/i.test(declaration)) return [];
    const parameters = argumentsAt(declaration, m[0].length).map((p) => /([A-Za-z_]\w*)\s*$/.exec(p)?.[1] ?? '');
    return parameters.some(Boolean) ? [{ name: m[1], parameters, declaration }] : [];
  });
}

/** Builds a test for text that holds one of the names, or a local variable computed from one. */
function tracer(statements: string[], names: string[], source?: RegExp): Mentions {
  const known = new Set(names.map((n) => n.toLowerCase()));
  const mentions: Mentions = (text) =>
    Boolean(source?.test(text)) || (text.match(/[A-Za-z_]\w*/g) ?? []).some((w) => known.has(w.toLowerCase()));

  const methods = methodsOf(statements);
  let size = -1;
  while (size !== known.size) {
    size = known.size;
    for (const s of statements) {
      const assigned =
        /^\s*(?:(?:final\s+)?[A-Za-z_][\w.]*(?:<[^=;]*>)?(?:\[\])?\s+)?(?:this\.)?([A-Za-z_]\w*)\s*\+?=(?!=)([\s\S]*)$/.exec(s) ??
        /\bfor\s*\(\s*[A-Za-z_][\w.<>, ]*\s+([A-Za-z_]\w*)\s*:([\s\S]*)$/.exec(s);
      if (assigned && mentions(assigned[2])) known.add(assigned[1].toLowerCase());
      const collected = /([A-Za-z_]\w*)\s*\.\s*(?:add|addAll|put)\s*\(([\s\S]*)\)\s*$/i.exec(s);
      if (collected && mentions(collected[2])) known.add(collected[1].toLowerCase());
      for (const { name, parameters, declaration } of methods) {
        if (s === declaration) continue;
        for (const call of s.matchAll(new RegExp(`\\b${name}\\s*\\(`, 'gi'))) {
          argumentsAt(s, call.index + call[0].length).forEach((argument, i) => {
            if (parameters[i] && mentions(argument)) known.add(parameters[i].toLowerCase());
          });
        }
      }
    }
  }
  return mentions;
}

function statementsOf(code: string): string[] {
  const out: string[] = [];
  let start = 0;
  let quoted = false;
  for (let i = 0; i < code.length; i++) {
    if (quoted && code[i] === '\\') i += 1;
    else if (code[i] === "'") quoted = !quoted;
    else if (!quoted && (code[i] === ';' || code[i] === '{' || code[i] === '}')) {
      out.push(code.slice(start, i));
      start = i + 1;
    }
  }
  out.push(code.slice(start));
  // Declaring or logging a value does not limit anything.
  return out.filter((s) => !IGNORED_STATEMENT_RE.test(s));
}

/** Each statement that holds a query, with any text later appended to the same string. */
function queriesOf(statements: string[]): string[] {
  return statements.flatMap((s, i) => {
    if (!/[['(]\s*select\b/i.test(s)) return [];
    const name = /([A-Za-z_]\w*)\s*=\s*'/.exec(s)?.[1];
    const appended = name ? statements.slice(i + 1).filter((t) => new RegExp(`^\\s*${name}\\s*\\+=`).test(t)) : [];
    return [[s, ...appended].join(' ')];
  });
}

/** The values that limit the rows: the text from the first WHERE on, without the field names. */
function filterOf(query: string): string {
  const at = query.search(/\bwhere\b/i);
  return at < 0 ? '' : query.slice(at).replace(/[\w.]+\s*(?=[!<>]?=|[<>]|\b(?:not\s+)?in\b|\blike\b)/gi, ' ');
}

/**
 * Whether a trusted input decides which records the class touches. False when a query is chosen by an
 * untrusted input alone and the class never compares the result with the trusted one.
 */
export function trustedInputLimitsRecords(code: string, trusted: string[], untrusted: string[]): boolean {
  const statements = statementsOf(code);
  const byTrusted = tracer(statements, trusted);
  const byUntrusted = tracer(statements, untrusted);

  const compares = statements.some((s) => {
    const text = s.replace(EMPTY_CHECK_RE, ' ').replace(/\[[\s\S]*?\]/g, ' ');
    return [...text.matchAll(/([\w.()[\]]+)\s*[!=]==?\s*([\w.()[\]]+)|\.(?:equals|equalsIgnoreCase|contains|containsKey)\s*\(([^()]*)\)/g)].some(
      (m) => byTrusted(m[0])
    );
  });
  if (compares) return true;

  const queries = queriesOf(statements);
  if (queries.length === 0) return statements.some(byTrusted);
  const open = queries.some((q) => {
    const filter = filterOf(q);
    return byUntrusted(filter) && (!byTrusted(filter) || /\bor\b/i.test(filter));
  });
  return !open && queries.some((q) => byTrusted(filterOf(q)));
}

/** Whether every record the class reads or writes belongs to the signed-in user. */
export function limitedToSignedInUser(code: string, untrusted: string[]): boolean {
  if (!SIGNED_IN_USER_RE.test(code)) return false;
  const statements = statementsOf(code);
  const byUser = tracer(statements, [], SIGNED_IN_USER_RE);
  const byUntrusted = tracer(statements, untrusted);
  const queries = queriesOf(statements);
  const writes = statements.filter((s) => DML_STATEMENT_RE.test(s));
  if (queries.length === 0) return writes.length > 0 && writes.every((w) => /\binsert\b/i.test(w) && byUser(w));
  return (
    queries.every((q) => {
      const filter = filterOf(q);
      return byUser(filter) && !(byUntrusted(filter) && /\bor\b/i.test(filter));
    }) && writes.every(byUser)
  );
}
