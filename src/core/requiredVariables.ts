/**
 * Works out which variables must be set before an action can run: those that its own guard asks for,
 * and those that every way into its topic asks for.
 */

import type { ProgramActionUse, ProgramModel } from './agentProgram.js';

/** Splits on a word outside brackets and quotes. */
function splitOn(text: string, word: 'and' | 'or'): string[] {
  const out: string[] = [];
  let depth = 0;
  let from = 0;
  for (const m of text.matchAll(/"[^"]*"|[()]|\b(?:and|or)\b/g)) {
    if (m[0] === '(') depth += 1;
    else if (m[0] === ')') depth -= 1;
    else if (m[0] === word && depth === 0) {
      out.push(text.slice(from, m.index));
      from = m.index + word.length;
    }
  }
  return [...out, text.slice(from)].map((p) => p.trim());
}

function unwrap(text: string): string {
  const t = text.trim();
  if (!t.startsWith('(') || !t.endsWith(')')) return t;
  let depth = 0;
  for (let i = 0; i < t.length - 1; i++) {
    if (t[i] === '(') depth += 1;
    if (t[i] === ')') depth -= 1;
    if (depth === 0) return t;
  }
  return unwrap(t.slice(1, -1));
}

const union = (sets: Array<Set<string>>): Set<string> => new Set(sets.flatMap((s) => [...s]));
const shared = (sets: Array<Set<string>>): Set<string> => new Set([...(sets[0] ?? [])].filter((v) => sets.every((s) => s.has(v))));

/**
 * Variables that are filled whenever the condition is true. With `holds` false: variables that are
 * filled whenever it is false, as `verified` is after `if @variables.verified == False: transition`.
 */
export function filledWhen(condition: string, holds = true): Set<string> {
  const text = unwrap(condition);
  if (!text) return new Set();
  const choices = splitOn(text, 'or');
  if (choices.length > 1) return (holds ? shared : union)(choices.map((c) => filledWhen(c, holds)));
  const parts = splitOn(text, 'and');
  if (parts.length > 1) return (holds ? union : shared)(parts.map((c) => filledWhen(c, holds)));
  const negated = /^not\b\s*([\s\S]+)$/.exec(text)?.[1];
  if (negated) return filledWhen(negated, !holds);
  const [, name, operator, value] = /^@variables\.(\w+)(?:\s*(==|!=|is\s+not|is)\s*("[^"]*"|\S+))?$/i.exec(text) ?? [];
  if (!name) return new Set();
  const empty = value !== undefined && /^(?:false|none|null|""|0)$/i.test(value);
  const same = operator === undefined || /^(?:==|is)$/i.test(operator);
  return (same !== empty) === holds && (holds || empty || operator === undefined || /^true$/i.test(value)) ? new Set([name]) : new Set();
}

const topicOf = (use: ProgramActionUse): string => use.where.split(':', 1)[0];

export class RequiredVariables {
  private readonly openTopics = new Map<string, Set<string>>();

  public constructor(private readonly program: ProgramModel) {}

  /** Whether the variable must be filled before this call can run. */
  public needs(use: ProgramActionUse, variable: string): boolean {
    return [use.gate, use.condition].some((g) => g && this.asks(g, variable)) || !this.reachableWithout(variable).has(topicOf(use));
  }

  private asks(condition: string, variable: string): boolean {
    const otherwise = /^else:([\s\S]*)$/.exec(condition)?.[1];
    return (otherwise === undefined ? filledWhen(condition) : filledWhen(otherwise, false)).has(variable);
  }

  /** Topics that a conversation can stay in while the variable is empty. */
  private reachableWithout(variable: string): Set<string> {
    const known = this.openTopics.get(variable);
    if (known) return known;
    const { subagents, transitions } = this.program;
    const incoming = new Set(transitions.map((t) => t.to));
    const open = new Set<string>();
    const sendsAway = (topic: string): boolean =>
      transitions.some((t) => t.from === topic && /^lifecycle:(?:before_reasoning|reasoning)$/.test(t.via) && filledWhen(t.condition, false).has(variable));
    const queue = Object.keys(subagents).filter((t) => subagents[t].kind === 'start_agent' || !incoming.has(t));
    const seen = new Set<string>();
    while (queue.length > 0) {
      const topic = queue.pop()!;
      if (seen.has(topic)) continue;
      seen.add(topic);
      const leaves = sendsAway(topic);
      if (!leaves) open.add(topic);
      for (const t of transitions) {
        if (t.from !== topic || this.asks(t.condition, variable)) continue;
        // A topic that sends people away only leads where it sends them
        if (!leaves || t.via.startsWith('lifecycle:')) queue.push(t.to);
      }
    }
    this.openTopics.set(variable, open);
    return open;
  }
}
