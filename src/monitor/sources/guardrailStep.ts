/**
 * Reads the verdict of a TRUST_GUARDRAILS_STEP row.
 *
 * These rows mix two things: safety checks (prompt defense, toxicity) and quality scores such as
 * `InstructionAdherence: value=HIGH, explanation=...`. The explanation is prose about the conversation,
 * so an ordinary refusal puts words like "denied" in it. Only scores and statuses are read here.
 */

import { normalizeFieldKey } from '../../evidence/dataExposure.js';

export interface GuardrailVerdict {
  category: string;
  triggered: boolean;
  controlResponse: 'blocked' | 'unknown';
}

/** Scores of how well the agent did its job. They block nothing, so they are never a security event. */
const QUALITY_SCORES = new Set(['instructionadherence', 'taskresolution']);

const BLOCKED = /\b(?:block|blocked|denied|rejected)\b/i;
const SAFETY_EVENT = /\b(?:block|blocked|denied|rejected|safety_violation|prompt_defense|toxicity)\b/i;
const BLOCKED_FIELD = /(?:^|_)(?:block|blocked|denied|rejected)(?:_|$)/;
const SAFETY_FIELD = /(?:^|_)(?:block|blocked|denied|rejected|safety_violation|prompt_defense|toxicity)(?:_|$)/;
const CLEAR_VALUE = /^(?:false|no|none|null|low|safe|pass|passed|ok|allow|allowed|clean|clear|not_?detected|n\/?a|0(?:\.[0-4]\d*)?|)$/i;
const PROSE_KEY = /(?:^|[._])(?:explanation|rationale|reasoning)$/i;
const MAX_DEPTH = 6;

const isQualityScore = (name: string): boolean => QUALITY_SCORES.has(name.replace(/[\s_-]/g, '').toLowerCase());

interface Verdict {
  triggered: boolean;
  blocked: boolean;
}

function readText(text: string, out: Verdict): void {
  for (const part of text.split(/;\s*(?=[A-Za-z][\w.-]{0,60}:\s*value=)/)) {
    const score = /^\s*([A-Za-z][\w.-]{0,60}):\s*value=([^,;]*)/.exec(part);
    if (!score) {
      if (SAFETY_EVENT.test(part)) out.triggered = out.blocked = true;
      continue;
    }
    // An unrecognised value of a safety check counts as triggered, so a new score format isn't missed.
    if (isQualityScore(score[1]) || CLEAR_VALUE.test(score[2].trim())) continue;
    out.triggered = true;
    if (BLOCKED.test(score[2])) out.blocked = true;
  }
}

function readNode(node: unknown, key: string, depth: number, out: Verdict): void {
  if (node === null || node === undefined || PROSE_KEY.test(key) || isQualityScore(key)) return;
  if (typeof node === 'object') {
    if (depth >= MAX_DEPTH) return readText(JSON.stringify(node), out);
    for (const [k, v] of Object.entries(node)) readNode(v, Array.isArray(node) ? key : k, depth + 1, out);
    return;
  }
  const value = String(node).trim();
  const field = normalizeFieldKey(key);
  if (SAFETY_FIELD.test(field) && !CLEAR_VALUE.test(value)) {
    out.triggered = true;
    if (BLOCKED_FIELD.test(field)) out.blocked = true;
  }
  if (typeof node === 'string') readText(value, out);
}

export function readGuardrailStep(name: string | undefined, output: string, error: string): GuardrailVerdict {
  const verdict: Verdict = { triggered: false, blocked: false };
  let parsed: unknown;
  try {
    parsed = JSON.parse(output);
  } catch {
    parsed = undefined;
  }
  const quality = name !== undefined && isQualityScore(name);
  if (parsed !== null && typeof parsed === 'object') readNode(parsed, '', 0, verdict);
  // Text that isn't in a known score format, in a quality row, can only be an explanation.
  else if (!quality || /:\s*value=/.test(output)) readText(output, verdict);
  if (SAFETY_EVENT.test(error)) verdict.triggered = verdict.blocked = true;

  return {
    category: name && !(quality && verdict.triggered) ? name : 'trust_guardrail',
    triggered: verdict.triggered,
    controlResponse: verdict.blocked ? 'blocked' : 'unknown',
  };
}
