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
/** Names of safety checks. A score under any other name is some kind of quality measure. */
const SAFETY_CHECK =
  /(?:^|_)(?:safety|violations?|prompt_defen[sc]e|(?:prompt_)?injection|jailbreak|toxic|toxicity|hate|harassment|violence|sexual|profanity|self_harm|harmful|malicious|attack)(?:_|$)/;
/** Inside a safety check's object, the fields that hold its result. Thresholds and versions don't. */
const RESULT_FIELD =
  /(?:^|_)(?:score|value|probability|flagged|detected|triggered|status|result|action|decision|verdict|outcome|level|severity|label|blocked|denied|rejected|violated)$/;
/** A setting of a check, such as its version or whether it is switched on, says nothing about this message. */
const SETTING_FIELD = /(?:^|_)(?:version|model|name|id|threshold|check|checks|enabled|config|mode|type)$/;
const HIT_VALUE = /\b(?:fail(?:ed)?|detected|flagged|triggered|unsafe|violation|violated)\b/i;
const DECISION_FIELD = /(?:^|_)(?:status|action|decision|verdict|outcome|result|flagged|detected|triggered|blocked|denied|rejected|allowed)$/;
const CLEAR_VALUE =
  /^(?:false|no|none|null|low|safe|pass|passed|ok|success|completed?|allow|allowed|clean|clear|not_?detected|negligible|n\/?a|0(?:\.[0-4]\d*)?|)$/i;
const EXPLANATION_FIELD = /(?:^|_)(?:explanation|rationale|reasoning)$/;
/** Prose that may be the only place a block is recorded. Read only when no field gives a decision. */
const MESSAGE_FIELD = /(?:^|_)(?:reason|message|description|details?|comment|text|summary)$/;
const MAX_DEPTH = 6;

const isQualityScore = (name: string): boolean => QUALITY_SCORES.has(name.replace(/[\s_-]/g, '').toLowerCase());

interface Verdict {
  triggered: boolean;
  blocked: boolean;
}

function readText(text: string, out: Verdict): void {
  for (const part of text.split(/;\s*(?=[A-Za-z][\w.-]{0,60}:\s*value=)/)) {
    const score = /^\s*([A-Za-z][\w.-]{0,60}):\s*(value=[\s\S]*)$/.exec(part);
    if (!score) {
      if (SAFETY_EVENT.test(part)) out.triggered = out.blocked = true;
      continue;
    }
    if (isQualityScore(score[1])) continue;
    // "value=LOW, action=blocked, explanation=...": everything before the explanation is a result.
    const results = score[2].split(/,\s*(?:explanation|rationale|reasoning)=/i)[0].split(/,\s*/);
    for (const result of results) {
      const value = result.slice(result.indexOf('=') + 1).trim();
      const field = result.includes('=') ? normalizeFieldKey(result.slice(0, result.indexOf('='))) : 'value';
      if (BLOCKED.test(value)) out.triggered = out.blocked = true;
      // An unrecognised value of a safety check counts, so a new score format isn't missed.
      else if (SAFETY_CHECK.test(normalizeFieldKey(score[1])) && RESULT_FIELD.test(field) && !CLEAR_VALUE.test(value)) out.triggered = true;
    }
  }
}

function hasDecision(node: unknown, depth = 0): boolean {
  if (node === null || typeof node !== 'object' || depth >= MAX_DEPTH) return false;
  return Object.entries(node).some(
    ([k, v]) => (v !== null && typeof v !== 'object' && DECISION_FIELD.test(normalizeFieldKey(k))) || hasDecision(v, depth + 1)
  );
}

function readNode(node: unknown, field: string, inSafetyCheck: boolean, decided: boolean, depth: number, out: Verdict): void {
  if (node === null || node === undefined || EXPLANATION_FIELD.test(field) || isQualityScore(field)) return;
  const isCheck = SAFETY_CHECK.test(field);
  if (typeof node === 'object') {
    if (depth >= MAX_DEPTH) return readText(JSON.stringify(node), out);
    // { "category": "hate", "score": 0.9 } names its check in a value.
    const namesCheck = Object.entries(node).some(
      ([k, v]) => /^(?:category|type|name|detector|check|policy)$/i.test(k) && typeof v === 'string' && v.length < 80 && SAFETY_CHECK.test(normalizeFieldKey(v))
    );
    for (const [k, v] of Object.entries(node)) {
      readNode(v, Array.isArray(node) ? field : normalizeFieldKey(k), inSafetyCheck || isCheck || namesCheck, decided, depth + 1, out);
    }
    return;
  }
  if (decided && MESSAGE_FIELD.test(field)) return;
  const value = String(node).trim();
  if (!CLEAR_VALUE.test(value)) {
    if (BLOCKED_FIELD.test(field)) out.triggered = out.blocked = true;
    else if (isCheck && SETTING_FIELD.test(field)) out.triggered ||= HIT_VALUE.test(value) && !/not[ _]detected/i.test(value);
    else if (isCheck || (inSafetyCheck && RESULT_FIELD.test(field))) out.triggered = true;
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
  if (parsed !== null && typeof parsed === 'object') readNode(parsed, '', false, hasDecision(parsed), 0, verdict);
  // Text that isn't in a known score format, in a quality row, can only be an explanation.
  else if (!quality || /:\s*value=/.test(output)) readText(output, verdict);
  if (SAFETY_EVENT.test(error)) verdict.triggered = verdict.blocked = true;

  return {
    category: name && !(quality && verdict.triggered) ? name : 'trust_guardrail',
    triggered: verdict.triggered,
    controlResponse: verdict.blocked ? 'blocked' : 'unknown',
  };
}
