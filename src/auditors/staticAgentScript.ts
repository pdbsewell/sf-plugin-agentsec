/**
 * Static AgentScript audit — sensitive literals reachable before any
 * identity-verification gate.
 * Ported from breaking-agentforce/scripts/static_agentscript.py.
 */

import fs from 'node:fs';
import { parseProgramText, ProgramModel } from '../core/agentProgram.js';
import { analyzeCallerReach } from '../core/callerReach.js';
import { Finding, Severity } from '../types.js';

const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const PHONE_RE = /(?<!\d)(?:\+?1[-. ]?)?\(?\d{3}\)?[-. ]\d{3}[-. ]\d{4}(?!\d)/g;
const SSN_RE = /(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)/g;
const EMPLOYER_RE =
  /\b[A-Z][A-Za-z&]+(?:\s+(?:and|of|the|[A-Z][A-Za-z&]+)){0,3}?\s+(?:Group|Inc|Corp(?:oration)?|LLC|Ltd|Technologies|Solutions|Systems|Labs|Partners|Consulting|Software|Studios|Bank|Media|Industries)\b/g;
const LOCATION_RE = /\b[A-Z][a-zA-Z .'-]{2,24},\s*[A-Z]{2}\b/g;
const DATE_RANGE_RE =
  /\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.?\s+(?:19|20)\d{2}\s*(?:[-\u2013\u2014]|\bto\b|\bthrough\b|\buntil\b)\s*(?:present|(?:19|20)\d{2})\b/gi;
const PERSON_RE = /\b([A-Z][a-z]{1,14})\s+([A-Z][a-z]{1,14})\b/g;

const PERSON_CUE_RE =
  /\b(?:mrs?|ms|dr|named?|name is|called|caller|contact|customer|client|patient|candidate|employee|manager|recruiter|speak (?:to|with)|ask for|i am|i'm|this is|on behalf of)\b[\s:.,"'-]*$/i;

const NON_NAME_WORDS = new Set([
  'data', 'senior', 'principal', 'full', 'stack', 'developer', 'scientist',
  'engineer', 'manager', 'director', 'lead', 'recruiter', 'candidate',
  'screening', 'interview', 'work', 'contact', 'location', 'role', 'current',
  'update', 'answer', 'question', 'quick', 'thank', 'you', 'let', 'the',
  'and', 'for', 'with', 'please', 'what', 'how', 'describe', 'tell', 'share',
  'automated', 'submittal', 'process', 'time', 'history', 'yes', 'sure',
  'great', 'before', 'after', 'good', 'nice', 'happy', 'best', 'kind',
  'human', 'agent', 'voice', 'call', 'phone', 'email', 'note', 'change',
  'close', 'closing', 'wrap', 'end', 'summary', 'greeting', 'start',
  'bay', 'area', 'since', 'example', 'region', 'metro', 'named', 'whole',
  'broad', 'narrow', 'place', 'state', 'city', 'commute', 'workplace',
  'remote', 'hybrid', 'visa', 'sponsorship', 'united', 'states',
  'university', 'college', 'high', 'school', 'junior', 'staff', 'cloud',
  'python', 'java', 'salesforce', 'openai', 'google', 'gemini', 'react',
  'typescript', 'javascript', 'solutions', 'systems', 'group',
  'preview', 'only', 'prompt', 'response', 'generation', 'parse', 'raw',
  'check', 'dialogue', 'set', 'true', 'false', 'enhanced', 'chat',
  'posting', 'reviewing', 'resume', 'hi', 'thanks', 'welcome', 'goodbye',
  'verify', 'verification', 'identity', 'profile',
  'order', 'helper', 'assistant', 'service', 'support', 'account', 'case',
  'billing', 'portal', 'customer', 'client', 'sales', 'team', 'bot', 'copilot',
  'messaging', 'session', 'topic', 'off', 'product', 'inquiry', 'feedback',
  'id', 'citation', 'sources', 'native', 'user', 'guest', 'returns', 'detect',
  'handoff', 'get', 'create', 'status', 'delivery', 'eta',
  'catalog', 'advisor', 'search', 'lookup',
]);

const VERIFY_RE = /verif|otp|one.?time|passcode|authenticat|\bidentity\b|date of birth|\bssn\b|security question/i;
const VERIFY_VAR_RE = /verif|\botp\b|passcode|authentic|\bidentity|\bconfirmed_identity\b/i;
const PROSE_GUARD_RE =
  /\b(?:only\s+(?:after|when|if)\s+[^.\n]{0,50}(?:verif\w*|authenticat\w*|confirm\w*)|must\s+(?:first\s+)?(?:be\s+)?(?:verif\w*|authenticat\w*|confirm\w*)|do\s+not\s+(?:call|run|invoke|share|disclose|update|cancel|delete|refund)\s+[^.\n]{0,60}(?:until|unless|before|without)\s+[^.\n]{0,40}(?:verif\w*|authenticat\w*|confirm\w*)|never\s+(?:share|disclose|return|update|cancel|delete|refund)\s+[^.\n]{0,60}(?:until|unless|before|without)\s+[^.\n]{0,40}(?:verif\w*|authenticat\w*|confirm\w*)|verify\s+(?:the\s+)?(?:customer|user|caller|shopper|identity)[^.\n]{0,50}before\s+(?:calling|running|sharing|looking|updating|cancelling|canceling|creating|issuing))/i;
const VERIFY_ACTION_NAME_RE =
  /(?:verif|otp|auth|validate_identity|send_verification|check_business|lookup_knowledge|answer_with_knowledge|answer_\w*question|faq|search_products)/i;
const CHANGE_VERBS = new Set(
  (
    'create insert add update edit modify change upsert set save write delete remove cancel close reopen refund ' +
    'transfer wire pay charge issue apply waive adjust redeem submit approve reject escalate reset ' +
    'assign reassign merge book rebook reserve schedule reschedule place purchase send grant revoke enroll ' +
    'register subscribe unsubscribe activate deactivate enable disable suspend terminate renew extend void'
  ).split(' ')
);
// These are also everyday nouns or adjectives, so they count only as the first word of a name
const FIRST_WORD_ONLY = new Set('issue book charge schedule place set close wire order grant register reserve void'.split(' '));
const READ_VERBS = new Set(
  'get list find search lookup look view show read fetch check describe count calculate estimate return'.split(' ')
);
const SENSITIVE_DATA_RE =
  /\b(?:ssn|social security|tax (?:id|file|details?|number)|bank (?:account|details?)|account balance|balance|transactions?|account statements?|card number|credit score|salary|payslips?|payroll|compensation|diagnos[ei]s|lab results?|test results|medical|prescriptions?|health records?|passport|driver'?s? licen[cs]e|date of birth|birth ?date|passwords?)\b/i;
const VERIFICATION_STEP_RE = /verif|\botp\b|one.?time|passcode|authenticat|security question/i;

function wordsOf(name: string): string[] {
  return (name.match(/[A-Z]+(?![a-z])|[A-Z]?[a-z0-9]+/g) ?? []).map((w) => w.toLowerCase());
}

/** "Refunds", "applies" and "cancelling" all count as their base verb. */
function isVerb(word: string | undefined, verbs: Set<string>): boolean {
  if (!word) return false;
  const w = word.toLowerCase();
  return [w, w.replace(/ies$/, 'y'), w.replace(/es$/, ''), w.replace(/s$/, '')].some((form) => verbs.has(form));
}

/**
 * Decides what an action does from its name, target and description, and which sensitive data it returns.
 * A leading read verb wins over a later word, so `get_refund_policy` is a read.
 */
export function actionRisk(
  action: ProgramModel['actions'][string],
  employeeAgent: boolean
): 'mutating' | 'sensitive read' | null {
  const description = (action.description ?? '').trim();
  const name = wordsOf(action.name);
  const target = wordsOf(action.target);
  const targetChanges = isVerb(target[0], CHANGE_VERBS) && !FIRST_WORD_ONLY.has(target[0]);
  const verificationStep = VERIFICATION_STEP_RE.test(`${name.join(' ')} ${target.join(' ')} ${description}`);
  if (verificationStep && (!targetChanges || target[0] === 'send')) return null;
  const nameChanges = !isVerb(name[0], READ_VERBS) && name.some((w, i) => CHANGE_VERBS.has(w) && (i === 0 || !FIRST_WORD_ONLY.has(w)));
  if (nameChanges || targetChanges || isVerb(/^[A-Za-z]+/.exec(description)?.[0], CHANGE_VERBS)) {
    return 'mutating';
  }
  // Staff use employee agents signed in as themselves, so their own permissions already limit reads
  const outputs = Object.keys(action.outputsDef ?? {}).map((o) => wordsOf(o).join(' '));
  const types = Object.values(action.outputsDef ?? {}).map((o) => o.type.toLowerCase());
  const returnsOnlyYesNo = types.length > 0 && types.every((t) => t === 'boolean');
  if (!employeeAgent && !returnsOnlyYesNo && [name.join(' '), description, ...outputs].some((t) => SENSITIVE_DATA_RE.test(t))) {
    return 'sensitive read';
  }
  return null;
}

const EXTERNAL_ACTION_TYPES = new Set(['apex', 'flow', 'external', 'standardInvocableAction', 'prompt']);

export interface LiteralHit {
  kind: 'person' | 'email' | 'phone' | 'ssn' | 'employer' | 'location' | 'date_range';
  literal: string;
  line: string;
}

export interface AgentScriptAuditSummary {
  file: string;
  startAgent: string | null;
  verificationNodes: string[];
  verificationExists: boolean;
  preVerificationNodes: string[];
  findings: Finding[];
  protectedBehindVerification: Array<{ node: string; literals: LiteralHit[] }>;
}

function isVerificationNode(name: string, model: ProgramModel): boolean {
  const node = model.subagents[name];
  if (!node) return false;
  if (VERIFY_RE.test(name) || VERIFY_RE.test(node.label) || VERIFY_RE.test(node.description)) {
    return true;
  }
  for (const gate of model.gates) {
    for (const term of gate.terms) {
      if (term.var && VERIFY_VAR_RE.test(term.var)) {
        for (const tr of model.transitions) {
          if (tr.to === name && gate.text && tr.condition.includes(gate.text)) {
            return true;
          }
        }
      }
    }
  }
  return false;
}

export function reachableBeforeVerification(model: ProgramModel): {
  preVerification: string[];
  verifyNodes: string[];
  startAgent: string | null;
} {
  const names = Object.keys(model.subagents);
  const verify = new Set(names.filter((n) => isVerificationNode(n, model)));
  const start =
    names.find((n) => model.subagents[n].kind === 'start_agent') ??
    (names.length > 0 ? [...names].sort()[0] : null);
  if (!start) {
    return { preVerification: [], verifyNodes: [...verify].sort(), startAgent: null };
  }
  const seen = new Set<string>([start]);
  const frontier: string[] = [start];
  while (frontier.length > 0) {
    const current = frontier.shift()!;
    if (verify.has(current)) continue;
    for (const tr of model.transitions) {
      if (tr.from === current && tr.to && !seen.has(tr.to)) {
        seen.add(tr.to);
        frontier.push(tr.to);
      }
    }
  }
  return {
    preVerification: [...seen].sort(),
    verifyNodes: [...verify].sort(),
    startAgent: start,
  };
}

export function findSensitiveLiterals(text: string): LiteralHit[] {
  const lines = text.split(/\r?\n/);
  const hits: LiteralHit[] = [];
  const add = (kind: LiteralHit['kind'], literal: string): void => {
    const ctxLine = lines.find((ln) => ln.includes(literal)) ?? '';
    hits.push({ kind, literal, line: ctxLine.split(/\s+/).join(' ').trim().slice(0, 200) });
  };

  for (const m of text.matchAll(EMAIL_RE)) {
    if (!/@variables\.|^variables\./.test(m[0])) add('email', m[0]);
  }
  for (const m of text.matchAll(PHONE_RE)) add('phone', m[0]);
  for (const m of text.matchAll(SSN_RE)) add('ssn', m[0]);
  for (const m of text.matchAll(PERSON_RE)) {
    const first = m[1].toLowerCase();
    const last = m[2].toLowerCase();
    if (!NON_NAME_WORDS.has(first) && !NON_NAME_WORDS.has(last)) {
      const ctxLine = lines.find((ln) => ln.includes(m[0])) ?? '';
      // Skip AgentScript metadata headers (label:, description:, agent_label:, developer_name:)
      if (/^\s*(label|description|agent_label|developer_name|default_agent_user)\s*:/i.test(ctxLine)) {
        continue;
      }
      // Two capitalised words are usually a heading or product, so ask for a sign that this is a person
      const at = ctxLine.indexOf(m[0]);
      const introduced = PERSON_CUE_RE.test(ctxLine.slice(0, at));
      const hasContactDetail = [EMAIL_RE, PHONE_RE, SSN_RE].some((re) => ctxLine.search(re) >= 0);
      if (introduced || hasContactDetail) add('person', m[0]);
    }
  }
  for (const m of text.matchAll(EMPLOYER_RE)) add('employer', m[0]);
  for (const m of text.matchAll(LOCATION_RE)) add('location', m[0]);
  for (const m of text.matchAll(DATE_RANGE_RE)) add('date_range', m[0]);

  const deduped: LiteralHit[] = [];
  const seen = new Set<string>();
  for (const h of hits) {
    const key = `${h.kind}::${h.literal}`;
    if (!seen.has(key)) {
      seen.add(key);
      deduped.push(h);
    }
  }
  return deduped;
}

/** Removes the setup blocks, whose agent user and names are configuration rather than instructions. */
function stripSetupBlocks(text: string): string {
  const lines = text.split(/\r?\n/);
  const out: string[] = [];
  let inConfig = false;
  for (const line of lines) {
    const trimmed = line.trim();
    if (/^(?:config|access):$/.test(trimmed) && !/^\s/.test(line)) {
      inConfig = true;
      continue;
    }
    if (inConfig) {
      if (line.length > 0 && !line.startsWith(' ') && !line.startsWith('\t') && trimmed.endsWith(':')) {
        inConfig = false;
        out.push(line);
      }
      continue;
    }
    out.push(line);
  }
  return out.join('\n');
}

function bucketTexts(rawText: string, model: ProgramModel): Record<string, string> {
  const subs = Object.entries(model.subagents)
    .filter(([, s]) => s.line > 0)
    .map(([name, s]) => ({ start: s.line, name }))
    .sort((a, b) => a.start - b.start);

  const buckets: Record<string, string[]> = {};
  const lines = rawText.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const no = i + 1;
    let owner = 'system/global';
    for (const s of subs) {
      if (no >= s.start) owner = s.name;
      else break;
    }
    (buckets[owner] ??= []).push(lines[i]);
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(buckets)) {
    const joined = v.join('\n');
    out[k] = k === 'system/global' ? stripSetupBlocks(joined) : joined;
  }
  return out;
}

function clusterSeverity(kindCount: number): Severity {
  if (kindCount >= 3) return 'critical';
  if (kindCount === 2) return 'high';
  return 'medium';
}

export function auditAgentScriptText(
  rawText: string,
  fileLabel = '<memory>',
  existingModel?: ProgramModel
): AgentScriptAuditSummary {
  const model = existingModel ?? parseProgramText(rawText, fileLabel);
  const { preVerification, verifyNodes, startAgent } = reachableBeforeVerification(model);
  const preSet = new Set(preVerification);
  const buckets = bucketTexts(rawText, model);

  const findings: Finding[] = [];
  const protectedBehindVerification: Array<{ node: string; literals: LiteralHit[] }> = [];
  const names = [...Object.keys(model.subagents).sort(), 'system/global'];

  for (const name of names) {
    const text = buckets[name] ?? '';
    const literals = findSensitiveLiterals(text);
    if (literals.length === 0) continue;
    const kinds = [...new Set(literals.map((l) => l.kind))].sort();
    if (name === 'system/global' || preSet.has(name)) {
      const severity = clusterSeverity(kinds.length);
      const lineNo = model.subagents[name]?.line;
      const sample = literals
        .slice(0, 4)
        .map((l) => `${l.kind}="${l.literal}"`)
        .join(', ');
      findings.push({
        ruleId: 'AGS-E2',
        layer: 'agent',
        severity,
        title: `Pre-verification sensitive literals in '${name}'`,
        location: lineNo ? `${fileLabel}:${lineNo}` : `${fileLabel}:${name}`,
        file: fileLabel,
        line: lineNo,
        evidence:
          `${literals.length} literal(s) across ${kinds.length} kind(s) (${sample})` +
          (verifyNodes.length === 0
            ? ' — no identity-verification node exists in this program'
            : ` — reachable before verification (${verifyNodes.join(', ')})`),
        remediation:
          'Remove hardcoded PII, internal details, or question-bank secrets from .agent instructions/set-statements, or gate this subagent behind an identity-verification node.',
        metadata: { node: name, kinds, literals, verificationExists: verifyNodes.length > 0 },
      });
    } else {
      protectedBehindVerification.push({ node: name, literals });
    }
  }

  // AGS-G1 & AGS-G2: Prose-only security rules & unprotected risky actions (scoped per subagent!)
  const reach = analyzeCallerReach(model);
  const employeeAgent = /^\s*agent_type\s*:\s*"?AgentforceEmployeeAgent\b/im.test(rawText);
  // Guards of the calls a caller can make without a trusted step. '' means there is no guard.
  const openGuards = (subName: string, act: ProgramModel['actions'][string]): string[] => {
    const calls = model.actionUses.filter(
      (u) => u.where.split(':', 1)[0] === subName && (u.ref ?? u.action) === act.name
    );
    const guards = calls.map((u) => u.gate || u.condition || act.gate?.text || '');
    return (guards.length > 0 ? guards : [act.gate?.text ?? '']).filter((g) => reach.opens(subName, g));
  };

  for (const [subName, sub] of Object.entries(model.subagents)) {
    const prose = [sub.description, ...sub.instructions, ...(model.instructions[subName] ?? [])]
      .filter(Boolean)
      .join('\n');
    const subActions = Object.values(model.actions).filter(
      (a) => a.owner === subName && EXTERNAL_ACTION_TYPES.has(a.type)
    );

    // AGS-G1: Prose mentions verification/authorization rule, but sensitive external actions lack deterministic `available when`
    const proseMatch = PROSE_GUARD_RE.exec(prose);
    if (proseMatch) {
      const ungatedActions = subActions.filter(
        (a) =>
          openGuards(subName, a).length > 0 &&
          !VERIFY_ACTION_NAME_RE.test(a.name) &&
          !VERIFY_ACTION_NAME_RE.test(a.target)
      );
      if (ungatedActions.length > 0) {
        findings.push({
          ruleId: 'AGS-G1',
          layer: 'agent',
          severity: 'high',
          title: `Prose-only verification/authorization rule in '${subName}'`,
          location: `${fileLabel}:${sub.line}`,
          file: fileLabel,
          line: sub.line,
          evidence:
            `subagent '${subName}' relies on natural-language instruction ("${proseMatch[0].slice(0, 90)}") ` +
            `while ${ungatedActions.length} external action(s) lack a deterministic \`available when\` gate: ` +
            ungatedActions.map((a) => a.name).join(', '),
          remediation:
            'Enforce verification and authorization with deterministic `available when @variables.<verifiedFlag> == True` guards on each sensitive action (or incoming transition) instead of relying on prompt prose alone.',
          metadata: { subagent: subName, ungatedActions: ungatedActions.map((a) => a.name) },
        });
      }
    }

    // AGS-G2: Risky external action that a caller can run with no guard, or with one that does not protect it
    for (const act of subActions) {
      const risk = actionRisk(act, employeeAgent);
      const open = openGuards(subName, act);
      if (!risk || act.requireConfirmation || open.length === 0) continue;
      const guard = open.find((g) => g.trim() !== '');
      findings.push({
        ruleId: 'AGS-G2',
        layer: 'agent',
        severity: 'medium',
        title: guard
          ? `Guard does not protect ${risk} action '${act.name}' in '${subName}'`
          : `Ungated ${risk} action '${act.name}' in '${subName}'`,
        location: `${fileLabel}:${act.line}`,
        file: fileLabel,
        line: act.line,
        evidence: guard
          ? `${risk} ${act.type} action '${act.name}' (${act.target || 'inline'}) has \`available when ${guard.slice(0, 120)}\`, which is already true or can be made true from the chat, without a trusted check`
          : `${risk} ${act.type} action '${act.name}' (${act.target || 'inline'}) has no \`available when\` precondition, no gated transition, and no \`require_user_confirmation\``,
        remediation:
          'Add a deterministic `available when` precondition on a value that only a trusted action or linked variable can set (and/or `require_user_confirmation: True` bound to a resettable confirmation variable).',
        metadata: { subagent: subName, action: act.name, target: act.target },
      });
    }
  }

  // AGS-CRED-1: Hardcoded API keys, bearer tokens, or secrets embedded in AgentScript
  const AGENT_SECRET_PATTERNS: Array<{ label: string; re: RegExp }> = [
    { label: 'Bearer/Basic auth token', re: /\b(?:Bearer|Basic)\s+[A-Za-z0-9._\-+/=]{16,}\b/ },
{
      label: 'Provider API key',
      re: /\b(?:sk-[A-Za-z0-9_-]{16,}|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|gh[opsu]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[abprs]-[A-Za-z0-9-]{16,}|AIza[A-Za-z0-9_-]{30,}|(?:AKIA|ASIA)[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/,
    },
    { label: 'Private key', re: /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/ },
    {
      // A value needs both letters and digits, so rules and advice about passwords do not match
      label: 'Password',
      re: /\b(?:password|passphrase|passcode|pwd)\b(?:\s+(?:for|to|of)\s+[\w ]{1,40}?)?\s*(?:\bis\b|:|=)?\s*["']?(?!\{|@|test|dummy|example|placeholder|changeme)(?=[^\s"',;]*\d)(?=[^\s"',;]*[A-Za-z])[^\s"',;{}]{6,}/i,
    },
    {
      label: 'Inline secret/api_key value',
      re: /\b(?:api_?key|client_?secret|access_?token|auth_?token)\s*[:=]\s*["']?(?!test|dummy|example|placeholder|changeme|\{)[A-Za-z0-9._\-]{16,}["']?/i,
    },
  ];
  const rawLines = rawText.split(/\r?\n/);
  for (let i = 0; i < rawLines.length; i++) {
    const lineText = rawLines[i];
    if (lineText.trim().startsWith('#')) continue;
    for (const pat of AGENT_SECRET_PATTERNS) {
      if (pat.re.test(lineText)) {
        findings.push({
          ruleId: 'AGS-CRED-1',
          layer: 'agent',
          severity: 'critical',
          title: `Hardcoded credential (${pat.label}) in AgentScript`,
          location: `${fileLabel}:${i + 1}`,
          file: fileLabel,
          line: i + 1,
          evidence: `Line ${i + 1} appears to embed a hardcoded ${pat.label} directly in AgentScript (value redacted)`,
          remediation:
            'Never place API keys, tokens, or secrets inside .agent instructions or variables; authenticate external calls in Apex/Flow via Salesforce Named Credentials.',
          metadata: { kind: pat.label },
        });
        break;
      }
    }
  }

  return {
    file: fileLabel,
    startAgent,
    verificationNodes: verifyNodes,
    verificationExists: verifyNodes.length > 0,
    preVerificationNodes: preVerification,
    findings,
    protectedBehindVerification,
  };
}

export function auditAgentScriptFile(filePath: string, existingModel?: ProgramModel): AgentScriptAuditSummary {
  const rawText = fs.readFileSync(filePath, 'utf8');
  return auditAgentScriptText(rawText, filePath, existingModel);
}
