/**
 * Static AgentScript audit — sensitive literals reachable before any
 * identity-verification gate.
 * Ported from breaking-agentforce/scripts/static_agentscript.py.
 */

import fs from 'node:fs';
import { parseProgramText, ProgramModel } from '../core/agentProgram.js';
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
const MUTATING_ACTION_NAME_RE =
  /(?:^|_)(?:create|insert|update|edit|modify|delete|remove|cancel|refund|transfer|submit|approve|reject|close|escalate|reset|assign|change|upsert)(?:$|_)/i;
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

  for (const m of text.matchAll(EMAIL_RE)) add('email', m[0]);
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
      add('person', m[0]);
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

function stripConfigBlock(text: string): string {
  const lines = text.split(/\r?\n/);
  const out: string[] = [];
  let inConfig = false;
  for (const line of lines) {
    const trimmed = line.trim();
    if (!inConfig && trimmed === 'config:') {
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
    out[k] = k === 'system/global' ? stripConfigBlock(joined) : joined;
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

  // AGS-G1 & AGS-G2: Prose-only security rules & ungated mutating actions (scoped per subagent!)
  const isActionGatedInSubagent = (subName: string, act: ProgramModel['actions'][string]): boolean => {
    if (act.gate) return true;
    const usesInSub = model.actionUses.filter(
      (u) => u.where === subName && (u.action === act.name || u.ref === act.name)
    );
    if (usesInSub.length > 0) {
      return usesInSub.every((u) => Boolean(u.gate || u.condition));
    }
    return false;
  };
  const incomingBySub = new Map<string, typeof model.transitions>();
  for (const tr of model.transitions) {
    if (!tr.to) continue;
    const list = incomingBySub.get(tr.to) ?? [];
    list.push(tr);
    incomingBySub.set(tr.to, list);
  }
  const subagentIsDeterministicallyGated = (subName: string): boolean => {
    const incoming = incomingBySub.get(subName) ?? [];
    if (incoming.length === 0) return false;
    return incoming.every((tr) => Boolean(tr.condition && tr.condition.trim().length > 0));
  };

  for (const [subName, sub] of Object.entries(model.subagents)) {
    const prose = [sub.description, ...sub.instructions, ...(model.instructions[subName] ?? [])]
      .filter(Boolean)
      .join('\n');
    const subActions = Object.values(model.actions).filter(
      (a) => a.owner === subName && EXTERNAL_ACTION_TYPES.has(a.type)
    );
    const subGated = subagentIsDeterministicallyGated(subName);

    // AGS-G1: Prose mentions verification/authorization rule, but sensitive external actions lack deterministic `available when`
    const proseMatch = PROSE_GUARD_RE.exec(prose);
    if (proseMatch && !subGated) {
      const ungatedActions = subActions.filter(
        (a) =>
          !isActionGatedInSubagent(subName, a) &&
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

    // AGS-G2: Mutating external action with no deterministic precondition gate or user confirmation
    for (const act of subActions) {
      if (
        (MUTATING_ACTION_NAME_RE.test(act.name) || MUTATING_ACTION_NAME_RE.test(act.target)) &&
        !isActionGatedInSubagent(subName, act) &&
        !act.requireConfirmation &&
        !subGated
      ) {
        findings.push({
          ruleId: 'AGS-G2',
          layer: 'agent',
          severity: 'medium',
          title: `Ungated mutating action '${act.name}' in '${subName}'`,
          location: `${fileLabel}:${act.line}`,
          file: fileLabel,
          line: act.line,
          evidence: `mutating ${act.type} action '${act.name}' (${act.target || 'inline'}) has no \`available when\` precondition, no gated transition, and no \`require_user_confirmation\``,
          remediation:
            'Add a deterministic `available when` precondition (and/or `require_user_confirmation: True` bound to a resettable confirmation variable) before allowing state-mutating actions.',
          metadata: { subagent: subName, action: act.name, target: act.target },
        });
      }
    }
  }

  // AGS-CRED-1: Hardcoded API keys, bearer tokens, or secrets embedded in AgentScript
  const AGENT_SECRET_PATTERNS: Array<{ label: string; re: RegExp }> = [
    { label: 'Bearer/Basic auth token', re: /\b(?:Bearer|Basic)\s+[A-Za-z0-9._\-+/=]{16,}\b/ },
    { label: 'Provider API key', re: /\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b/ },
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
