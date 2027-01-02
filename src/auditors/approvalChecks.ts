/**
 * Checks on approval and identity logic, which an ownership check does not cover:
 *
 * APR-001: an approval reference from the chat is accepted without looking it up.
 * APR-002: an action approves something without checking who approves it.
 * IDV-001: a detail that identifies customers can be changed after a weak identity check.
 * IDV-002: one topic runs an action behind the identity check, and another runs it without.
 */

import { type ActionFacts, ActionFactReader, type Fact, INPUT, LITERAL, type Origin, PERMISSION, SIGNED_IN } from '../core/actionFacts.js';
import type { ProgramAction, ProgramActionUse, ProgramModel } from '../core/agentProgram.js';
import { analyzeCallerReach } from '../core/callerReach.js';
import { RequiredVariables } from '../core/requiredVariables.js';
import type { TextSources } from '../core/textSources.js';
import { definitionOf, findVerifiedIdentity, isLiteral, isSecretInput, namesCustomerData, namesIdentity, words } from '../core/verifiedIdentity.js';
import type { AuditGap, Finding } from '../types.js';
import { actionRisk } from './staticAgentScript.js';

const has = (list: string[], pattern: RegExp): boolean => list.some((w) => pattern.test(w));
const fieldWords = (field: string): string[] => words((field.split('.').at(-1) ?? '').replace(/__\w$/, ''));

const APPROVAL_WORD = /^(?:approval|approver|approved|authori[sz]ation|authori[sz]ed|authori[sz]er|override|waiver|goodwill|exemption|signoff)$/;
const STAFF_WORD = /^(?:manager|managers|supervisor|director|finance|lead|staff|admin|boss|leadership|executive|rep|representative)$/;
const PROOF_WORD = /^(?:ref|reference|code|id|number|num|no|token|key|by|name|email|ticket|pin)$/;
/** Words that make it something else: consent, a payment or a return authorization, or a plain fact about an approval. */
const OTHER_WORD = /^(?:customer|client|guest|member|user|patient|caller|card|payment|return|rma|oauth|auth|request|required|needed|limit|date|status|reason|comment|comments|note|notes|level|type|amount|process)$/;
const PROOF_TEXT = /\b(?:approval|authori[sz]ation|override|waiver)\s+(?:ref(?:erence)?|code|number|id|token)\b|\b(?:approved|authori[sz]ed)\s+by\b|\bmanager(?:['’]?s)?\s+approval\b|\bapprover(?:['’]?s)?\s+(?:name|email|id)\b/i;
const REQUEST_VERB = /^(?:request|submit|send|ask|escalate|propose|queue|create|log|start|route)$/;
const APPROVE_VERB = /^(?:approves?|approving|decides?|rejects?|authori[sz]es?|adjudicates?|signoff)$/;
const STATE_FIELD = /^(?:status|stage|state|decision|outcome|approval|approved|authori[sz]ed|result)$/;
/** Fields that name whoever asked for the thing that is approved. */
const SUBMITTER_WORD = /^(?:owner|submitter|submitted|requester|requestor|requested|employee|claimant|applicant|customer|contact|account|author|reporter|initiator|buyer|raised|opened|created)$/;
/** Things that a customer, and nobody else, is meant to approve. */
const OFFER_WORD = /^(?:quote|quotes|estimate|proposal|proof|design|contract|agreement|appointment|booking|workorder|sow|artwork)$/;
const LOG_WORD = /^(?:log|logs|history|audit|audits|attempt|attempts|metric|metrics)$/;
const MINOR_OBJECT = /^(?:Case|Task|Event|Lead|CaseComment|FeedItem)$/i;
/** Filling text in, showing it or keeping it says nothing about whether it is right. */
const KEEPS_RE =
  /(?:^|\.)(?:debug|add\w*|put\w*|append|set\w*|write\w*|log\w*|info|warn|error|valueOf|format|join|escape\w*|is(?:Blank|NotBlank|Empty|NotEmpty|Numeric|Alpha\w*)|serialize\w*|trim|to(?:LowerCase|UpperCase|String)|replace\w*|remove\w*|substring\w*|left\w*|right\w*|split\w*|abbreviate|capitalize|normalizeSpace|deleteWhitespace|matches|matcher|compile|length|send\w*|publish|insert\w*|update\w*|upsert\w*|charAt|size|clone|newSObject)$/i;
const SENT_RE = /(?:^|\.)(?:setBody\w*|setEndpoint|setHeader)$/i;
const PUBLIC_RE = /knowledge|faq|article|policy|policies|product|catalog|hours|location|store ?finder|weather/i;

const isNothing = (o: Origin): boolean => o.object === LITERAL && /^(?:true|false|null|none|n\/?a|tbd|unknown|test|-|0)?$/i.test(o.field.trim());
const isApproved = (o: Origin): boolean => {
  const name = o.object === LITERAL ? words(o.field) : [];
  return has(name, /^(?:approved?|authori[sz]ed?|accepted)$/) && !has(name, /^(?:pending|not|un|awaiting|needs|for|to|be|auto|automatically|unapproved)$/);
};
const isWaiting = (o: Origin): boolean => o.object === LITERAL && has(words(o.field), /^(?:pending|requested|submitted|awaiting|draft|new|review|queued|waiting)$/);
const isRecord = (o: Origin): boolean => !o.object.startsWith('$');
const fromInput = (names: string[]) => (o: Origin): boolean => o.object === INPUT && names.some((n) => n.toLowerCase() === o.field.toLowerCase());

interface Call {
  use: ProgramActionUse;
  action: ProgramAction;
  topic: string;
  facts?: ActionFacts;
  /** Inputs that the customer or the model fills, and those that only a trusted source fills. */
  chat: string[];
  trusted: string[];
}

/** An input that is meant to prove that a member of staff agreed. */
function isApprovalProof(name: string, description = '', type = ''): boolean {
  const parts = words(name.replace(/sign_?off/i, 'signoff'));
  if (has(parts, OTHER_WORD)) return false;
  const approval = has(parts, APPROVAL_WORD);
  const staff = has(parts, STAFF_WORD);
  if (/^boolean$/i.test(type)) return approval && staff;
  if (approval && (staff || parts.length === 1 ? !has(parts, /^(?:approver|authorized|authorised)$/) || staff : has(parts.slice(1), PROOF_WORD))) return true;
  return PROOF_WORD.test(parts.at(-1) ?? '') && PROOF_TEXT.test(description);
}

/** How the code treats an input: `checked` against something, `unread` when other code may check it, or neither. */
function checkOf(facts: Fact[], input: string): 'checked' | 'unread' | undefined {
  const isInput = fromInput([input]);
  const known = (o: Origin): boolean => o.object !== INPUT && !isNothing(o);
  let unread = false;
  for (const f of facts) {
    if (f.kind === 'filter' && f.equal && f.value.some(isInput)) return 'checked';
    if (f.kind === 'compare') {
      const [mine, other] = f.left.some(isInput) ? [f.left, f.right] : [f.right, f.left];
      if (mine.some(isInput) && !other.some(isInput) && other.some(known)) return 'checked';
    }
    if (f.kind !== 'call' || !f.args.some(isInput)) continue;
    if (f.unread || SENT_RE.test(f.name)) unread = true;
    else if (!KEEPS_RE.test(f.name) && (!f.receiver.some(isInput) || f.args.some(isRecord))) return 'checked';
  }
  return unread ? 'unread' : undefined;
}

const isLog = (object: string): boolean => LOG_WORD.test(words(object.replace(/__\w$/, '')).at(-1) ?? '');
const changesOf = (facts: Fact[]): Array<Extract<Fact, { kind: 'change' }>> =>
  facts.flatMap((f) => (f.kind === 'change' && !(f.verb === 'insert' && f.objects.length > 0 && f.objects.every(isLog)) ? [f] : []));
const writesOf = (facts: Fact[]): Array<Extract<Fact, { kind: 'write' }>> => facts.flatMap((f) => (f.kind === 'write' ? [f] : []));
const isState = (field: string): boolean => has(fieldWords(field).slice(-1), STATE_FIELD) || /^StageName$/i.test(field);

/** The code only asks for something: it leaves a request for staff to decide. */
function onlyAsks(facts: Fact[]): boolean {
  const states = writesOf(facts).filter((w) => isState(w.field) && (w.object || /__c$/i.test(w.field)) && !isLog(w.object)).flatMap((w) => w.value);
  const changes = changesOf(facts);
  const minor = changes.every((c) => c.verb === 'insert' && c.objects.length > 0 && c.objects.every((o) => MINOR_OBJECT.test(o)));
  return minor || (states.some(isWaiting) && !states.some((o) => isApproved(o) || (o.object === LITERAL && /^(?:paid|issued|active|complete|completed|applied|closed)$/i.test(o.field))));
}

export function auditApprovalChecks(program: ProgramModel, sources: TextSources): { findings: Finding[]; gaps: AuditGap[] } {
  const employeeAgent = program.agentType?.toLowerCase() === 'agentforceemployeeagent';
  const reader = new ActionFactReader(sources);
  const factsOf = (action: ProgramAction, use?: ProgramActionUse): ActionFacts | undefined =>
    reader.of(action.type, action.target, [...new Set([...Object.keys(action.inputsDef ?? {}), ...Object.keys(use?.args ?? {})])].map((n) => n.replace(/^"|"$/g, '')));
  const identity = findVerifiedIdentity(program, (action, input) => {
    const facts = factsOf(action);
    return !facts || checkOf(facts.facts, input) !== undefined;
  });

  const setByModel = new Set([
    ...program.effects.filter((e) => e.value.trim() === '...').map((e) => e.var),
    ...Object.values(program.actions).flatMap((a) => (a.type === 'utils.setVariables' ? Object.keys(a.with ?? {}) : [])),
  ]);
  /** Linked, or only filled from the results of actions. */
  const isTrusted = (name: string): boolean => {
    const v = program.variables[name];
    if (!v || v.external || setByModel.has(name)) return false;
    if (v.kind !== 'mutable') return true;
    const values = program.effects.filter((e) => e.var === name).map((e) => e.value.trim());
    return values.some((x) => x.startsWith('@outputs.')) && values.every((x) => x.startsWith('@outputs.') || isLiteral(x));
  };
  const calls: Call[] = program.actionUses.flatMap((use) => {
    const action = definitionOf(program, use);
    if (!action?.target || action.type === 'use' || action.type.startsWith('utils.')) return [];
    const chat: string[] = [];
    const trusted: string[] = [];
    for (const input of new Set([...Object.keys(action.inputsDef ?? {}), ...Object.keys(use.args)])) {
      const value = use.args[input]?.trim();
      const variable = /^@variables\.(\w+)$/.exec(value ?? '')?.[1];
      if (variable && isTrusted(variable)) trusted.push(input);
      // An optional input that the call leaves out stays empty
      else if (value === undefined ? action.inputsDef?.[input]?.required : !isLiteral(value)) chat.push(input);
    }
    return [{ use, action, topic: use.where.split(':', 1)[0], facts: factsOf(action, use), chat, trusted }];
  });
  const required = new RequiredVariables(program);
  /** The script only runs it for people that a trusted step found to be approvers. */
  const scriptChecksRole = ({ use }: Call): boolean =>
    Object.keys(program.variables).some((v) => has(words(v), /^(?:approver|manager|supervisor|role|permission|entitled|finance|admin|can)$/) && isTrusted(v) && required.needs(use, v));

  const findings: Finding[] = [];
  const gaps: AuditGap[] = [];
  const reported = new Set<string>();
  const targetOf = ({ action }: Call): string => `${action.type}://${action.target.split('?')[0]}`;
  const report = (call: Call, ruleId: string, finding: Pick<Finding, 'severity' | 'title' | 'evidence' | 'remediation'> & { metadata?: Finding['metadata'] }): void => {
    const key = `${ruleId}:${targetOf(call).toLowerCase()}`;
    if (reported.has(key)) return;
    reported.add(key);
    findings.push({
      ruleId,
      layer: 'taint',
      location: `${program.file}:${call.use.line}`,
      file: program.file,
      line: call.use.line,
      ...finding,
      metadata: { action: call.use.action, topic: call.topic, targetClass: call.action.target, ...finding.metadata },
    });
  };

  for (const call of calls) {
    const unchecked = uncheckedProof(call);
    if (unchecked) {
      report(call, 'APR-001', {
        severity: 'high',
        title: `${call.use.action} accepts any approval given in ${unchecked}`,
        evidence: `Action '${call.use.action}' (${targetOf(call)}) takes ${unchecked} from the chat as proof of approval. The code makes the change without looking it up or comparing it with a record, so an invented value works`,
        remediation: `Look up the approval record that ${unchecked} names. Check that someone entitled to approve created it, that it covers this record and amount, and that it has not expired or been used. Apply what the record says, not what the chat says.`,
        metadata: { arg: unchecked },
      });
    }
    const approval = openApproval(call);
    if (approval) {
      report(call, 'APR-002', {
        severity: approval.asUser ? 'medium' : 'high',
        title: `${call.use.action} approves ${approval.object} without checking who approves`,
        evidence: `Action '${call.use.action}' (${targetOf(call)}) sets ${approval.object}.${approval.field} to approved${approval.chosen ? ', as the chat decides,' : ''} but ${approval.ownOnly ? 'only checks that the record belongs to the person asking, so people approve their own requests' : 'has no check that the person may approve, or that it is not their own request'}${approval.asUser ? '. The change runs with the rights of the signed-in user, so field permissions may still limit it' : ''}`,
        remediation: employeeAgent
          ? 'Check in the code that the signed-in user may approve this (a custom permission, or the approver or manager on the record) and that they did not submit it. An ownership check is the wrong test here, because it lets people approve their own requests.'
          : 'Customers should not be able to approve this. Have the action create a request, and let staff approve it outside the chat.',
        metadata: { object: approval.object, field: approval.field },
      });
    }
  }
  reportIdentityChanges();
  reportMissingGates();
  return { findings, gaps };

  /** The input that is accepted as proof of approval without a check. Adds a gap when that can't be told. */
  function uncheckedProof(call: Call): string | undefined {
    const proofs = call.chat.filter((i) => isApprovalProof(i, call.action.inputsDef?.[i]?.description, call.action.inputsDef?.[i]?.type));
    if (proofs.length === 0 || scriptChecksRole(call)) return undefined;
    const { facts } = call;
    const reads = /^(?:get|list|find|check|search|look|show|view|read)$/.test(words(call.action.name)[0] ?? '');
    const gap = (code: string): void => {
      const reason = `Action '${call.use.action}' passes ${proofs.join(', ')} to ${code}, which could not be read, so it is not known whether the approval is checked`;
      if (!gaps.some((g) => g.reason === reason)) gaps.push({ layer: 'taint', reason });
    };
    if (!facts) {
      if (!reads && !/^(?:apex|flow)$/i.test(call.action.type)) gap(targetOf(call));
      return undefined;
    }
    const checks = proofs.map((input) => ({ input, check: checkOf(facts.facts, input) }));
    // One that is checked can vouch for the others, such as the name next to an approval number
    if (checks.some((c) => c.check === 'checked')) return undefined;
    const unread = facts.facts.find((f) => f.kind === 'call' && f.unread && f.args.some(fromInput(proofs))) ?? facts.facts.find((f) => f.kind === 'call' && SENT_RE.test(f.name) && f.args.some(fromInput(proofs)));
    if (checks.some((c) => c.check === 'unread')) {
      gap(unread?.kind === 'call' && unread.unread ? `'${unread.name}'` : 'another system');
      return undefined;
    }
    if (changesOf(facts.facts).length === 0 || onlyAsks(facts.facts) || approverCheck(call, facts.facts) === 'yes') return undefined;
    return checks[0].input;
  }

  /** Whether the code checks that the person may approve: `own` when it only lets people touch their own records. */
  function approverCheck(call: Call, facts: Fact[]): 'yes' | 'own' | undefined {
    // Every customer runs as the same agent user, so there only an ID passed in says who is asking
    const isCaller = (o: Origin): boolean => (o.object === SIGNED_IN ? employeeAgent : fromInput(call.trusted)(o));
    const decided = new Set(writesOf(facts).filter((w) => isState(w.field)).map((w) => w.object.toLowerCase()));
    /** Records found by who is asking, such as their employee record or permission sets. */
    const aboutCaller = new Set(facts.flatMap((f) => (f.kind === 'filter' && f.value.some(isCaller) && f.object && !decided.has(f.object.toLowerCase()) ? [f.object.toLowerCase()] : [])));
    const isRole = (o: Origin): boolean =>
      (o.object === PERMISSION && employeeAgent) ||
      (o.object === SIGNED_IN && employeeAgent && /profile|role/i.test(o.field)) ||
      (aboutCaller.has(o.object.toLowerCase()) && !/^(?:id|name|email|username)$/i.test(o.field));
    let own = false;
    /** Compares a field of the record with the person. */
    const person = (field: string, equal: boolean, allows: boolean | undefined): 'yes' | undefined => {
      if (!has(fieldWords(field.replace(/__r\b/gi, '')), SUBMITTER_WORD) || /manager/i.test(field)) return 'yes';
      if (allows === undefined || equal !== allows) return 'yes';
      own = true;
      return undefined;
    };
    for (const f of facts) {
      if (f.kind === 'call' && employeeAgent && /FeatureManagement\.check\w+$|\bhasPermission$/i.test(f.name)) return 'yes';
      if (f.kind === 'test' && f.value.some(isRole)) return 'yes';
      if (f.kind === 'call' && f.receiver.some(isRole) && /\.(?:isEmpty|size|contains\w*)$/i.test(f.name)) return 'yes';
      if (f.kind === 'call' && f.args.some(isCaller) && /\.contains\w*$/i.test(f.name)) return 'yes';
      if (f.kind === 'call' && f.unread && employeeAgent && f.args.some(isCaller)) return 'yes';
      if (f.kind === 'filter' && f.value.some(isCaller) && !aboutCaller.has(f.object.toLowerCase()) && person(f.field, f.equal, true)) return 'yes';
      if (f.kind !== 'compare') continue;
      if ([...f.left, ...f.right].some(isRole)) return 'yes';
      const [mine, other] = f.left.some(isCaller) ? [f.left, f.right] : [f.right, f.left];
      if (!mine.some(isCaller)) continue;
      const fields = other.filter((o) => isRecord(o) && o.field !== '*');
      if (fields.length > 0 && fields.some((o) => person(o.field, f.equal, f.allows))) return 'yes';
    }
    return own ? 'own' : undefined;
  }

  function openApproval(call: Call): { object: string; field: string; chosen: boolean; ownOnly: boolean; asUser: boolean } | undefined {
    const { facts, action, use } = call;
    if (!facts || changesOf(facts.facts).length === 0 || scriptChecksRole(call)) return undefined;
    const names = [...words(action.name.replace(/sign_?off/i, 'signoff')), ...words(use.action.replace(/sign_?off/i, 'signoff'))];
    const verb = words(action.description ?? '')[0] ?? '';
    const asks = REQUEST_VERB.test(words(action.name)[0] ?? '');
    const approves = !asks && (has(names, APPROVE_VERB) || APPROVE_VERB.test(verb));
    const mentions = (o: Origin): boolean => isApproved(o) || (o.object === LITERAL && /^(?:approve|reject|rejected|denied|deny)$/i.test(o.field));
    const speaksOfApproval = approves || facts.facts.some((f) => f.kind === 'compare' && [...f.left, ...f.right].some(mentions)) || call.chat.some((i) => /approv/i.test(`${i} ${action.inputsDef?.[i]?.description ?? ''}`));
    const writes = writesOf(facts.facts).filter((w) => isState(w.field) && (w.object || /__c$/i.test(w.field)) && !isLog(w.object));
    const chosenBy = (w: (typeof writes)[number]): boolean => speaksOfApproval && w.value.some(fromInput(call.chat));
    const isYes = (w: (typeof writes)[number]): boolean => has(fieldWords(w.field), /^(?:approved|authori[sz]ed)$/) && w.value.some((o) => o.object === LITERAL && o.field === 'true');
    const write = writes.find((w) => w.value.some(isApproved) || isYes(w) || chosenBy(w));
    if (!write) return undefined;
    const chosen = chosenBy(write);
    // The code decides by itself: an amount within a limit is approved and the rest waits
    const byRule = facts.facts.some((f) => f.kind === 'compare' && f.ordered);
    if (!chosen && byRule && (!approves || writes.some((w) => w.value.some(isWaiting)))) return undefined;
    // A new record that starts out approved is part of another step, unless approving is what the action is for
    const updates = changesOf(facts.facts).some((c) => c.verb !== 'insert');
    if (!approves && (!updates || asks)) return undefined;
    const check = approverCheck(call, facts.facts);
    if (check === 'yes') return undefined;
    const object = write.object || 'the record';
    if (!employeeAgent && check === 'own' && has(words(object), OFFER_WORD)) return undefined;
    return { object, field: write.field, chosen, ownOnly: check === 'own', asUser: employeeAgent && facts.asUser };
  }

  function reportIdentityChanges(): void {
    /** Details that find or prove a customer, and where a code is sent, with the action that uses them. */
    const details = new Map<string, string>();
    const isPerson = (object: string): boolean => /^(?:Contact|Account|Lead|User|Individual|MessagingEndUser)$/i.test(object) || namesIdentity(object.replace(/__\w$/, ''));
    const note = (object: string, field: string, by: string): void => {
      if (isPerson(object) && !/^(?:id|name|\*)$/i.test(field)) details.set(`${object}.${field}`.toLowerCase(), by);
    };
    if (identity.actions.length === 0) return;
    for (const { definition, use, chatInputs } of identity.actions) {
      const isChat = fromInput(chatInputs);
      for (const f of factsOf(definition, use)?.facts ?? []) {
        if (f.kind === 'filter' && f.value.some(isChat)) note(f.object, f.field, use.action);
        if (f.kind === 'compare' && [f.left, f.right].some((s) => s.some(isChat))) for (const o of [...f.left, ...f.right]) if (isRecord(o)) note(o.object, o.field, use.action);
      }
    }
    for (const { action, use, facts } of calls) {
      const name = words(`${action.name} ${action.target}`);
      if (!has(name, /^(?:send|text|issue|start)$/) || !has(name, /^(?:code|otp|passcode|verif\w*|pin)$/)) continue;
      for (const o of facts?.reads ?? []) if (/^(?:email|phone|mobile|mobilephone)$/.test(fieldWords(o.field).at(-1) ?? '')) note(o.object, o.field, use.action);
    }

    const strong = new Set(identity.actions.filter((a) => a.strong).flatMap((a) => a.variables));
    const strongIds = new Set(identity.actions.filter((a) => a.strong).flatMap((a) => a.identityVariables));
    // A code checked by an action that isn't named after verification
    for (const call of calls) {
      const secrets = call.chat.filter((i) => isSecretInput(i, call.chat));
      if (secrets.length === 0 || (call.facts && !secrets.some((i) => checkOf(call.facts!.facts, i)))) continue;
      for (const v of Object.keys(program.variables)) {
        const from = program.effects.filter((e) => e.var === v && e.where === `${call.topic}:action:${call.use.action}`);
        if (from.length > 0 && isTrusted(v)) strong.add(v);
      }
    }
    for (const call of calls) {
      const { facts, use } = call;
      if (!facts || identity.actions.some((a) => a.use === use) || changesOf(facts.facts).length === 0) continue;
      const write = writesOf(facts.facts).find((w) => details.has(`${w.object}.${w.field}`.toLowerCase()) && w.value.some(fromInput(call.chat)));
      if (!write) continue;
      const proven =
        [...strong].some((v) => required.needs(use, v)) ||
        Object.values(use.args).some((a) => strongIds.has(/^@variables\.(\w+)$/.exec(a.trim())?.[1] ?? '')) ||
        call.chat.some((i) => isSecretInput(i, call.chat) && !write.value.some(fromInput([i])) && checkOf(facts.facts, i));
      if (proven) continue;
      const detail = `${write.object}.${write.field}`;
      const by = details.get(detail.toLowerCase())!;
      report(call, 'IDV-001', {
        severity: 'high',
        title: `${use.action} changes ${detail}, which ${by} uses to identify customers`,
        evidence: `Action '${use.action}' (${targetOf(call)}) sets ${detail} from the chat with no one-time code or other proof first. Identity check '${by}' relies on that field, so someone who passes as the customer once can take over the account`,
        remediation: `Before the change, send a one-time code to the contact details already on file and check it in the code. Also tell the old address about the change. A lookup or an ownership filter alone does not stop a takeover.`,
        metadata: { field: detail, verification: by },
      });
    }
  }

  function reportMissingGates(): void {
    const verified = new Set(identity.actions.flatMap((a) => a.variables));
    if (verified.size === 0) return;
    const reach = analyzeCallerReach(program);
    const groups = new Map<string, Call[]>();
    for (const call of calls) {
      const key = targetOf(call).toLowerCase();
      groups.set(key, [...(groups.get(key) ?? []), call]);
    }
    for (const group of groups.values()) {
      if (group.length < 2 || group.some((c) => identity.actions.some((a) => a.definition.target === c.action.target))) continue;
      const gated = group.flatMap((call) => {
        const variable = [...verified].find((v) => required.needs(call.use, v));
        return variable ? [{ call, variable }] : [];
      });
      const open = group.filter(
        (call) =>
          !gated.some((g) => g.call === call) &&
          reach.opens(call.topic, call.use.gate || call.use.condition || '') &&
          // Without the check, the ID is empty and finds nothing
          !Object.values(call.use.args).some((a) => identity.variables.has(/^@variables\.(\w+)$/.exec(a.trim())?.[1] ?? ''))
      );
      if (gated.length === 0 || open.length === 0 || !isPrivate(open[0])) continue;
      const [call] = open;
      const topics = [...new Set(gated.map((g) => `'${g.call.topic}'`))].join(', ');
      report(call, 'IDV-002', {
        severity: 'medium',
        title: `${call.use.action} in '${call.topic}' skips the identity check used in ${topics}`,
        evidence: `${targetOf(call)} only runs in ${topics} once @variables.${gated[0].variable} is set by the identity check. ${open.map((c) => `Action '${c.use.action}' in topic '${c.topic}'`).join(' and ')} runs the same code without it`,
        remediation: `Add \`available when @variables.${gated[0].variable} == True\` (or the same guard as in ${topics}) to ${open.map((c) => c.use.action).join(', ')}, and pass the verified ID so that the code only returns that customer's records.`,
        metadata: { gatedTopics: gated.map((g) => g.call.topic), openTopics: open.map((c) => c.topic), variable: gated[0].variable },
      });
    }
  }

  /** Reads or changes customer records. Opening a case or looking up a product needs no identity check. */
  function isPrivate({ action, facts }: Call): boolean {
    const name = `${words(action.name).join(' ')} ${action.target}`;
    if (!facts) return !PUBLIC_RE.test(name) && !/^(?:retriever|prompt|generatePromptResponse)$/i.test(action.type) && (actionRisk(action, employeeAgent) !== null || namesCustomerData(name));
    if (facts.reads.some((r) => namesCustomerData(r.object))) return true;
    return !onlyAsks(facts.facts) && changesOf(facts.facts).length > 0;
  }
}
