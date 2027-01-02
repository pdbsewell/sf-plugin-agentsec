/**
 * Checks on approval and identity logic, which an ownership check does not cover:
 *
 * APR-001: an approval reference from the chat is accepted without looking it up.
 * APR-002: an action approves something without checking who approves it.
 * IDV-001: a detail that identifies customers can be changed after a weak identity check.
 * IDV-002: one topic runs an action behind the identity check, and another runs it without.
 */

import { type ActionFacts, ActionFactReader, CALL, type Fact, INPUT, LABEL, LITERAL, type Origin, PART, PERMISSION, SIGNED_IN } from '../core/actionFacts.js';
import type { ProgramAction, ProgramActionUse, ProgramModel } from '../core/agentProgram.js';
import { analyzeCallerReach } from '../core/callerReach.js';
import { RequiredVariables } from '../core/requiredVariables.js';
import type { TextSources } from '../core/textSources.js';
import { definitionOf, findVerifiedIdentity, isLiteral, isSecretInput, namesCustomerData, namesIdentity, words } from '../core/verifiedIdentity.js';
import type { AuditGap, Finding } from '../types.js';
import { actionRisk } from './staticAgentScript.js';

const has = (list: string[], pattern: RegExp): boolean => list.some((w) => pattern.test(w));
const fieldWords = (field: string): string[] => words((field.split('.').at(-1) ?? '').replace(/__\w$/, ''));

/** Words for an approval by staff. The weak ones also name papers that people hold, such as a tax exemption. */
const APPROVAL_WORD = /^(?:approval|approver|approved|override|goodwill|signoff)$/;
const WEAK_WORD = /^(?:authori[sz]ation|authori[sz]ed|authori[sz]er|waiver|exemption)$/;
const STAFF_WORD = /^(?:manager|managers|supervisor|director|finance|lead|staff|admin|boss|leadership|executive|rep|representative)$/;
const SENIOR_WORD = /^(?:manager|managers|supervisor|director|admin|boss|leadership|executive)$/;
const PROOF_WORD = /^(?:ref|reference|code|id|number|num|no|token|key|by|name|email|ticket|pin|passcode|password)$/;
const SECRET_WORD = /^(?:code|pin|passcode|password|token|key)$/;
/** Words before an approval that make it somebody else's, or something still to come. */
const OTHERS_WORD = /^(?:customer|client|guest|member|user|patient|caller|delegate|delegated|backup|next|new|proposed|default)$/;
/** Words that turn an authorization, waiver or exemption into a paper or a payment. */
const PAPER_WORD = /^(?:customer|client|guest|member|user|patient|caller|card|payment|return|rma|oauth|auth|bank|debit|prior|pre|medical|insurance|tax|vat|sales|request|required|needed|type|amount|date|status|reason|process)$/;
/** A plain fact about an approval, when it comes last. */
const FACT_WORD = /^(?:limit|date|status|reason|comment|comments|note|notes|level|type|amount|process|required|needed|requested|address|color|colour)$/;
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
/** What the person may do, in the name of a field or object, or of a method that answers it. */
const ROLE_WORD = /^(?:role|profile|department|division|title|level|grade|rank|permission|permissions|approver|approve|approval|manager|supervisor|director|admin|limit|authority|authorized|authorised|can|may|allowed|access|entitled|group|team|type)$/;
const ROLE_OBJECT = /^(?:profile|permission|group|approver|approvers|role|access|workitem|delegate|delegation|manager|authority|entitlement)$/;
const MAY_WORD = /^(?:can|may|allowed|approver|approve|permission|permitted|authorized|authorised|entitled)$/;
const isNamedRecord = (o: Origin): boolean => !o.object.startsWith('$') && o.field !== '*';
/** Filling text in, showing it or keeping it says nothing about whether it is right. */
const KEEPS_RE =
  /(?:^|\.)(?:debug|add\w*|put\w*|append|set\w*|write\w*|log\w*|info|warn|error|valueOf|format|join|escape\w*|is(?:Blank|NotBlank|Empty|NotEmpty|Numeric|Alpha\w*)|serialize\w*|trim|to(?:LowerCase|UpperCase|String)|replace\w*|remove\w*|substring\w*|left\w*|right\w*|split\w*|abbreviate|capitalize|normalizeSpace|deleteWhitespace|matches|matcher|compile|length|send\w*|publish|insert\w*|update\w*|upsert\w*|charAt|size|clone|newSObject)$/i;
const SENT_RE = /(?:^|\.)(?:setBody\w*|setEndpoint|setHeader)$/i;
const PUBLIC_RE = /knowledge|faq|article|policy|policies|product|catalog|hours|location|store ?finder|weather/i;

const isNothing = (o: Origin): boolean => o.object === LITERAL && /^(?:true|false|null|none|yes|y|no|ok|okay|approved?|n\/?a|tbd|unknown|test|-|0)?$/i.test(o.field.trim());
const isApproved = (o: Origin): boolean => {
  const name = o.object === LITERAL || o.object === LABEL ? words(/^[A-Z\d ]+$/.test(o.field) ? o.field.toLowerCase() : o.field) : [];
  return has(name, /^(?:approved?|authori[sz]ed?)$/) && !has(name, /^(?:pending|not|un|awaiting|needs|for|to|be|auto|automatically|unapproved)$/);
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
  const last = parts.at(-1) ?? '';
  const staff = has(parts, STAFF_WORD);
  const strong = parts.findIndex((w) => APPROVAL_WORD.test(w));
  const weak = has(parts, WEAK_WORD) && !has(parts, PAPER_WORD);
  if (FACT_WORD.test(last) || (strong > 0 && OTHERS_WORD.test(parts[strong - 1]))) return false;
  if (/^boolean$/i.test(type)) return (strong >= 0 || weak) && (staff || /\b(?:manager|supervisor|director|finance|staff)\b/i.test(description));
  if (strong >= 0) return staff || PROOF_WORD.test(last) || (parts.length === 1 && /^approval$/.test(last));
  if (weak) return staff || /^(?:code|by|ref|reference)$/.test(last) || (/^authori[sz]/.test(parts.at(-2) ?? '') && PROOF_WORD.test(last)) || (parts.length === 1 && /^authori[sz]ation$/.test(last));
  // `managerCode`, `discountAuthCode`, but not `accountManagerCode`
  if (SECRET_WORD.test(last) && (SENIOR_WORD.test(parts[0]) || (/^auth$/.test(parts.at(-2) ?? '') && has(parts, /^(?:discount|refund|credit|limit|price|fee)$/)))) return true;
  return !has(parts, OTHERS_WORD) && !has(parts, PAPER_WORD) && PROOF_WORD.test(last) && PROOF_TEXT.test(description);
}

const isInputPart = (names: string[]) => (o: Origin): boolean => o.object === PART && names.some((n) => n.toLowerCase() === o.field.toLowerCase());
const gating = (facts: Fact[]): Array<Extract<Fact, { kind: 'compare' | 'test' }>> => facts.flatMap((f) => ((f.kind === 'compare' || f.kind === 'test') && f.gates ? [f] : []));
const isUnreadCheck = (name: string): boolean => has(words(name.split('.').at(-1) ?? ''), /^(?:assert|check|ensure|require|enforce|verify|validate|guard|authorize|authorise)$/);

/** Whether the code looks at an input at all: `unread` when only code that can't be read may do so. */
function looksAt(facts: Fact[], input: string): 'checked' | 'unread' | undefined {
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

/**
 * Whether the change depends on the input being right: it equals something, or a record found by it exists.
 * A lookup that decides nothing, a check of its format, or one that only refuses used values doesn't count.
 */
function checkOf(facts: Fact[], input: string): 'checked' | 'unread' | undefined {
  const whole = fromInput([input]);
  const part = isInputPart([input]);
  const unreadable = new Set(facts.flatMap((f) => (f.kind === 'call' && f.unread ? [(f.name.split('.').at(-1) ?? '').toLowerCase()] : [])));
  const known = (o: Origin): boolean => ![INPUT, PART].includes(o.object) && !isNothing(o) && !(o.object === CALL && unreadable.has(o.field.toLowerCase()));
  const found = new Set(facts.flatMap((f) => (f.kind === 'filter' && f.equal && f.value.some((o) => whole(o) || part(o)) ? [f.object.toLowerCase()] : [])));
  const isFound = (o: Origin): boolean => found.has(o.object.toLowerCase()) || (found.size > 0 && o.object === CALL);
  /** Found records, when the change needs them or reads a field of them. */
  const needsFound = (side: Origin[], present: boolean): boolean => side.some((o) => isFound(o)) && (present || !side.some((o) => o.field === '*' || o.object === CALL));
  for (const f of gating(facts)) {
    // True when the change needs the sides to be equal, or the test to be true
    const needs = f.allows === undefined ? undefined : f.equal === f.allows;
    if (f.kind === 'test') {
      if (needsFound(f.value, needs !== false) || (needs !== false && f.value.some(whole) && f.value.some(known))) return 'checked';
      continue;
    }
    const isEmpty = (side: Origin[]): boolean => side.length > 0 && side.every((o) => o.object === LITERAL && /^(?:null|0|)$/i.test(o.field));
    if (isEmpty(f.left) || isEmpty(f.right)) {
      const side = isEmpty(f.left) ? f.right : f.left;
      if (needsFound(side, needs !== true) || (needs !== true && side.some(whole) && side.some(known))) return 'checked';
      continue;
    }
    if (needsFound([...f.left, ...f.right], !f.ordered && needs !== false)) return 'checked';
    if (f.ordered || needs === false) continue;
    const [mine, other] = f.left.some((o) => whole(o) || part(o)) ? [f.left, f.right] : [f.right, f.left];
    if (other.some((o) => whole(o) || part(o))) continue;
    if ((mine.some(whole) && other.some(known)) || (mine.some(part) && other.some(isRecord))) return 'checked';
  }
  // The change uses what the lookup found, or only reaches the records that it found
  if (writesOf(facts).some((w) => w.value.some((o) => found.has(o.object.toLowerCase()) && !/^(?:id|name|\*)$/i.test(o.field)))) return 'checked';
  if (changesOf(facts).some((c) => c.verb !== 'insert' && c.objects.some((o) => found.has(o.toLowerCase())))) return 'checked';
  return facts.some((f) => f.kind === 'call' && f.args.some((o) => whole(o) || part(o)) && (f.unread || SENT_RE.test(f.name))) ? 'unread' : undefined;
}

const isContact = (field: string): boolean => has(fieldWords(field), /^(?:email|phone|mobile|mobilephone|homephone|personemail)$/);
const isLog = (object: string): boolean => LOG_WORD.test(words(object.replace(/__\w$/, '')).at(-1) ?? '');
const changesOf = (facts: Fact[]): Array<Extract<Fact, { kind: 'change' }>> =>
  facts.flatMap((f) => (f.kind === 'change' && !(f.verb === 'insert' && f.objects.length > 0 && f.objects.every(isLog)) ? [f] : []));
const writesOf = (facts: Fact[]): Array<Extract<Fact, { kind: 'write' }>> => facts.flatMap((f) => (f.kind === 'write' ? [f] : []));
const isState = (field: string): boolean => has(fieldWords(field).slice(-1), STATE_FIELD) || /^StageName$/i.test(field);

/** The code only asks for something: every record that it changes is a request for staff to decide. */
function onlyAsks(facts: Fact[]): boolean {
  const states = writesOf(facts).filter((w) => isState(w.field) && (w.object || /__c$/i.test(w.field)) && !isLog(w.object));
  const isDone = (o: Origin): boolean => isApproved(o) || (o.object === LITERAL && /^(?:paid|issued|active|complete|completed|applied|closed)$/i.test(o.field));
  const waits = (object: string): boolean => {
    const own = states.filter((w) => !w.object || w.object.toLowerCase() === object.toLowerCase()).flatMap((w) => w.value);
    return own.some(isWaiting) && !own.some(isDone);
  };
  return changesOf(facts).every((c) => {
    if (c.objects.length === 0) return states.some((w) => w.value.some(isWaiting)) && !states.some((w) => w.value.some(isDone));
    return c.objects.every((o) => (c.verb === 'insert' && (MINOR_OBJECT.test(o) || (has(words(o.replace(/__\w$/, '')), /^(?:request|requests)$/) && !states.some((w) => w.object.toLowerCase() === o.toLowerCase() && w.value.some(isDone))))) || waits(o));
  });
}

/** The code sends something to another system, other than to read from it. */
const sends = (facts: Fact[]): boolean =>
  facts.some((f) => f.kind === 'call' && /(?:^|\.)send$/i.test(f.name)) && !facts.some((f) => f.kind === 'call' && /(?:^|\.)setMethod$/i.test(f.name) && f.args.some((o) => o.object === LITERAL && /^get$/i.test(o.field)));

export function auditApprovalChecks(program: ProgramModel, sources: TextSources): { findings: Finding[]; gaps: AuditGap[] } {
  const employeeAgent = program.agentType?.toLowerCase() === 'agentforceemployeeagent';
  const reader = new ActionFactReader(sources);
  const factsOf = (action: ProgramAction, use?: ProgramActionUse): ActionFacts | undefined =>
    reader.of(action.type, action.target, [...new Set([...Object.keys(action.inputsDef ?? {}), ...Object.keys(use?.args ?? {})])].map((n) => n.replace(/^"|"$/g, '')));
  const identity = findVerifiedIdentity(program, (action, input) => {
    const facts = factsOf(action);
    return !facts || looksAt(facts.facts, input) !== undefined;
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
  const gap = (reason: string): void => {
    if (!gaps.some((g) => g.reason === reason)) gaps.push({ layer: 'taint', reason });
  };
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
    const passedTo = (code: string): void => gap(`Action '${call.use.action}' passes ${proofs.join(', ')} to ${code}, which could not be read, so it is not known whether the approval is checked`);
    if (!facts) {
      if (!reads && !/^(?:apex|flow)$/i.test(call.action.type)) passedTo(targetOf(call));
      return undefined;
    }
    const checks = proofs.map((input) => ({ input, check: checkOf(facts.facts, input) }));
    // One that is checked can vouch for the others, such as the name next to an approval number
    if (checks.some((c) => c.check === 'checked')) return undefined;
    const unread = facts.facts.find((f) => f.kind === 'call' && f.unread && f.args.some(fromInput(proofs))) ?? facts.facts.find((f) => f.kind === 'call' && SENT_RE.test(f.name) && f.args.some(fromInput(proofs)));
    if (checks.some((c) => c.check === 'unread')) {
      passedTo(unread?.kind === 'call' && unread.unread ? `'${unread.name}'` : 'another system');
      return undefined;
    }
    if (changesOf(facts.facts).length === 0 && !sends(facts.facts)) {
      const other = facts.facts.find((f) => f.kind === 'call' && f.unread);
      if (other?.kind === 'call' && !reads) gap(`Action '${call.use.action}' takes ${proofs.join(', ')} as proof of approval and then runs '${other.name}', which could not be read, so it is not known what it changes`);
      return undefined;
    }
    if ((onlyAsks(facts.facts) && !sends(facts.facts)) || /^(?:yes|unread)$/.test(approverCheck(call, facts.facts) ?? '')) return undefined;
    return checks[0].input;
  }

  /**
   * Whether the change depends on the person being allowed to approve: `own` when it only lets people
   * touch their own records, `unread` when code that can't be read may decide.
   */
  function approverCheck(call: Call, facts: Fact[]): 'yes' | 'own' | 'unread' | undefined {
    // Every customer runs as the same agent user, so there only an ID passed in says who is asking
    const isCaller = (o: Origin): boolean => (o.object === SIGNED_IN ? employeeAgent : fromInput(call.trusted)(o));
    const decided = new Set(writesOf(facts).filter((w) => isState(w.field)).map((w) => w.object.toLowerCase()));
    /** Records found by who is asking, such as their employee record or permission sets. */
    const aboutCaller = new Set(facts.flatMap((f) => (f.kind === 'filter' && f.value.some(isCaller) && f.object && !decided.has(f.object.toLowerCase()) ? [f.object.toLowerCase()] : [])));
    if (['user', 'profile'].some((o) => aboutCaller.has(o))) ['profile', 'userrole'].forEach((o) => aboutCaller.add(o));
    const isRoleField = (field: string): boolean => has(words(field.replace(/__[cr]\b/gi, '')), ROLE_WORD);
    const isRoleObject = (object: string): boolean => has(words(object.replace(/__\w+$/, '')), ROLE_OBJECT) || /^UserRole$|^ProcessInstanceWorkitem$/i.test(object);
    /** Finding one of these already says what the person may do. */
    const roles = new Set([...aboutCaller].filter((o) => facts.some((f) => f.kind === 'filter' && f.object.toLowerCase() === o && (isRoleObject(f.object) || isRoleField(f.field)))));
    const isRole = (o: Origin): boolean =>
      (o.object === PERMISSION && employeeAgent) ||
      (o.object === SIGNED_IN && employeeAgent && /profile|role/i.test(o.field)) ||
      roles.has(o.object.toLowerCase()) ||
      (aboutCaller.has(o.object.toLowerCase()) && o.field !== '*' && (isRoleField(o.field) || isRoleObject(o.object)));
    let own = false;
    let unread = false;
    /** Compares a field of the record with the person. */
    const person = (field: string, equal: boolean, allows: boolean | undefined): 'yes' | undefined => {
      if (/^(?:lastmodified|lastviewed|lastreferenced|systemmod)/i.test(field)) return undefined;
      if (!has(fieldWords(field.replace(/__r\b/gi, '')), SUBMITTER_WORD) || /manager/i.test(field)) return 'yes';
      if (allows === undefined || equal !== allows) return 'yes';
      own = true;
      return undefined;
    };
    for (const f of facts) {
      if (f.kind === 'call' && f.unread && employeeAgent && f.args.some(isCaller) && isUnreadCheck(f.name)) unread = true;
      if (f.kind === 'filter' && f.value.some(isCaller) && !aboutCaller.has(f.object.toLowerCase()) && person(f.field, f.equal, true)) return 'yes';
    }
    for (const f of gating(facts)) {
      const sides = f.kind === 'test' ? [f.value] : [f.left, f.right];
      const all = sides.flat();
      // A whole record of the person holds every field, so only what it is about counts
      const whole = (side: Origin[]): boolean => side.some((o) => o.field === '*');
      if (sides.some((side) => (whole(side) ? side.some((o) => o.object === PERMISSION || roles.has(o.object.toLowerCase())) : side.some(isRole)))) return 'yes';
      const answers = all.filter((o) => o.object === CALL);
      if (answers.length > 0 && (all.some(isCaller) || (!all.some(isNamedRecord) && employeeAgent && answers.some((o) => has(words(o.field), MAY_WORD))))) {
        unread = true;
        continue;
      }
      // `approvers.contains(me)`
      if (sides.some((side) => side.some(isCaller) && side.some(isRecord))) return 'yes';
      if (f.kind === 'test') continue;
      const [mine, other] = f.left.some(isCaller) ? [f.left, f.right] : [f.right, f.left];
      if (!mine.some(isCaller)) continue;
      const fields = other.filter((o) => isRecord(o) && o.field !== '*');
      if (fields.length > 0 && fields.some((o) => person(o.field, f.equal, f.allows))) return 'yes';
    }
    if (unread) gap(`Action '${call.use.action}' (${targetOf(call)}) leaves it to code that could not be read whether the person may approve`);
    return unread ? 'unread' : own ? 'own' : undefined;
  }

  function openApproval(call: Call): { object: string; field: string; chosen: boolean; ownOnly: boolean; asUser: boolean } | undefined {
    const { facts, action, use } = call;
    if (!facts || changesOf(facts.facts).length === 0 || scriptChecksRole(call)) return undefined;
    const names = [...words(action.name.replace(/sign_?off/i, 'signoff')), ...words(use.action.replace(/sign_?off/i, 'signoff'))];
    const verb = words(action.description ?? '')[0] ?? '';
    const asks = REQUEST_VERB.test(words(action.name)[0] ?? '');
    const approves = !asks && (has(names, APPROVE_VERB) || APPROVE_VERB.test(verb));
    const mentions = (o: Origin): boolean => isApproved(o) || (o.object === LITERAL && /^(?:approve|reject|rejected|denied|deny)$/i.test(o.field));
    const speaksOfApproval = approves || facts.facts.some((f) => f.kind === 'compare' && [...f.left, ...f.right].some(mentions) && [...f.left, ...f.right].some(fromInput(call.chat))) || call.chat.some((i) => /approv/i.test(`${i} ${action.inputsDef?.[i]?.description ?? ''}`));
    const writes = writesOf(facts.facts).filter((w) => isState(w.field) && (w.object || /__c$/i.test(w.field)) && !isLog(w.object));
    const chosenBy = (w: (typeof writes)[number]): boolean => speaksOfApproval && w.value.some(fromInput(call.chat));
    const isYes = (w: (typeof writes)[number]): boolean => has(fieldWords(w.field), /^(?:approved|authori[sz]ed)$/) && w.value.some((o) => o.object === LITERAL && o.field === 'true');
    const write = writes.find((w) => w.value.some(isApproved) || isYes(w) || chosenBy(w));
    if (!write) {
      const hidden = approves && writes.find((w) => w.value.some((o) => o.object === LABEL));
      if (hidden && !approverCheck(call, facts.facts)) gap(`Action '${use.action}' (${targetOf(call)}) sets ${hidden.field} from a custom label, so it is not known whether it approves without a check`);
      return undefined;
    }
    const chosen = chosenBy(write);
    // The code decides by itself: an amount within a limit is approved and the rest waits
    const byRule = gating(facts.facts).some((f) => f.kind === 'compare' && f.ordered && [...f.left, ...f.right].some((o) => o.object === INPUT || isNamedRecord(o)));
    if (!chosen && byRule && !approves) return undefined;
    // A new record that starts out approved is part of another step, unless approving is what the action is for
    const updates = changesOf(facts.facts).some((c) => c.verb !== 'insert');
    if (!approves && (!updates || asks)) return undefined;
    const check = approverCheck(call, facts.facts);
    if (check === 'yes' || check === 'unread') return undefined;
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
        if (f.kind === 'filter' && f.value.some(isChat)) {
          // A search in all fields, for what the input is called
          const searched = chatInputs.flatMap((i) => words(i)).find((w) => /^(?:email|phone|mobile)$/.test(w));
          for (const field of f.field === '*' && searched ? [searched, `${searched}phone`] : [f.field]) note(f.object, field, use.action);
        }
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
    /** Variables that say a code was right, when the code that checks it can't be read. */
    const unsure = new Map<string, string>();
    for (const a of identity.actions) {
      const secrets = a.chatInputs.filter((i) => isSecretInput(i, a.chatInputs));
      const facts = factsOf(a.definition, a.use)?.facts;
      const isLinked = Object.values(a.use.args).some((x) => isSignedInPerson(/^@variables\.(\w+)$/.exec(x.trim())?.[1] ?? ''));
      if (a.strong && !isLinked && !secrets.some((i) => facts && looksAt(facts, i) === 'checked')) [...a.variables, ...a.identityVariables].forEach((v) => unsure.set(v, a.name));
    }
    // A code checked by an action that isn't named after verification
    for (const call of calls) {
      const secrets = call.chat.filter((i) => isSecretInput(i, call.chat));
      if (secrets.length === 0 || (call.facts && !secrets.some((i) => looksAt(call.facts!.facts, i)))) continue;
      for (const v of Object.keys(program.variables)) {
        const from = program.effects.filter((e) => e.var === v && e.where === `${call.topic}:action:${call.use.action}`);
        if (from.length === 0 || !isTrusted(v)) continue;
        if (!strong.has(v) && !secrets.some((i) => call.facts && looksAt(call.facts.facts, i) === 'checked')) unsure.set(v, call.use.action);
        strong.add(v);
      }
    }
    const hidden = identity.actions.find((a) => !factsOf(a.definition, a.use));
    /** A code that goes to whatever address the chat gives proves nothing about the customer. */
    const sentAnywhere = calls.some(({ action, chat, facts }) => {
      const name = words(`${action.name} ${action.target}`);
      if (!facts || !has(name, /^(?:send|text|issue|start)$/) || !has(name, /^(?:code|otp|passcode|verif\w*|pin)$/)) return false;
      const targets = chat.filter((i) => has(words(i), /^(?:to|email|phone|mobile|address|recipient|destination)$/));
      return targets.some((i) => !facts.facts.some((f) => (f.kind === 'filter' && isPerson(f.object) && f.value.some(fromInput([i]))) || (f.kind === 'compare' && [...f.left, ...f.right].some(fromInput([i])) && [...f.left, ...f.right].some((o) => isPerson(o.object)))));
    });
    const isCode = (input: string): boolean => has(words(input), /^(?:otp|code|passcode|token)$/);
    const isProof = (i: string, call: Call): boolean => isSecretInput(i, call.chat) && !(sentAnywhere && isCode(i));
    if (sentAnywhere) {
      for (const a of identity.actions) if (!a.chatInputs.some((i) => isSecretInput(i, a.chatInputs) && !isCode(i)) && a.chatInputs.some(isCode)) [...a.variables, ...a.identityVariables].forEach((v) => (strong.delete(v), strongIds.delete(v)));
    }
    for (const call of calls) {
      const { facts, use } = call;
      if (!identity.actions.some((a) => a.use === use)) reportHiddenChange(call);
      if (!facts || identity.actions.some((a) => a.use === use) || changesOf(facts.facts).length === 0) continue;
      const write = writesOf(facts.facts).find((w) => details.has(`${w.object}.${w.field}`.toLowerCase()) && w.value.some(fromInput(call.chat)) && changesRecord(facts.facts, w.object));
      if (!write) continue;
      /** The code was looked up together with the new address, so it only proves that this one works. */
      const provesNew = facts.facts.some((f) => f.kind === 'filter' && !isPerson(f.object) && f.value.some((o) => o.object === INPUT && write.value.some((w) => w.object === INPUT && w.field === o.field)));
      const inCode = provesNew ? [] : call.chat.filter((i) => isProof(i, call) && !write.value.some(fromInput([i]))).map((i) => checkOf(facts.facts, i));
      if (inCode.includes('checked') || isProven(use, (v) => !unsure.has(v))) continue;
      const detail = `${write.object}.${write.field}`;
      if (inCode.includes('unread') || isProven(use)) {
        const by = inCode.includes('unread') ? '' : ` in action '${[...unsure].find(([v]) => isProven(use, (x) => x === v))?.[1]}'`;
        gap(`Action '${use.action}' changes ${detail} after a one-time code or other proof${by}, but the code that checks it could not be read, so it is not known whether a wrong one is refused`);
        continue;
      }
      const by = details.get(detail.toLowerCase())!;
      report(call, 'IDV-001', {
        severity: 'high',
        title: `${use.action} changes ${detail}, which ${by} uses to identify customers`,
        evidence: `Action '${use.action}' (${targetOf(call)}) sets ${detail} from the chat with no one-time code or other proof first. Identity check '${by}' relies on that field, so someone who passes as the customer once can take over the account`,
        remediation: `Before the change, send a one-time code to the contact details already on file and check it in the code. Also tell the old address about the change. A lookup or an ownership filter alone does not stop a takeover.`,
        metadata: { field: detail, verification: by },
      });
    }

    function isProven(use: ProgramActionUse, counts: (variable: string) => boolean = () => true): boolean {
      const passed = Object.values(use.args).map((a) => /^@variables\.(\w+)$/.exec(a.trim())?.[1] ?? '');
      return [...strong].some((v) => counts(v) && required.needs(use, v)) || passed.some((v) => strongIds.has(v) && counts(v));
    }

    /** Lists a gap when the identity check, or what seems to be a change of contact details, can't be read. */
    function reportHiddenChange(call: Call): void {
      const { action, facts, use, chat } = call;
      const changed = facts
        ? hidden && writesOf(facts.facts).some((w) => isPerson(w.object) && isContact(w.field) && w.value.some(fromInput(chat)) && changesRecord(facts.facts, w.object))
        : has(words(action.name), /^(?:change|update|set|edit|modify|replace|save)$/) && chat.some(isContact);
      if (!changed || isProven(use)) return;
      const unknown = facts ? `identity check '${hidden!.name}'` : `'${targetOf(call)}'`;
      gap(`Action '${use.action}' changes contact details from the chat, but ${unknown} could not be read, so it is not known whether the identity check relies on them`);
    }
  }

  /** A linked variable that says who is chatting. */
  function isSignedInPerson(name: string): boolean {
    const v = program.variables[name];
    return v?.kind === 'linked' && isTrusted(name) && (namesIdentity(name) || /(?:Contact|Account|User)Id\b/i.test(v.source));
  }

  /** Whether the code changes records of this object that exist already. */
  function changesRecord(facts: Fact[], object: string): boolean {
    return changesOf(facts).some((c) => c.verb !== 'insert' && (c.objects.length === 0 || c.objects.some((o) => o.toLowerCase() === object.toLowerCase())));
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
          !Object.values(call.use.args).some((a) => isSignedInPerson(/^@variables\.(\w+)$/.exec(a.trim())?.[1] ?? '')) &&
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
