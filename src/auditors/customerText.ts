/**
 * INJ-001: customer-written text reaches an agent topic that can also do harm.
 *
 * Whoever wrote a case, an email or a review can put instructions in it. The agent reads them with
 * the rights of the person it is helping, so any action in the same topic can be steered.
 */

import { definitionOf, words } from '../core/verifiedIdentity.js';
import type { ProgramAction, ProgramActionUse, ProgramModel } from '../core/agentProgram.js';
import { originalNames } from '../core/apexCalls.js';
import { argumentsAt } from '../core/apexScope.js';
import { Value } from '../core/apexText.js';
import { isConfirmationVar } from '../core/callerReach.js';
import { ContactLookups } from '../core/contactDetails.js';
import type { TextSource } from '../core/customerText.js';
import type { TextSources } from '../core/textSources.js';
import type { AuditGap, Finding } from '../types.js';
import { extractAllTags, extractBlocks, extractFirstTag } from './flowAccess.js';
import { actionRisk } from './staticAgentScript.js';
import { collectApexDmlOperations } from './staticApex.js';
import type { TaintEdge } from './taintAnalyzer.js';

interface Harm {
  /** What the action does, for the report. */
  does: string;
  /** Only opens a case, task or lead. */
  minor?: boolean;
  /** Part of checking who someone is: sending a code, noting the result or looking up who they are. */
  verifies?: boolean;
  /** Only hands back someone's contact details, which many ordinary service agents do. */
  contact?: boolean;
}

interface Harms {
  found: Harm[];
  /** Code or an action that could not be read, so it might do more. */
  unread?: string;
}

interface Reader {
  use: ProgramActionUse;
  sources: TextSource[];
  unread: string[];
  /** The records belong to the customer in the chat, who could type the same words there. */
  own: boolean;
}

const VERIFICATION_RE = /\b(?:verif\w*|otp|one time|passcode|authenticat\w*|verification)\b/;
const CHANGE_RE =
  /\b(?:update|delete|remove|refund|cancel|change|transfer|close|approve|reject|pay|payment|charge|credit|debit|waive|redeem|issue|purchase|order|merge|reset|edit|modify)\b/;
const LOG_WORDS = new Set(['log', 'logs', 'attempt', 'attempts', 'metric', 'metrics', 'audit', 'audits', 'history']);
const MINOR_OBJECT_RE = /^(?:Case|Task|Event|Lead)$/i;
const VERIFICATION_OBJECT_RE = /\b(?:verif\w*|otp|one time|passcode|auth|authentication|challenge|attempts?)\b/;
/** Fields that a check of someone's identity writes down. Contact details and passwords are never among them. */
const VERIFICATION_FIELD_RE = /\b(?:verif\w*|otp|one time|passcode|authenticat\w*|challenge|attempts?|locked|lockout|(?:access|security|login) code)\b/;
const CONTACT_FIELD_RE = /\b(?:email|phone|mobile|address|username|password|name)$/;
const PERSON_OBJECT_RE = /^(?:Contact|Account|Lead|User|Individual|MessagingSession|MessagingEndUser)$/i;
/** Facts that prove who someone is. Checking them is what a verification step does. */
const IDENTITY_FIELD_RE =
  /\b(?:ssn|dob|passports?|passwords?|social ?security|tax ?(?:id|file|number)|tfn|national ?(?:id|insurance)|licen[cs]e ?(?:number|no)|driv\w+ licen[cs]e|birth ?date|date ?of ?birth)\b/;
const PRIVATE_FIELD_RE =
  /\b(?:salary|salaries|wages?|compensation|payroll|iban|cvv|cvc|bank ?(?:accounts?|details?|number|code|routing|iban|sort)|routing ?(?:number|no|code)|account ?(?:number|no)|(?:credit|debit)? ?card ?(?:number|no)|credit ?(?:score|card|limit|rating)|diagnos\w*|medical|medications?|prescriptions?|allerg(?:y|ies)|health ?(?:records?|conditions?|notes?|history|issues?|details?|data|information|status|summary)|home ?address|performance ?(?:notes?|ratings?|reviews?)|disciplin\w+)\b/;
const SEND_ACTION_RE = /email|chatter|sms|slack|teams|whatsapp|notification|postMessage|sendMessage|externalService/i;
const CHANGE_ACTION_RE = /^(?:quickAction|submit|routeWork|activateSessionPermSet)$/i;

/** Standard actions that only look something up. */
const READ_ACTION_RE = /^(?:get|find|search|stream|answer|identify|summarize|query|retrieve|draft|knowledge)|knowledge|generateVerificationCode/i;

const topicOf = (use: ProgramActionUse): string => use.where.split(':', 1)[0];
const unique = <T>(items: T[]): T[] => [...new Set(items)];

/** Checks who a customer is, or sends them a code. */
function isVerification(action: ProgramAction): boolean {
  const name = words(`${action.name} ${action.target}`).join(' ');
  return VERIFICATION_RE.test(name) && !CHANGE_RE.test(name);
}

/** A field about a person's identity, money, health or work. Its last name counts, as in `Contact.SSN__c`. */
function sensitivity(field: string): 'identity' | 'private' | undefined {
  const name = words((field.split('.').at(-1) ?? '').replace(/__\w$/, '')).join(' ');
  if (/^(?:is|has)\b/.test(name)) return undefined;
  if (IDENTITY_FIELD_RE.test(name)) return 'identity';
  return PRIVATE_FIELD_RE.test(name) && !/\b(?:date|count|flag)$/.test(name) ? 'private' : undefined;
}

function reading(fields: string[]): Harm[] {
  const found = unique(fields).filter(sensitivity);
  if (found.length === 0) return [];
  return [{ does: `reads ${found.slice(0, 4).join(', ')}`, verifies: found.every((f) => sensitivity(f) === 'identity') }];
}

const isLog = (object: string): boolean => LOG_WORDS.has(words(object.replace(/__\w$/, '')).at(-1) ?? '');
const isVerificationRecord = (object: string): boolean => VERIFICATION_OBJECT_RE.test(words(object.replace(/__\w$/, '')).join(' '));

/** Changing or deleting records. Even a log can be evidence, so unlike a new entry this always counts. */
function changing(verb: string, object: string | undefined, fields: string[]): Harm {
  // Changing where a person's messages go would hand over their account
  const notes = fields.filter((f) => !/^id$/i.test(f)).map((f) => words(f.replace(/__\w$/, '')).join(' '));
  const onlyNotes = notes.length > 0 && notes.every((f) => VERIFICATION_FIELD_RE.test(f) && !CONTACT_FIELD_RE.test(f));
  const verifies = object !== undefined && /^(?:update|upsert)$/.test(verb) && (isVerificationRecord(object) || (PERSON_OBJECT_RE.test(object) && onlyNotes));
  return { does: `${verb}s ${object ?? 'records'}`, verifies };
}

/** What creating records of these objects means. Undefined when it only writes a log. */
function creating(objects: string[]): Harm | undefined {
  const business = objects.filter((o) => !isLog(o));
  if (business.length === 0 && objects.length > 0) return undefined;
  const names = unique(business).join(', ');
  return { does: `creates ${names || 'records'}`, minor: business.length > 0 && business.every((o) => MINOR_OBJECT_RE.test(o)), verifies: business.length > 0 && business.every(isVerificationRecord) };
}

/** Finds the record type behind an operand, using the declaration that is in scope where it is used. */
function declaredTypes(plain: string): (operand: string, at: number) => string | undefined {
  const blocks: Array<{ start: number; end: number }> = [];
  const open: number[] = [];
  for (let i = 0; i < plain.length; i++) {
    if (plain[i] === '{') open.push(i);
    else if (plain[i] === '}' && open.length > 0) blocks.push({ start: open.pop()!, end: i });
  }
  /** The block where a name declared here can be used. A parameter belongs to the block that follows. */
  const reach = (at: number): { start: number; end: number } | undefined => {
    const header = /^[^;{}]*\)[^;{}()]*\{/.exec(plain.slice(at, at + 2000));
    const followed = header && unbalanced(header[0]) ? blocks.find((b) => b.start === at + header[0].length - 1) : undefined;
    return followed ?? blocks.filter((b) => b.start < at && b.end > at).sort((a, b) => b.start - a.start)[0];
  };
  return (operand, at) => {
    const made = /\bnew\s+(?:(?:List|Set)\s*<\s*)?([A-Za-z_]\w*)/i.exec(operand)?.[1];
    if (made && !/^(?:List|Set|Map)$/i.test(made)) return made;
    const variable = /^([A-Za-z_]\w*)\s*(?:$|[;,)[]|\.\s*values\s*\()/.exec(operand.trim())?.[1];
    if (!variable) return undefined;
    const declaration = new RegExp(String.raw`(?<![\w.])(?:List\s*<\s*|Set\s*<\s*|Map\s*<\s*\w+\s*,\s*)?([A-Za-z_]\w*)\s*(?:>|\[\s*\])?\s+${variable}\s*[=;:,)]`, 'gi');
    const found = [...plain.matchAll(declaration)].filter((m) => !/^(?:return|insert|update|upsert|delete|undelete|merge|new|else|user|system|in)$/i.test(m[1]));
    const visible = found.flatMap((m) => {
      const scope = reach(m.index);
      return !scope || (scope.start < at && scope.end > at) ? [{ type: m[1], size: scope ? scope.end - scope.start : Infinity }] : [];
    });
    return visible.sort((a, b) => a.size - b.size)[0]?.type ?? found.map((m) => m[1]).sort((a, b) => Number(isLog(a)) - Number(isLog(b)))[0];
  };
}

/** Fields that the code sets on records of this type. A field on something of unknown type counts too. */
function writtenFields(code: string, plain: string, object: string, typeOf: (operand: string, at: number) => string | undefined): string[] {
  const isObject = (type: string | undefined): boolean => type === undefined || /^SObject$/i.test(type) || type.toLowerCase() === object.toLowerCase();
  const set = [...plain.matchAll(/(?:([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?|\))\s*\??\.\s*([A-Za-z_]\w*)\s*[-+*/]?=(?![=>])/g)].flatMap((m) => (isObject(m[1] && typeOf(m[1], m.index)) ? [m[2]] : []));
  const put = [...code.matchAll(/([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*\.\s*put\s*\(\s*(?:'(\w+)')?/g)].flatMap((m) => (isObject(typeOf(m[1], m.index)) ? [m[2] ?? 'unknown'] : []));
  const made = [...plain.matchAll(new RegExp(String.raw`\bnew\s+${object}\s*(?=\()`, 'gi'))].flatMap((m) =>
    argumentsAt(plain, m.index + m[0].length).flatMap((a) => /^\s*([A-Za-z_]\w*)\s*=(?!=)/.exec(a)?.[1] ?? [])
  );
  return [...set, ...put, ...made];
}

/** More closing than opening parentheses: the text started inside a parameter list. */
const unbalanced = (text: string): boolean => (text.match(/\)/g) ?? []).length > (text.match(/\(/g) ?? []).length;

/** Fields that the queries in the code name, also in queries that are put together from strings. */
function queriedFields(code: string): string[] {
  const listed = [...code.matchAll(/\bselect\b([\s\S]*?)\bfrom\b/gi)].flatMap((m) => m[1].split(','));
  // Words with spaces between them are a sentence, not a list of fields
  const named = listed.filter((f) => !/[A-Za-z_]\w*\s+[A-Za-z_]/.test(f)).flatMap((f) => f.match(/[A-Za-z_][\w.]*/g) ?? []);
  const dynamic = /\bDatabase\s*\.\s*(?:query|getQueryLocator|getCursor)\w*\s*\(\s*(?!\[)/i.test(code);
  const inStrings = dynamic ? (code.match(/'(?:\\.|[^'\\])*'/g) ?? []).flatMap((t) => t.match(/\b\w+__c\b/g) ?? []) : [];
  return unique([...named, ...inStrings]);
}

class HarmFinder {
  public constructor(private readonly sources: TextSources) {}

  public of(action: ProgramAction, readsOnlyOwn: boolean, employeeAgent: boolean): Harms {
    const target = action.target.split('?')[0];
    const type = action.type.toLowerCase();
    const missing = new Set<string>();
    let found: Harm[] | undefined;
    if (type === 'apex') found = this.apex(target);
    else if (type === 'flow') found = this.flow(target, new Set(), missing);
    else if (/^(?:generatepromptresponse|prompt|retriever)$/.test(type)) found = [];
    if (isVerification(action)) {
      // The name says what it is for, but the code decides
      return { found: (found ?? []).filter((h) => !h.verifies) };
    }
    if (found === undefined && SEND_ACTION_RE.test(target)) return { found: [{ does: 'sends a message' }] };
    const sensitive = (harm: Harm): boolean => harm.does.startsWith('reads');
    const harms = (found ?? []).filter((h) => !sensitive(h) || !readsOnlyOwn);
    // Without the code, or with calls that can't be read, the name and description have to do
    const linked = type === 'apex' ? this.sources.linkedApex(target) : undefined;
    const unsure = found === undefined || missing.size > 0 || (linked?.handOffs.length ?? 0) > 0;
    const risk = actionRisk(action, employeeAgent);
    if (harms.length === 0 && unsure && risk === 'mutating') harms.push({ does: 'changes records, going by its name' });
    if (!readsOnlyOwn && risk === 'sensitive read' && !harms.some(sensitive)) harms.push({ does: 'reads sensitive data' });
    // The taint check already reports a class or Flow that is missing altogether
    if (found === undefined && type !== 'apex' && type !== 'flow' && !(/^standard/.test(type) && READ_ACTION_RE.test(target))) missing.add(`${action.type} '${target}'`);
    return { found: harms, unread: missing.size > 0 ? [...missing].join(', ') : undefined };
  }

  private apex(name: string): Harm[] | undefined {
    const linked = this.sources.linkedApex(name);
    if (!linked) return undefined;
    const code = linked.code;
    const plain = code.replace(/'(?:\\.|[^'\\])*'/g, (m) => `'${' '.repeat(Math.max(0, m.length - 2))}'`);
    const harms: Array<Harm | undefined> = [];
    const typeOf = declaredTypes(plain);
    for (const op of collectApexDmlOperations(plain)) {
      const verb = op.verb.toLowerCase();
      const object = typeOf(op.operand, op.start);
      harms.push(verb === 'insert' ? creating(object ? [object] : []) : changing(verb, object, object ? writtenFields(code, plain, object, typeOf) : []));
    }
    if (/\bApproval\s*\.\s*process\s*\(/i.test(plain)) harms.push({ does: 'submits or decides approvals' });
    if (/\bMessaging\s*\.\s*(?:sendEmail|sendEmailMessage)\s*\(|\.\s*send\s*\(\s*new\s+Set|\bCustomNotification\b/i.test(plain)) harms.push({ does: 'sends a message', verifies: true });
    if (/\bConnectApi\s*\.\s*\w+\s*\.\s*(?:post|send)\w*\s*\(/i.test(plain)) harms.push({ does: 'sends a message', verifies: true });
    for (const m of plain.matchAll(/\bEventBus\s*\.\s*publish\s*\(\s*([^;]*)/gi)) {
      const event = typeOf(m[1], m.index) ?? '';
      if (!isLog(event)) harms.push({ does: 'publishes an event', verifies: isVerificationRecord(event) });
    }
    if (/\bSystem\s*\.\s*(?:resetPassword\w*|setPassword)\s*\(/i.test(plain)) harms.push({ does: 'resets a password' });
    if (/\bsetMethod\s*\(\s*(?!'(?:GET|HEAD)'\s*\))/i.test(code)) harms.push({ does: 'sends data to another system', verifies: true });
    harms.push(...reading(queriedFields(code)));
    return harms.flatMap((h) => (h ? { ...h, does: originalNames(h.does) } : []));
  }

  private flow(name: string, seen: Set<string>, missing: Set<string>): Harm[] | undefined {
    const xml = this.sources.files.flows.get(name.toLowerCase());
    if (xml === undefined) return undefined;
    if (seen.has(name.toLowerCase())) return [];
    seen.add(name.toLowerCase());
    const objects = new Map<string, string>();
    for (const tag of ['variables', 'recordLookups']) {
      for (const b of extractBlocks(xml, tag)) {
        const object = extractFirstTag(b, 'objectType') ?? extractFirstTag(b, 'object');
        if (object) for (const key of [extractFirstTag(b, 'name'), extractFirstTag(b, 'outputReference')]) if (key) objects.set(key.toLowerCase(), object);
      }
    }
    const objectOf = (block: string): string | undefined =>
      extractFirstTag(block, 'object') ?? objects.get((extractFirstTag(block, 'inputReference') ?? '').toLowerCase());
    const harms: Array<Harm | undefined> = [];
    for (const b of extractBlocks(xml, 'recordCreates')) harms.push(creating([objectOf(b)].flatMap((o) => o ?? [])));
    for (const [tag, verb] of [['recordUpdates', 'update'], ['recordDeletes', 'delete']]) {
      for (const b of extractBlocks(xml, tag)) {
        const reference = extractFirstTag(b, 'inputReference')?.toLowerCase();
        const assigned = extractAllTags(xml, 'assignToReference').flatMap((r) => (reference && r.toLowerCase().startsWith(`${reference}.`) ? [r.slice(reference.length + 1)] : []));
        harms.push(changing(verb, objectOf(b), [...extractBlocks(b, 'inputAssignments').flatMap((a) => extractAllTags(a, 'field')), ...assigned]));
      }
    }
    const fields = extractBlocks(xml, 'recordLookups').flatMap((b) => [
      ...extractAllTags(b, 'queriedFields'),
      ...extractBlocks(b, 'outputAssignments').flatMap((a) => extractAllTags(a, 'field')),
    ]);
    // A lookup that stores all fields names none, so the places that use its records do
    const whole = extractBlocks(xml, 'recordLookups').filter((b) => !/<(?:queriedFields|outputAssignments)>/.test(b)).map((b) => extractFirstTag(b, 'object')?.toLowerCase());
    if (whole.length > 0) {
      const used = xml.replace(/<assignToReference>[^<]*<\/assignToReference>/g, '');
      fields.push(...[...used.matchAll(/(?:<\w*[rR]eference>|\{!)\s*[$\w]+\.([\w.]+)/g)].map((m) => m[1]));
      for (const b of extractBlocks(xml, 'variables')) {
        const object = extractFirstTag(b, 'objectType');
        if (object && whole.includes(object.toLowerCase()) && extractFirstTag(b, 'isOutput') === 'true') fields.push(...this.sources.files.schema.fieldsOf(object));
      }
    }
    harms.push(...reading(fields));
    const follow = (kind: string, target: string, found: Harm[] | undefined): void => {
      if (found) harms.push(...found);
      else missing.add(`${kind} '${target}'`);
    };
    for (const b of extractBlocks(xml, 'actionCalls')) {
      const type = extractFirstTag(b, 'actionType') ?? '';
      const target = extractFirstTag(b, 'actionName') ?? '';
      if (/^apex$/i.test(type)) follow('Apex class', target, this.apex(target));
      else if (/^flow$/i.test(type)) follow('Flow', target, this.flow(target, seen, missing));
      else if (SEND_ACTION_RE.test(type)) harms.push({ does: /externalService/i.test(type) ? 'calls another system' : 'sends a message', verifies: true });
      else if (CHANGE_ACTION_RE.test(type)) harms.push({ does: `runs the '${target}' action` });
    }
    for (const b of extractBlocks(xml, 'subflows')) {
      const target = extractFirstTag(b, 'flowName') ?? '';
      follow('Flow', target, this.flow(target, seen, missing));
    }
    return harms.flatMap((h) => h ?? []);
  }
}

/** `yes`: Salesforce asks the person itself. `model`: the model notes down the answer, so text can steer that too. */
function confirmation(action: ProgramAction, use: ProgramActionUse): 'yes' | 'model' | undefined {
  if (action.requireConfirmation) return 'yes';
  const gate = [use.gate, use.condition].filter((g) => g?.trim()).join(' and ');
  // Every part of an `and` has to hold, so one that asks for the confirmation is enough
  const terms = /\bor\b/i.test(gate) ? [] : gate.split(/\band\b/i).map((t) => t.replace(/[()]/g, ' ').trim());
  const asks = terms.some((t) => {
    const [, name, test = ''] = /^@variables\.(\w+)\s*(.*)$/.exec(t) ?? [];
    return name !== undefined && isConfirmationVar(name) && (/^(?:!=|is\s+not)\s*(?:false|none|"")$/i.test(test) || !/^(?:!=|is\s+not)|(?:==|is)\s*(?:false|none|"")/i.test(test));
  });
  return asks ? 'model' : undefined;
}

/** Steps that the script runs by itself, before or after the model works or inside its instructions. */
const isScriptStep = (use: ProgramActionUse): boolean => /:(?:before_reasoning|after_reasoning|reasoning)$/.test(use.where);

export function auditCustomerText(program: ProgramModel, sources: TextSources, edges: TaintEdge[]): { findings: Finding[]; gaps: AuditGap[] } {
  const employeeAgent = program.agentType?.toLowerCase() === 'agentforceemployeeagent';
  const harmFinder = new HarmFinder(sources);
  const edgesOf = (use: ProgramActionUse): TaintEdge[] => edges.filter((e) => e.scope === `${topicOf(use)}::${use.action}`);
  const reads = program.actionUses.flatMap((use) => {
    const action = definitionOf(program, use);
    return action?.target && action.type !== 'use' && !action.type.startsWith('utils.') ? [{ use, action, results: new Map<string, Value>() }] : [];
  });
  /** Where the script keeps an output of this call. */
  const keptFrom = (use: ProgramActionUse): Array<{ variable: string; output: string }> =>
    program.effects.flatMap((effect) => {
      const output = /^@outputs\.(\w+)$/.exec(effect.value.trim())?.[1];
      const ofThisCall = effect.where === `${topicOf(use)}:action:${use.action}` || (effect.where === use.where && effect.line > use.line && !program.actionUses.some((u) => u.where === use.where && u.line > use.line && u.line < effect.line));
      return output && ofThisCall ? [{ variable: effect.var, output }] : [];
    });
  // Text can go from one action into the next through a variable
  const held = new Map<string, Value>();
  const hold = (variable: string, value: Value | undefined): void => {
    if (value && value.size > 0) held.set(variable, (held.get(variable) ?? new Value()).add(value));
  };
  const total = (): number => [...held.values()].reduce((sum, v) => sum + v.size, 0);
  for (let before = -1; before !== total(); ) {
    before = total();
    for (const read of reads) {
      const given = new Map<string, Value>();
      for (const [input, value] of Object.entries(read.use.args)) {
        const passed = held.get(/@variables\.(\w+)/.exec(value)?.[1] ?? '');
        if (passed) given.set(input, new Value().add(passed));
      }
      read.results = sources.outputsOf(read.action, given);
      for (const { variable, output } of keptFrom(read.use)) for (const [name, value] of read.results) if (name.toLowerCase() === output.toLowerCase()) hold(variable, value);
    }
    for (const effect of program.effects) hold(effect.var, held.get(/^@variables\.(\w+)$/.exec(effect.value.trim())?.[1] ?? ''));
  }
  /** Variables that the model fills, or that hold customer text. */
  const steerable = new Set([
    ...held.keys(),
    ...program.effects.filter((e) => e.value.trim() === '...').map((e) => e.var),
    ...Object.values(program.actions).flatMap((a) => (a.type === 'utils.setVariables' ? Object.keys(a.with ?? {}) : [])),
  ]);
  const canSteer = (use: ProgramActionUse): boolean =>
    !isScriptStep(use) ||
    Object.values(use.args).some((a) => a.trim() === '...') ||
    [...`${Object.values(use.args).join(' ')} ${use.condition ?? ''}`.matchAll(/@variables\.(\w+)/g)].some((m) => steerable.has(m[1]));

  /** Topics where the model sees results of this call, with those results. */
  const seenIn = (use: ProgramActionUse, action: ProgramAction, results: Map<string, Value>): Array<{ topic: string; values: Value[] }> => {
    const all = [...results];
    const seen = [{ topic: topicOf(use), values: all.filter(([name]) => !action.outputsDef?.[name]?.hidden).map(([, value]) => value) }];
    // An output that is kept from the model can still be shown to it through a variable
    for (const { variable, output } of keptFrom(use)) {
      const values = all.filter(([name]) => name.toLowerCase() === output.toLowerCase()).map(([, v]) => v);
      for (const [topic, shown] of Object.entries(program.shownVariables)) if (shown.includes(variable)) seen.push({ topic, values });
    }
    return seen;
  };
  const contacts = new ContactLookups(sources);
  /** Looks up contact details of whoever the chat names. Employees see these records with their own access anyway. */
  const contactHarm = (use: ProgramActionUse, action: ProgramAction): Harm[] => {
    const inputs = edgesOf(use);
    if (employeeAgent || isVerification(action) || inputs.some((e) => e.trustedInputControlsSelection)) return [];
    const fixed = (source: string): boolean => {
      const variable = /^@variables\.(\w+)$/.exec(source.trim())?.[1];
      return variable ? program.variables[variable]?.kind === 'fixed' : /^(?:"[^"]*"|'[^']*'|-?\d+(?:\.\d+)?|true|false|none)$/i.test(source.trim());
    };
    /** Filled by what someone says. A variable that an action fills can hold something the chat never showed. */
    const typed = (source: string): boolean => {
      const variable = /@variables\.(\w+)/.exec(source)?.[1];
      return !variable || program.effects.every((e) => e.var !== variable || !e.value.includes('@'));
    };
    const details = contacts.of(
      {
        action,
        chosenInChat: inputs.some((e) => e.trusted !== true && !fixed(e.source)),
        trustedInputs: inputs.filter((e) => e.trusted === true).map((e) => e.arg),
        typedInputs: inputs.filter((e) => e.trusted !== true && typed(e.source)).map((e) => e.arg),
        openQueries: inputs[0]?.openQueries,
      },
      (results) => seenIn(use, action, results).flatMap((s) => s.values)
    );
    return details.length > 0 ? [{ does: `returns contact details of anyone it is asked for (${details.slice(0, 4).join(', ')})`, contact: true }] : [];
  };

  const readers = new Map<string, Reader[]>();
  for (const { use, action, results } of reads) {
    const own = !employeeAgent && edgesOf(use).some((e) => e.trustedInputControlsSelection);
    const note = (topic: string, values: Value[]): void => {
      const found = values.flatMap((v) => [...v.text.values()]);
      const unread = unique(values.flatMap((v) => [...v.unread]));
      if (found.length + unread.length > 0) readers.set(topic, [...(readers.get(topic) ?? []), { use, sources: found, unread, own }]);
    };
    for (const { topic, values } of seenIn(use, action, results)) note(topic, values);
  }

  const findings: Finding[] = [];
  const gaps: AuditGap[] = [];
  for (const [topic, reading] of readers) {
    const unknown = new Map<ProgramAction, string>();
    const harmful = program.actionUses
      .filter((use) => topicOf(use) === topic && canSteer(use))
      .flatMap((use) => {
        const action = definitionOf(program, use);
        if (!action || action.type === 'use' || action.type.startsWith('utils.')) return [];
        const confirmed = confirmation(action, use);
        if (confirmed === 'yes') return [];
        const readsOnlyOwn = edgesOf(use).some((e) => e.trustedInputControlsSelection || e.limitedToSignedInUser);
        const { found, unread } = harmFinder.of(action, readsOnlyOwn, employeeAgent);
        const harms = found.length > 0 ? found : contactHarm(use, action);
        // The part that could not be read might do more than look someone up
        if (found.length === 0 && unread) unknown.set(action, unread);
        return harms.length > 0 ? [{ use, action, harms, confirmed }] : [];
      });
    for (const [action, label] of unknown) {
      const others = unique(reading.filter((r) => definitionOf(program, r.use) !== action).map((r) => `'${r.use.action}'`));
      if (others.length === 0) continue;
      gaps.push({
        layer: 'taint',
        reason: `Action '${action.name}' in topic '${topic}' uses ${label}, which could not be read, so it is not known whether text returned by ${others.join(', ')} can steer it into a change`,
      });
    }
    // An action can't be steered by text that only it returns
    const pairs = reading.filter((r) => harmful.some((h) => h.action !== definitionOf(program, r.use)));
    if (pairs.length === 0) continue;

    const withText = pairs.filter((r) => r.sources.length > 0);
    for (const r of pairs) {
      for (const label of r.unread) {
        gaps.push({
          layer: 'taint',
          reason: `Action '${r.use.action}' in topic '${topic}' returns data from ${label}, so it is not known whether customer-written text can reach ${unique(harmful.map((h) => `'${h.use.action}'`)).join(', ')}`,
        });
      }
    }
    if (withText.length === 0) continue;

    const steered = harmful.filter((h) => withText.some((r) => definitionOf(program, r.use) !== h.action));
    // Contact lookups never raise the rating, also not through the texts that only they pair up with
    const weighed = steered.filter((h) => h.harms.some((x) => !x.contact));
    const serious = weighed.some((h) => !h.confirmed && h.harms.some((x) => !x.minor));
    const outsider = withText.some(
      (r) => !r.own && r.sources.some((s) => s.author === 'customer') && weighed.some((h) => h.action !== definitionOf(program, r.use))
    );
    const read = unique(withText.map((r) => `${r.use.action} returns ${unique(r.sources.map((s) => `${s.object}.${s.field}`)).slice(0, 5).join(', ')}`));
    const does = unique(steered.map((h) => `${h.use.action} ${unique(h.harms.map((x) => x.does)).slice(0, 4).join(' and ')}`));
    const notes = [
      ...(withText.every((r) => r.sources.every((s) => s.author === 'possible')) ? ['it is not certain that customers write this text'] : []),
      ...(withText.every((r) => r.own) ? ['the text is limited to the verified customer’s own records'] : []),
      ...(steered.some((h) => h.confirmed) ? ['the model records the confirmation itself, so the text could steer that too'] : []),
    ];
    const actions = unique(steered.map((h) => h.use.action));
    const lookups = unique(steered.filter((h) => h.harms.every((x) => x.contact)).map((h) => h.use.action));
    const limit = lookups.length > 0 ? `Limit ${lookups.join(', ')} to the verified customer’s own record, or return only what the agent needs. ` : '';
    findings.push({
      ruleId: 'INJ-001',
      layer: 'taint',
      severity: serious && outsider ? 'high' : 'medium',
      title: `Customer-written text can steer ${actions.join(', ')} in '${topic}'`,
      location: `${program.file}:${withText[0].use.line}`,
      file: program.file,
      line: withText[0].use.line,
      evidence: `In topic '${topic}', ${read.join('; ')}. In the same topic, ${does.join('; ')}, with no confirmation that Salesforce enforces${notes.length > 0 ? ` (${notes.join('; ')})` : ''}`,
      remediation: `${limit}${limit ? 'Otherwise, move' : 'Move'} ${actions.join(', ')} to a topic that does not read this text, or set \`require_user_confirmation: True\` on each. Also check limits and ownership in the code behind them, because the text can ask for anything the action allows.`,
      metadata: { topic, readers: unique(withText.map((r) => r.use.action)), actions, sources: unique(withText.flatMap((r) => r.sources.map((s) => `${s.object}.${s.field}`))) },
    });
  }
  return { findings, gaps };
}
