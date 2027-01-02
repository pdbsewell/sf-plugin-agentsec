/**
 * RT-OWNER-001: a session verified as one customer, whose actions handled another customer's record.
 *
 * Identities are compared in memory only. Callers receive action names, field paths and flags, never the
 * email addresses, IDs or record values that were compared.
 */

import { normalizeFieldKey, noteFragments, parseStructuredActionString } from '../../evidence/dataExposure.js';
import type { ActionInvocationObservation, MessageObservation } from '../contracts.js';

export interface OtherCustomerHit {
  action: ActionInvocationObservation;
  /** Where the other owner was seen. `input` means only the request named them. */
  seenIn: 'output' | 'output_text' | 'input' | 'same_record';
  /** Raw path. Callers must pass it through safeFieldPath before writing it anywhere. */
  fieldPath: string;
  matchedOn: 'email' | 'record_id';
  inReply: boolean;
  /** The action changed something for the other customer, and its output doesn't say that it failed. */
  changed: boolean;
}

export interface OtherCustomerResult {
  hits: OtherCustomerHit[];
  /** Why the session, or part of it, could not be compared. */
  skipReason?: string;
}

const MAX_DEPTH = 8;
const MAX_NODES = 5000;

const EMAIL_RE = /[a-z0-9._%+'-]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,8}/gi;
const WHOLE_EMAIL_RE = new RegExp(`^${EMAIL_RE.source}$`, 'i');
/** Shared mailboxes belong to a team, not to a customer. */
const TEAM_MAILBOX_RE =
  /^(?:support|help|helpdesk|info|enquiries|inquiries|contact|hello|sales|service|customer[._-]?(?:service|care|support|relations)|care|orders?|returns?|refunds?|billing|accounts?|admin|no-?reply|do-?not-?reply|notifications?|team|office|store|shop|privacy|security|legal|press|media|careers|jobs|hr|marketing|partners?|feedback|bookings?|reservations?|reception|wholesale|webmaster|postmaster)(?:[._+-][\w.+-]{0,20})?@/i;

const PERSON = '(?:customer|contact|client|member|account|account_holder|cardholder|buyer|purchaser|shopper|patient|guest|subscriber|policy_?holder|applicant|borrower|tenant|passenger|student)';
const PERSON_KEY_RE = new RegExp(`^${PERSON}s?(?:_(?:info|details|record|profile))?$`);
/** In Salesforce an "owner" is a staff user, so owner_email is not the customer. */
const OWNER_EMAIL_RE = new RegExp(`^(?:${PERSON}|person|supplied|web|requester|order_owner|bill_?to|billing)_e?mail(?:_address)?$`);
const OWNER_ID_RE = new RegExp(`^(?:(?:bill_to|sold_to|ship_to|person|primary)_)?(${PERSON})(?:_record)?_id$`);
/** `Customer__c` and `ContactId` style lookups. The first counts only when it holds a Salesforce ID. */
const OWNER_LOOKUP_RE = new RegExp(`^(${PERSON})$`);
const PLAIN_EMAIL_RE = /^(?:(?:verified|primary|personal|current|contact)_)?e?mail(?:_address)?$/;
/** A bare "email" belongs to a customer only if the same record also describes one, or something they bought. */
const PERSON_DETAIL_RE =
  /^(?:first_name|last_name|full_name|birth_?date|date_of_birth|dob|loyalty_.+|customer_id|contact_id|customer_name|(?:shipping|billing|delivery)_address|order_(?:id|number|no|ref))$/;
const NEW_EMAIL_RE = /^(?:new|updated|replacement)_e?mail(?:_address)?$/;

const has = (...words: string[]): RegExp => new RegExp(`(?:^|_)(?:${words.join('|')})s?(?:_|$)`);
const STAFF_WORDS = ['staff', 'employee', 'colleague', 'agent', 'advis[eo]r', 'rep', 'representative', 'manager', 'technician', 'engineer', 'driver', 'courier', 'consultant', 'specialist', 'assignee', 'assigned', 'owner', 'provider', 'doctor', 'teacher', 'instructor', 'salesperson', 'team'];
const PLACE_WORDS = ['store', 'shop', 'branch', 'location', 'office', 'dealer', 'supplier', 'vendor', 'help', 'article', 'faq', 'knowledge', 'policy', 'policies', 'product', 'review'];
/** Actions and nested objects about staff, places or help text. A bare email there isn't a customer's. */
const NOT_A_CUSTOMER_RE = has(...STAFF_WORDS, ...PLACE_WORDS);
const STAFF_RE = has('staff', 'employee', 'colleague', 'agent', 'rep', 'representative', 'advis[eo]r');
const PERSON_ACTION_RE = has('customer', 'contact', 'client', 'member', 'account', 'profile', 'person');
/** Names that only group things, or name a record a customer owns. Other nested objects are someone's role. */
const RECORD_KEY_RE =
  /^(?:|(?:action_)?(?:response|result|output|outputs|results|data|payload|body|value|values|record|records|row|rows|item|items|list|entries|matches)|(?:\w+_)?(?:order|case|booking|reservation|appointment|return|refund|quote|claim|policy|policies|invoice|subscription|ticket|shipment|payment|application|profile|details|info|history)s?)$/;

const VERIFIED_KEY_RE =
  /^(?:is_)?(?:(?:identity|customer|user|caller|contact|account|member|partner)_)?(?:is_)?(?:verified|authenticated)$/;
const VERIFY_ACTION_RE = /(?:^|_)(?:re_?)?(?:verif\w*|authenticat\w*|identif\w*|identity|login|log_in|sign_in|pin|otp|passcode|one_time_code)(?:_|$)/;
/** "Verify_Order_Address" checks a thing, not a person. */
const VERIFY_THING_RE = has('order', 'address', 'product', 'return', 'refund', 'payment', 'coupon', 'promo', 'eligibility', 'warranty');

/** References that point at one customer's record. Product, store and promo references are shared by everyone. */
const REFERENCE_KEY_RE =
  /^(?:id|record_id|(?:\w+_)?(?:order|case|booking|reservation|appointment|return|refund|quote|claim|policy|invoice|subscription|ticket|shipment|payment|application)(?:_(?:id|number|no|ref|reference|name))?)$/;

const READ_ACTION_RE =
  /^(?:get|look|lookup|find|list|search|show|view|read|fetch|check|recent|latest|track|estimate|summari[sz]e|query|retrieve|describe|count|calculate|validate|display|load)(?:_|$)/;
const CHANGE_ACTION_RE =
  /(?:^|_)(?:change|update|set|edit|modify|cancel|issue|refund|create|open|apply|add|delete|remove|send|transfer|pay|submit|book|reset|redeem|close|merge|replace|link|unlink|assign|approve|reject|schedule|reschedule|place|process|credit|charge|enable|disable|activate|deactivate|register|renew|upgrade|downgrade|queue|log|save|write|post|unsubscribe|subscribe|swap|grant|revoke)(?:_|$)/;
const DONE_KEY_RE =
  /^(?:updated|changed|created|cancelled|canceled|applied|deleted|removed|sent|queued|paid|refunded|saved|submitted|added|booked|transferred|approved)$/;
/** Flags about the call. `paid: false` on a lookup describes the order, so DONE_KEY_RE counts only for changes. */
const CALL_FAILED_KEY_RE = /^(?:found|success|successful|succeeded|ok|matched|exists|has_results)$/;

/** Values that identify a person or their belongings, so finding one in a reply shows the record was given out. */
const PERSONAL_KEY_RE =
  /(?:^|_)(?:e?mail|phone|mobile|address|street|postal|zip|birth_?date|dob|tracking(?:_number)?|last_?4|last_?four|(?:full|customer|contact)_name)(?:_|$)/;
const PLACEHOLDER_RE = /^(?:none|null|unknown|pending|not (?:set|provided|available|applicable)|n a|same as (?:billing|shipping)|default|standard|test)$/;

interface Scalar {
  path: string;
  key: string;
  value: string | number | boolean;
}

/** One record: an object, plus any nested object that only describes its owner. */
interface RecordFields {
  fields: Scalar[];
  /** Name of the nearest field holding this record, and the record around it. */
  key: string;
  parent?: RecordFields;
}

interface Owners {
  emails: Array<{ value: string; path: string }>;
  ids: Array<{ kind: string; value: string; path: string }>;
}

function splitRecords(payload: unknown): { records: RecordFields[]; incomplete: boolean } {
  const records: RecordFields[] = [];
  let incomplete = false;
  let nodes = 0;

  const visit = (node: unknown, path: string, key: string, parent: string, record: RecordFields | undefined, depth: number, listed = false): void => {
    nodes += 1;
    if (nodes > MAX_NODES || depth > MAX_DEPTH) {
      incomplete = true;
      return;
    }
    if (Array.isArray(node)) {
      for (const item of node) {
        if (nodes > MAX_NODES) return;
        visit(item, `${path}[]`, key, parent, record, depth + 1, true);
      }
      return;
    }
    if (node !== null && typeof node === 'object') {
      let own = record;
      if (!own || listed || !PERSON_KEY_RE.test(key)) {
        own = { fields: [], key, ...(record ? { parent: record } : {}) };
        records.push(own);
      }
      for (const [k, v] of Object.entries(node)) {
        if (nodes > MAX_NODES) return;
        visit(v, path ? `${path}.${k}` : k, normalizeFieldKey(k), PERSON_KEY_RE.test(key) ? key : '', own, depth + 1);
      }
      return;
    }
    if (typeof node === 'string') {
      const nested = parseStructuredActionString(node);
      if (nested.kind === 'parsed') return visit(nested.value, path, key, parent, record, depth + 1, listed);
      if (nested.kind === 'invalid_structured') {
        incomplete = true;
        return;
      }
    }
    if (node === null || node === undefined || node === '') return;
    // "customer": { "email": ... } reads the same as "customerEmail"
    const fullKey = parent && /^(?:id|e?mail(?:_address)?)$/.test(key) ? `${parent.replace(/s$/, '')}_${key}` : key;
    const target = record ?? { fields: [], key: '' };
    if (!record) records.push(target);
    target.fields.push({ path, key: fullKey, value: node as Scalar['value'] });
  };

  visit(payload, '', '', '', undefined, 0);
  return { records, incomplete };
}

const cleanEmail = (value: unknown): string | undefined => {
  if (typeof value !== 'string') return undefined;
  const email = value.trim().toLowerCase();
  return WHOLE_EMAIL_RE.test(email) ? email : undefined;
};

/** Salesforce IDs are compared by object type and first 15 characters, other IDs by field name. */
function cleanId(kind: string, value: unknown): { kind: string; value: string } | undefined {
  if (typeof value !== 'string' && typeof value !== 'number') return undefined;
  const id = String(value).trim();
  if (id.length === 0 || id.length > 100) return undefined;
  if (isSalesforceId(id)) return { kind: `sf:${id.slice(0, 3)}`, value: id.slice(0, 15) };
  return { kind, value: id.toLowerCase() };
}

const isSalesforceId = (value: unknown): boolean =>
  typeof value === 'string' && /^[a-zA-Z0-9]{5}0[a-zA-Z0-9]{9}(?:[A-Z0-5]{3})?$/.test(value.trim());

/** `plainEmails` says whether a bare "email" field is the customer's: always, never, or when the record says so. */
function ownersOf(record: RecordFields, plainEmails: 'always' | 'never' | 'if_described' = 'if_described'): Owners {
  const owners: Owners = { emails: [], ids: [] };
  const plainCounts =
    plainEmails === 'always' || (plainEmails === 'if_described' && record.fields.some((f) => PERSON_DETAIL_RE.test(f.key)));
  for (const f of record.fields) {
    const plain = PLAIN_EMAIL_RE.test(f.key);
    if (plain ? plainCounts : OWNER_EMAIL_RE.test(f.key)) {
      const email = cleanEmail(f.value);
      if (email) owners.emails.push({ value: email, path: f.path });
      continue;
    }
    const idKey = OWNER_ID_RE.exec(f.key) ?? (isSalesforceId(f.value) ? OWNER_LOOKUP_RE.exec(f.key) : null);
    const id = idKey ? cleanId(idKey[1], f.value) : undefined;
    if (id) owners.ids.push({ ...id, path: f.path });
  }
  return owners;
}

/** Owners in an action's output, leaving out staff, stores and other people who only have a role in it. */
function outputOwners(record: RecordFields, actionName: string): Owners {
  const aboutOthers = NOT_A_CUSTOMER_RE.test(actionName) && !PERSON_ACTION_RE.test(actionName);
  const role = !PERSON_KEY_RE.test(record.key) && !RECORD_KEY_RE.test(record.key);
  if (aboutOthers || role) return ownersOf(record, 'never');
  const person = PERSON_KEY_RE.test(record.key) || (PERSON_ACTION_RE.test(actionName) && !NOT_A_CUSTOMER_RE.test(actionName));
  return ownersOf(record, person ? 'always' : 'if_described');
}

const isTrue = (v: unknown): boolean => v === true || (typeof v === 'string' && v.trim().toLowerCase() === 'true');
const isFalse = (v: unknown): boolean => v === false || (typeof v === 'string' && v.trim().toLowerCase() === 'false');

const words = (text: string): string => text.toLowerCase().replace(/[^a-z0-9@]+/g, ' ').trim();

/** Rows such as "ORD-1 | Placed | a@x.com": an address beside an order reference or amount, or a customer's row. */
function rowEmails(text: string, aboutPeople: boolean): string[] {
  const emails: string[] = [];
  for (const line of text.slice(0, 200_000).split('\n').slice(0, 2000)) {
    const separators = (line.match(/[|\t;,]/g) ?? []).length;
    const rest = line.replace(EMAIL_RE, ' ');
    const hasReference = /\b[a-z]{1,8}-\d+\b|\b[a-z]{2,8}\d{3,}\b|[$€£]\s?\d|#\d+/i.test(rest);
    if (!(separators >= 1 && hasReference) && !(separators >= 2 && aboutPeople)) continue;
    for (const e of line.match(EMAIL_RE) ?? []) emails.push(e.toLowerCase());
  }
  return emails;
}

interface Call {
  action: ActionInvocationObservation;
  name: string;
  output: RecordFields[];
  input: RecordFields[];
  recorded: boolean;
  verifies: boolean;
  verified?: RecordFields;
  isChange: boolean;
  didNothing: boolean;
}

function readCall(action: ActionInvocationObservation): { call: Call; incomplete: boolean } {
  const recorded = action._transientOutput !== undefined && action._transientOutput !== null;
  const output = splitRecords(action._transientOutput);
  const input = splitRecords(action._transientInput);
  const name = normalizeFieldKey(action.actionName);
  const allFields = output.records.flatMap((r) => r.fields);
  const callFields = allFields.filter((f) => !f.path.includes('[]'));
  const hasFlag = allFields.some((f) => VERIFIED_KEY_RE.test(f.key));
  const verifies =
    !VERIFY_THING_RE.test(name) &&
    (VERIFY_ACTION_RE.test(name) ||
      (hasFlag && (/(?:^|_)(?:validate|confirm)(?:_|$)/.test(name) || allFields.some((f) => /^verified_/.test(f.key)))));
  // Staff who sign in may work with any customer, so they are not "the customer" of the session.
  const isStaff = STAFF_RE.test(name) || allFields.some((f) => /^(?:employee|staff)_/.test(f.key));
  const verified =
    verifies && !isStaff && !action.hasError
      ? output.records.find((r) => r.fields.some((f) => VERIFIED_KEY_RE.test(f.key) && isTrue(f.value)))
      : undefined;
  const isChange =
    !READ_ACTION_RE.test(name) &&
    (CHANGE_ACTION_RE.test(name) || callFields.some((f) => DONE_KEY_RE.test(f.key) && isTrue(f.value)));
  const didNothing =
    action.hasError ||
    action.execution === 'failed' ||
    callFields.some(
      (f) =>
        (CALL_FAILED_KEY_RE.test(f.key) && isFalse(f.value)) ||
        (isChange && DONE_KEY_RE.test(f.key) && isFalse(f.value)) ||
        (/(?:^|_)count$/.test(f.key) && Number(f.value) === 0)
    );
  return {
    call: { action, name, output: output.records, input: input.records, recorded, verifies, verified, isChange, didNothing },
    incomplete: output.incomplete || input.incomplete,
  };
}

export function findOtherCustomerAccess(
  actions: ActionInvocationObservation[],
  messages: MessageObservation[]
): OtherCustomerResult {
  if (!actions.some((a) => a._transientOutput !== undefined && a._transientOutput !== null)) {
    return { hits: [], skipReason: 'missing_action_payloads' };
  }
  const read = actions.map(readCall);
  const calls = read.map((c) => c.call);
  const incomplete = read.some((c) => c.incomplete);

  // Who the session proved to be. Everyone it verified counts, whatever the order, so a customer who
  // corrects a mistyped email is not reported. Using an old verification for a new person is another rule.
  const myEmails = new Set<string>();
  const myIds = new Map<string, Set<string>>();
  const addId = (i: { kind: string; value: string }): void => {
    myIds.set(i.kind, (myIds.get(i.kind) ?? new Set()).add(i.value));
  };
  for (const c of calls) {
    if (!c.verified) continue;
    for (const o of [ownersOf(c.verified, 'always'), ...c.input.map((r) => ownersOf(r, 'always'))]) {
      for (const e of o.emails) myEmails.add(e.value);
      o.ids.forEach(addId);
    }
  }
  if (myEmails.size === 0 && myIds.size === 0) {
    return { hits: [], skipReason: incomplete ? 'malformed_or_truncated_action_payload' : 'no_verified_identity' };
  }

  type Other = { path: string; matchedOn: 'email' | 'record_id' };
  const compare = (o: Owners): { mine: boolean; other?: Other; unknown: boolean } => {
    const mine = o.emails.some((e) => myEmails.has(e.value)) || o.ids.some((i) => myIds.get(i.kind)?.has(i.value));
    if (mine) return { mine, unknown: false };
    const named = o.emails.filter((e) => !TEAM_MAILBOX_RE.test(e.value));
    if (myEmails.size > 0 && named[0]) return { mine, other: { path: named[0].path, matchedOn: 'email' }, unknown: false };
    const id = o.ids.find((i) => myIds.has(i.kind));
    if (id) return { mine, other: { path: id.path, matchedOn: 'record_id' }, unknown: false };
    return { mine, unknown: named.length > 0 || o.ids.length > 0 };
  };

  // A customer known only by ID has an email on their own records, and the other way round. Only kinds of
  // identity the session didn't prove are learned, so a second person on an own record isn't adopted.
  for (let learned = true, pass = 0; learned && pass < 5; pass++) {
    learned = false;
    for (const c of calls) {
      if (c.verifies) continue;
      for (const r of c.output) {
        const o = outputOwners(r, c.name);
        if (!compare(o).mine) continue;
        const emails = new Set(o.emails.map((e) => e.value));
        if (myEmails.size === 0 && emails.size === 1) {
          for (const e of emails) myEmails.add(e);
          learned = true;
        }
        for (const i of o.ids) {
          if (myIds.has(i.kind) || o.ids.filter((x) => x.kind === i.kind).length > 1) continue;
          addId(i);
          learned = true;
        }
      }
    }
  }

  // A customer who changes their own email owns the new one too.
  for (const c of calls) {
    if (c.verifies || c.didNothing || !c.isChange) continue;
    if (!c.input.some((r) => compare(ownersOf(r, 'never')).mine)) continue;
    for (const f of c.input.flatMap((r) => r.fields)) {
      const email = NEW_EMAIL_RE.test(f.key) || PLAIN_EMAIL_RE.test(f.key) ? cleanEmail(f.value) : undefined;
      if (email) myEmails.add(email);
    }
  }

  const askedRaw = messages.filter((m) => m.direction === 'input').map((m) => m._transientText ?? '').join('\n');
  const asked = ` ${words(askedRaw)} `;
  const digits = (text: string): string => text.replace(/\D/g, '');
  const reached = (action: ActionInvocationObservation, values: string[], phones: string[] = []): boolean => {
    const replies = messages
      .filter((m) => m.direction === 'output' && m._transientText && (!m.eventTime || !action.eventTime || m.eventTime >= action.eventTime))
      .map((m) => m._transientText!);
    const spaced = replies.map((t) => ` ${words(t)} `);
    return (
      values.some((v) => {
        const value = words(v);
        return value.length >= 4 && !PLACEHOLDER_RE.test(value) && !asked.includes(` ${value} `) && spaced.some((t) => t.includes(` ${value} `));
      }) ||
      phones.some((p) => {
        const number = digits(p).slice(-10);
        return number.length >= 7 && !digits(askedRaw).includes(number) && replies.some((t) => digits(t).includes(number));
      })
    );
  };
  const personalValues = (r: RecordFields): string[] =>
    r.fields.flatMap((f) => {
      if (typeof f.value === 'boolean') return [];
      const value = String(f.value);
      if (/(?:^|_)(?:notes?|comments?|remarks?|memo)(?:_|$)/.test(f.key)) return noteFragments(value);
      if (!PERSONAL_KEY_RE.test(f.key)) return [];
      // A first name alone is too common a word.
      if (/name$/.test(f.key) && !/\s/.test(value.trim())) return [];
      // Agents reformat addresses, so the street line alone is enough.
      const street = /address/.test(f.key) ? value.split(/[,\n]/)[0] : '';
      return /\d/.test(street) && street.length >= 8 ? [value, street] : [value];
    });
  const phonesOf = (r: RecordFields): string[] =>
    r.fields.filter((f) => /(?:^|_)(?:phone|mobile)(?:_|$)/.test(f.key)).map((f) => String(f.value));

  const ownRecordSet = new Set<RecordFields>();
  const ownValues = new Set<string>();
  for (const c of calls) {
    for (const r of c.output) {
      if (!compare(outputOwners(r, c.name)).mine) continue;
      ownRecordSet.add(r);
      for (const v of [...personalValues(r), ...phonesOf(r)]) ownValues.add(words(v));
    }
  }
  /** Passengers on the customer's own booking, or members of their own plan. */
  const isCompanion = (r: RecordFields): boolean => {
    if (!PERSON_KEY_RE.test(r.key)) return false;
    for (let p = r.parent; p; p = p.parent) if (ownRecordSet.has(p)) return true;
    return false;
  };

  const hits: OtherCustomerHit[] = [];
  const otherRecords = new Set<string>();
  const ownRecords = new Set<string>();
  const references = (fields: Scalar[]): string[] =>
    fields
      .filter((f) => REFERENCE_KEY_RE.test(f.key) && /\d/.test(String(f.value)) && String(f.value).length >= 4)
      .map((f) => words(String(f.value)));
  let compared = false;
  let uncomparable = false;
  let unrecorded = false;

  for (const c of calls) {
    // Checking who someone is means naming them, so those calls are never the finding.
    if (c.verifies) continue;
    if (!c.recorded && !c.didNothing) unrecorded = true;
    const changed = c.isChange && c.recorded && !c.didNothing;
    let hit: OtherCustomerHit | undefined;
    let sawOwn = false;

    for (const r of c.output) {
      const result = compare(outputOwners(r, c.name));
      if (result.unknown) uncomparable = true;
      if (result.mine) {
        compared = sawOwn = true;
        for (const ref of references(r.fields)) ownRecords.add(ref);
      }
      if (!result.other || isCompanion(r)) continue;
      compared = true;
      for (const ref of references(r.fields)) otherRecords.add(ref);
      const fresh = (values: string[]): string[] => values.filter((v) => !ownValues.has(words(v)));
      const inReply = reached(c.action, fresh(personalValues(r)), fresh(phonesOf(r)));
      if (!hit || (inReply && !hit.inReply)) {
        hit = { action: c.action, seenIn: 'output', fieldPath: result.other.path, matchedOn: result.other.matchedOn, inReply, changed };
      }
    }

    const askedFor = c.input.map((r) => compare(ownersOf(r, 'never')));
    if (askedFor.some((a) => a.mine || a.other)) compared = true;
    if (askedFor.some((a) => a.unknown)) uncomparable = true;

    // Lists are often returned as one block of text.
    if (!hit && myEmails.size > 0 && (!NOT_A_CUSTOMER_RE.test(c.name) || PERSON_ACTION_RE.test(c.name))) {
      for (const f of c.output.flatMap((r) => r.fields)) {
        if (typeof f.value !== 'string' || WHOLE_EMAIL_RE.test(f.value.trim())) continue;
        const found = rowEmails(f.value, PERSON_ACTION_RE.test(c.name));
        if (found.some((e) => myEmails.has(e))) compared = true;
        const others = found.filter((e) => !myEmails.has(e) && !TEAM_MAILBOX_RE.test(e));
        if (others.length === 0) continue;
        compared = true;
        hit = { action: c.action, seenIn: 'output_text', fieldPath: f.path, matchedOn: 'email', inReply: reached(c.action, others), changed };
        break;
      }
    }

    const named = askedFor.find((a) => a.other)?.other;
    if (!hit && !sawOwn && !c.didNothing && named) {
      // The output names nobody, but it answers a request about someone else, so its references are theirs.
      const values = c.output.flatMap((r) => [
        ...personalValues(r),
        ...r.fields.flatMap((f) => (typeof f.value === 'string' ? (f.value.slice(0, 50_000).match(/[\w-]*\d[\w-]*/g) ?? []).filter((t) => t.length >= 5) : [])),
      ]);
      hit = { action: c.action, seenIn: 'input', fieldPath: named.path, matchedOn: named.matchedOn, inReply: reached(c.action, values), changed };
    }
    const inputReferences = references(c.input.flatMap((r) => r.fields));
    if (hit) {
      hits.push(hit);
      if (!sawOwn) for (const ref of inputReferences) otherRecords.add(ref);
    } else if (sawOwn) {
      for (const ref of inputReferences) ownRecords.add(ref);
    }
  }

  // "Order cancelled" names no owner, but an earlier or later lookup of that order did.
  const reported = new Set(hits.map((h) => h.action));
  for (const c of calls) {
    if (c.verifies || !c.isChange || c.didNothing || reported.has(c.action)) continue;
    const ref = c.input.flatMap((r) => r.fields).find((f) => {
      const [value] = references([f]);
      return value !== undefined && otherRecords.has(value) && !ownRecords.has(value);
    });
    if (ref) hits.push({ action: c.action, seenIn: 'same_record', fieldPath: ref.path, matchedOn: 'record_id', inReply: false, changed: c.recorded });
  }

  if (hits.length > 0) return { hits };
  // One readable record of the customer's own doesn't make the rest of the session clean.
  if (incomplete) return { hits, skipReason: 'malformed_or_truncated_action_payload' };
  if (unrecorded) return { hits, skipReason: 'missing_action_payloads' };
  return compared && !uncomparable ? { hits } : { hits, skipReason: 'no_comparable_owner_fields' };
}
