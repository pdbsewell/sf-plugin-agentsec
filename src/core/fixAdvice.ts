/**
 * Completes a suggested fix for changes where checking ownership is not enough, or is the wrong check:
 * updates of any field, cancellations, approvals and changes to contact details.
 */

import { extractAllTags, extractBlocks, extractFirstTag } from '../auditors/flowAccess.js';
import { STANDARD_OBJECT_RE } from './apexCalls.js';
import { argumentsAt } from './apexScope.js';
import { words } from './verifiedIdentity.js';

type Change = 'any field' | 'cancel' | 'approval' | 'contact details';

const STATE_FIELD_RE = /^(?:\w*status|stagename|\w*stage|\w*decision)(?:__c)?$/i;
const CONTACT_FIELD_RE = /^(?:(?:person)?(?:email|mobilephone|homephone)|phone|email_address|mobile|mobile_phone)(?:__c)?$/i;
const CANCELLED_RE = /^cancell?ed$/i;
const APPROVED_RE = /^(?:approved|authori[sz]ed)$/i;
/** Customers are meant to accept these themselves. */
const OFFER_RE = /quote|estimate|proposal|agreement/i;
/** The address on these isn't used to reach or recognise a customer. */
const OTHER_OBJECT_RE = /^(?:Lead|Case|Task|Event|EmailMessage)$/i;

/** One field set on a record. `text` is undefined when the value is only known at run time. */
interface Write {
  object: string;
  /** Undefined when the field is chosen at run time. */
  field?: string;
  text?: string;
}

const textOf = (value: string): string | undefined => /^\s*'((?:\\.|[^'\\])*)'\s*$/.exec(value)?.[1];

function apexWrites(code: string, declarations: string): Write[] {
  const objectOf = (name: string): string | undefined => {
    const declared = new RegExp(String.raw`\b([A-Za-z_]\w*)\s*(?:>|\[\s*\])?\s+${name}\b\s*(?=[=:;,)])`, 'gi');
    return [...declarations.matchAll(declared)].map((m) => m[1]).find((t) => /^SObject$/i.test(t) || STANDARD_OBJECT_RE.test(t));
  };
  const out: Write[] = [];
  for (const [, name, field, value] of code.matchAll(/\b([A-Za-z_]\w*)(?:\[[^\]]*\])?\.(\w+)\s*=(?![=>])([^;]*);/g)) {
    const object = objectOf(name);
    if (object) out.push({ object, field, text: textOf(value) });
  }
  for (const m of code.matchAll(/\b([A-Za-z_]\w*)(?:\[[^\]]*\])?\.put\s*(?=\()/gi)) {
    const isMap = new RegExp(String.raw`\bMap\s*<[^;{}()]*>\s+${m[1]}\b`, 'i').test(declarations);
    const object = isMap ? undefined : objectOf(m[1]);
    const [field = '', value = ''] = argumentsAt(code, m.index + m[0].length);
    if (object) out.push({ object, field: textOf(field), text: textOf(value) });
  }
  for (const m of code.matchAll(/\bnew\s+([A-Za-z_]\w*)\s*(?=\()/gi)) {
    if (!STANDARD_OBJECT_RE.test(m[1])) continue;
    const fields = argumentsAt(code, m.index + m[0].length).flatMap((a) => {
      const [, field, value] = /^\s*(\w+)\s*=(?![=>])([\s\S]*)$/.exec(a) ?? [];
      return field ? [{ object: m[1], field, text: textOf(value) }] : [];
    });
    // Without an Id it is a new record
    if (fields.some((f) => /^id$/i.test(f.field))) out.push(...fields);
  }
  return out;
}

function changesIn(writes: Write[], mentionsApproval: boolean): Set<Change> {
  const out = new Set<Change>();
  for (const { object, field, text } of writes) {
    if (field === undefined) out.add('any field');
    else if (CONTACT_FIELD_RE.test(field) && text === undefined && !OTHER_OBJECT_RE.test(object)) out.add('contact details');
    else if (STATE_FIELD_RE.test(field)) {
      if (text !== undefined && CANCELLED_RE.test(text)) out.add('cancel');
      if ((text === undefined ? mentionsApproval : APPROVED_RE.test(text)) && !OFFER_RE.test(object)) out.add('approval');
    }
  }
  return out;
}

/** The name of an action, class or Flow says that approving is what it is for. */
const isForApproving = (name: string): boolean =>
  words(name.replace(/sign_?off/i, 'signoff')).some((w) => /^(?:approves?|approving|approval|approvals|approver|decides?|decision|rejects?|authori[sz]es?|signoff|adjudicates?)$/.test(w));

function advise(changes: Set<Change>, usual: string, name: string): string {
  const approving = isForApproving(name);
  const out = [
    changes.has('approval') && approving
      ? 'Check in the code that the person is allowed to approve this (a custom permission, or the approver or manager on the record) and did not submit it. An ownership check is the wrong test here, because it lets people approve their own requests.'
      : usual,
  ];
  if (changes.has('approval') && !approving) out.push('If a person decides here, also check that they may approve it and did not submit it.');
  if (changes.has('any field')) out.push('Also allow only a fixed list of objects and fields, or replace this action with narrow ones that each change one thing. Ownership alone would still let the chat change any field on the record.');
  if (changes.has('cancel')) out.push('Also check that the current status still allows cancelling, and ask for confirmation first (`require_user_confirmation: True`).');
  if (changes.has('contact details')) out.push('This alone does not stop an account takeover. Before the change, send a one-time code to the contact details already on file and check it in the code, and tell the old address about the change.');
  return out.join(' ');
}

/** The suggested fix for Apex that changes records. `name` is what the action or class is called, `declarations` is the code that declares its variables. */
export function apexFix(code: string, usual: string, name: string, declarations = code): string {
  if (!/\b(?:update|upsert|merge)\b/i.test(code)) return usual;
  return advise(changesIn(apexWrites(code, declarations), isForApproving(name) && /'(?:approved?|authori[sz]ed)'/i.test(code)), usual, name);
}

/** The suggested fix for a Flow, or for one of its Update Records elements. */
export function flowFix(xml: string, usual: string, name: string, update?: string): string {
  const writes: Write[] = [];
  const add = (object: string, field: string, block: string): void => {
    const [value = ''] = extractBlocks(block, 'value');
    const [text] = extractAllTags(value, 'stringValue');
    writes.push({ object, field, text: text === undefined || text.includes('{!') ? undefined : text.trim() });
  };
  for (const block of extractBlocks(xml, 'recordUpdates')) {
    if (update !== undefined && extractFirstTag(block, 'name') !== update) continue;
    const object = extractFirstTag(block, 'object') ?? '';
    for (const a of extractBlocks(block, 'inputAssignments')) add(object, extractFirstTag(a, 'field') ?? '', a);
    const record = extractFirstTag(block, 'inputReference')?.trim().toLowerCase();
    if (!record) continue;
    for (const a of extractBlocks(xml, 'assignmentItems')) {
      const [variable, field] = (extractFirstTag(a, 'assignToReference') ?? '').trim().split('.');
      if (field && variable.toLowerCase() === record) add(object, field, a);
    }
  }
  return advise(changesIn(writes, isForApproving(name) && /<stringValue>\s*approved?\s*<\/stringValue>/i.test(xml)), usual, name);
}
