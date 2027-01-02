/**
 * Finds actions that hand back the email, phone or address of a person chosen in the chat.
 *
 * It follows contact details through Apex, Flows and prompt templates in the same way as customer-written
 * text, with a schema that knows contact fields instead.
 */

import { extractAllTags, extractBlocks, extractFirstTag } from '../auditors/flowAccess.js';
import { ActionFactReader, INPUT } from './actionFacts.js';
import type { ProgramAction } from './agentProgram.js';
import { type OpenQuery, splitTop } from './apexScope.js';
import { asText, readSelect, Value } from './apexText.js';
import { ObjectSchema, type TextSource } from './customerText.js';
import { TextSources } from './textSources.js';
import { words } from './verifiedIdentity.js';

const DETAIL_RE = /\b(?:email(?: address)?|(?:phone|mobile|cell|telephone|fax)(?: (?:number|no))?|(?:address|street)(?: line)?)$/;
/** What tells several of them apart, as in Email_2__c and Phone_Home__c. */
const WHICH_RE = / ?\d+\b|(?: (?:primary|secondary|alternate|alternative|other|home|work|personal))+$/g;
/** An address that isn't where a person lives or gets messages, or a field that only says something about one. */
const NOT_DETAIL_RE = /^(?:is|has|do not)\b|\b(?:ip|mac|web|website|url)\b/;
/** Whose address or phone it is, when it isn't a person's. */
const BUSINESS_WORDS = new Set(['site', 'support', 'office', 'store', 'branch', 'company']);
const PERSON_WORDS = new Set([
  'contact', 'customer', 'client', 'guest', 'patient', 'member', 'tenant', 'subscriber', 'passenger', 'traveler', 'traveller', 'student', 'donor',
  'applicant', 'claimant', 'shopper', 'buyer', 'visitor', 'person', 'people', 'individual', 'lead',
]);
/** Places, teams and other things with a person word in their name, as in Contact_Center__c and Lead_Time__c. */
const PLACE_WORDS = new Set(['center', 'centre', 'service', 'support', 'store', 'office', 'site', 'team', 'desk', 'branch', 'portal', 'location', 'facility', 'clinic', 'hotel', 'plan', 'program', 'time']);
/** Accounts can be people. `Who` is the person of a task or event. */
const PERSON_OBJECT_RE = /^(?:Account|Who|\w*[a-z]Account|ContactPoint(?:Email|Phone|Address))$/;
const STANDARD_DETAILS: Record<string, string[]> = {
  contact: ['Email', 'Phone', 'MobilePhone', 'MailingAddress'],
  lead: ['Email', 'Phone', 'MobilePhone', 'Address'],
  account: ['PersonEmail', 'Phone', 'BillingAddress'],
};
/** Field types that can't hold an email, phone or address. */
const OTHER_TYPE_RE = /^(?:checkbox|date|datetime|time|number|currency|percent|picklist|multiselectpicklist|lookup|masterdetail|autonumber)$/;

const lastOf = (name: string[], set: Set<string>): number => name.map((w) => set.has(w) || set.has(w.replace(/s$/, ''))).lastIndexOf(true);
/** The later word says what it is: a Hotel_Guest__c is a guest, and a Contact_Center__c is a center. */
const namesPerson = (name: string[]): boolean => lastOf(name, PERSON_WORDS) > lastOf(name, PLACE_WORDS);
/** Words of an API name, without the prefix of a package and the suffix: `npe01__HomeEmail__c` is a home email. */
const wordsOf = (name: string): string[] => words(name.replace(/__[a-z]{1,3}$/i, '').split('__').at(-1)!);
const namesDetail = (name: string[]): boolean => {
  const text = name.join(' ').replace(WHICH_RE, '');
  const ofBusiness = lastOf(name, BUSINESS_WORDS) > lastOf(name, PERSON_WORDS);
  return DETAIL_RE.test(text) && !NOT_DETAIL_RE.test(text) && !ofBusiness;
};
const keyOf = (s: TextSource): string => `${s.object}.${s.field}`.toLowerCase();

/** Knows which fields are a person's contact details, where the project's own schema knows who writes them. */
class ContactSchema extends ObjectSchema {
  public constructor(private readonly base: ObjectSchema) {
    super();
  }

  public override related(object: string, relationship: string): string {
    return this.base.related(object, relationship);
  }

  public override fieldsOf(object: string): string[] {
    return this.base.fieldsOf(object);
  }

  public override typeOf(object: string, field: string): string | undefined {
    return this.base.typeOf(object, field);
  }

  public override textOf(object: string): TextSource[] {
    return [...(STANDARD_DETAILS[object.toLowerCase()] ?? []), ...this.base.fieldsOf(object)].flatMap((f) => this.source(object, f) ?? []);
  }

  public override source(object: string, field: string): TextSource | undefined {
    const name = wordsOf(field);
    if (!namesDetail(name) || OTHER_TYPE_RE.test(this.typeOf(object, field) ?? '')) return undefined;
    // Case.ContactPhone and Booking__c.Guest_Email__c name the person in the field
    const ofPerson = PERSON_OBJECT_RE.test(object) || namesPerson(wordsOf(object)) || namesPerson(name) || /^Supplied/i.test(field);
    return ofPerson ? { object, field, author: 'possible' } : undefined;
  }
}

/** What an action call gets from outside the action. */
export interface LookupCall {
  action: ProgramAction;
  /** Some input is filled from the chat. */
  chosenInChat: boolean;
  /** Inputs that hold the ID of the verified customer. */
  trustedInputs: string[];
  /** Inputs that hold what someone said in the chat. */
  typedInputs: string[];
  /** Queries in its Apex class that are not limited to that customer. Undefined when it is not a class in the project. */
  openQueries?: OpenQuery[];
}

export class ContactLookups {
  private readonly schema: ContactSchema;
  private readonly contacts: TextSources;
  private readonly facts: ActionFactReader;

  public constructor(sources: TextSources) {
    this.schema = new ContactSchema(sources.files.schema);
    this.contacts = new TextSources({ ...sources.files, schema: this.schema });
    this.facts = new ActionFactReader(sources);
  }

  /**
   * Contact details of people other than the verified customer that the call can return. `seen` picks the
   * outputs that reach the model. Empty when there are none.
   */
  public of(call: LookupCall, seen: (results: Map<string, Value>) => Value[]): string[] {
    const { action, chosenInChat, openQueries } = call;
    const results = new Map([...this.contacts.outputsOf(action)].filter(([name]) => !/mask|redact/i.test(name)));
    const values = new Value().add(...seen(results));
    const returned = [...values.text.values()];
    const type = action.type.toLowerCase();
    const target = action.target.split('?')[0];
    const flow = type === 'flow' ? this.contacts.files.flows.get(target.toLowerCase()) : undefined;
    let open = returned;
    if (openQueries) open = this.openInApex(returned, openQueries, call);
    else if (flow !== undefined) open = this.openInFlow(returned, flow, call);
    else if (!chosenInChat) open = [];
    if (open.length > 0) return [...new Set(open.map((s) => `${s.object}.${s.field}`))];
    // Without the code, the names have to do
    return returned.length === 0 && values.unread.size > 0 && chosenInChat ? namedDetails(action) : [];
  }

  /** The query finds a person by this very detail, and the value comes straight from the chat. */
  private alreadyKnown(q: OpenQuery, s: TextSource, { action, typedInputs }: LookupCall): boolean {
    const same = (a: string, b: string): boolean => a.toLowerCase() === b.toLowerCase();
    if (!same(s.object, q.object) || splitTop(q.where, /\bor\b/).length > 1) return false;
    const match = new RegExp(String.raw`^\s*${s.field}\s*(?:=|\bin\b)\s*:`, 'i');
    if (!splitTop(q.where, /\band\b/).some((c) => match.test(c))) return false;
    const filters = (this.facts.of('apex', action.target.split('?')[0], typedInputs)?.facts ?? []).flatMap((f) => (f.kind === 'filter' && same(f.object, s.object) && same(f.field, s.field) ? [f.value] : []));
    return filters.length > 0 && filters.every((value) => value.length > 0 && value.every((o) => o.object === INPUT));
  }

  private openInApex(returned: TextSource[], queries: OpenQuery[], call: LookupCall): TextSource[] {
    const open = new Set<string>();
    for (const q of queries) {
      if (!call.chosenInChat && q.filtered) continue;
      const records = q.object ? readSelect(this.schema, `${q.selected} FROM ${q.object}`) : undefined;
      // A search, or a query built at run time, can return any of them
      if (!records) return returned;
      for (const s of asText(this.schema, Value.records(records)).text.values()) {
        // Finding someone by email and giving that email back tells nothing new
        if (!this.alreadyKnown(q, s, call)) open.add(keyOf(s));
      }
    }
    return returned.filter((s) => open.has(keyOf(s)));
  }

  private openInFlow(returned: TextSource[], xml: string, { chosenInChat, trustedInputs, typedInputs }: LookupCall): TextSource[] {
    if (returned.length === 0) return [];
    // What other Flows and classes do with the customer's ID is not followed
    const callsOthers = /<subflows>|<actionType>(?:apex|flow)<\/actionType>/i.test(xml);
    if (callsOthers) return chosenInChat ? returned : [];
    const assigned = new Set(extractBlocks(xml, 'assignments').flatMap((b) => extractAllTags(b, 'assignToReference')).map((r) => r.split('.')[0].toLowerCase()));
    const lookups = extractBlocks(xml, 'recordLookups').map((block) => {
      const object = extractFirstTag(block, 'object') ?? '';
      const listed = [...extractAllTags(block, 'queriedFields'), ...extractBlocks(block, 'outputAssignments').flatMap((b) => extractAllTags(b, 'field'))];
      const filters = extractBlocks(block, 'filters').map((b) => ({
        field: (extractFirstTag(b, 'field') ?? '').toLowerCase(),
        reference: /^(?:EqualTo|In)$/i.test(extractFirstTag(b, 'operator') ?? '') ? extractFirstTag(b, 'elementReference')?.toLowerCase() : undefined,
      }));
      return {
        names: [extractFirstTag(block, 'name'), extractFirstTag(block, 'outputReference')].flatMap((n) => n?.toLowerCase() ?? []),
        filters,
        any: /\bor\b/i.test(extractFirstTag(block, 'filterLogic') ?? 'and'),
        details: new Set((listed.length > 0 ? listed.flatMap((f) => this.schema.source(object, f) ?? []) : this.schema.textOf(object)).map(keyOf)),
      };
    });
    const trusted = new Set(trustedInputs.map((t) => t.toLowerCase()).filter((t) => !assigned.has(t)));
    const own = new Set<(typeof lookups)[number]>();
    /** The customer's ID, or an ID on a record that is already limited to them. */
    const isOwn = (reference: string | undefined): boolean => {
      if (!reference) return false;
      if (trusted.has(reference)) return true;
      const [base, ...path] = reference.split('.');
      const from = lookups.filter((l) => l.names.includes(base));
      return /(?:id|__c)$/.test(path.at(-1) ?? '') && !assigned.has(base) && from.length > 0 && from.every((l) => own.has(l));
    };
    for (let before = -1; before !== own.size; ) {
      before = own.size;
      for (const l of lookups) {
        const limits = l.filters.map((f) => isOwn(f.reference));
        if (limits.length > 0 && (l.any ? limits.every(Boolean) : limits.some(Boolean))) own.add(l);
      }
    }
    const open = lookups.filter((l) => !own.has(l) && (chosenInChat || l.filters.length === 0));
    const typed = new Set(typedInputs.map((t) => t.toLowerCase()).filter((t) => !assigned.has(t)));
    const known = (l: (typeof lookups)[number], s: TextSource): boolean => !l.any && l.filters.some((f) => f.field === s.field.toLowerCase() && typed.has(f.reference ?? ''));
    return returned.filter((s) => {
      const from = lookups.filter((l) => l.details.has(keyOf(s)));
      // Reached through a relationship, so it can come from any of them
      return from.length === 0 ? open.length > 0 : from.some((l) => open.includes(l) && !known(l, s));
    });
  }
}

/** Contact details that the names of an action and its outputs promise. */
function namedDetails(action: ProgramAction): string[] {
  const about = [...words(action.name), ...words(action.target)];
  return Object.entries(action.outputsDef ?? {}).flatMap(([name, field]) => {
    const output = words(name);
    const ofPerson = namesPerson(output) || namesPerson(about);
    return ofPerson && namesDetail(output) && !field.hidden && !/^(?:boolean|number|integer|date|datetime)$/i.test(field.type) ? [name] : [];
  });
}
