/**
 * Decides which fields hold text that a customer wrote, from the object, the field and the field's
 * type. Text such as a case description or a review can carry instructions for the agent that reads it.
 */

import fs from 'node:fs';
import path from 'node:path';
import { words } from './verifiedIdentity.js';

/** `customer`: written by customers. `possible`: free text on a custom object that they may have written. */
export type Authorship = 'customer' | 'possible';

/** A field that holds customer-written text, by object. */
export interface TextSource {
  object: string;
  field: string;
  author: Authorship;
  /** One of many: left out of a value that holds too many texts already. */
  minor?: boolean;
}

const STANDARD_TEXT: Record<string, string[]> = {
  case: ['Subject', 'Description', 'Comments'],
  casecomment: ['CommentBody'],
  emailmessage: ['Subject', 'TextBody', 'HtmlBody'],
  livechattranscript: ['Body', 'SupervisorTranscriptBody'],
  conversationentry: ['Message', 'MessageText'],
  lead: ['Description'],
  socialpost: ['Content', 'Headline'],
  surveyquestionresponse: ['ResponseValue', 'ResponseShortText'],
  idea: ['Title', 'Body'],
  ideacomment: ['CommentBody'],
  question: ['Title', 'Body'],
  reply: ['Body'],
  returnorder: ['Description'],
  workorder: ['Subject', 'Description'],
  serviceappointment: ['Subject', 'Description'],
};
/** Staff write here too, or only copy in what a customer sent. */
const STANDARD_POSSIBLE: Record<string, string[]> = {
  task: ['Subject', 'Description'],
  event: ['Subject', 'Description'],
  feeditem: ['Title', 'Body'],
  feedcomment: ['CommentBody'],
  attachment: ['Body'],
  contentversion: ['VersionData'],
};
/** Setup data, articles and the product catalogue, which only staff write. */
const STAFF_OBJECT_RE =
  /(?:__mdt|__kav|__ka)$|^(?:Knowledge(?:Article\w*)?|Product2|Product\w*Category|Pricebook2|PricebookEntry|EmailTemplate|Organization|RecordType|Campaign|User|BusinessHours|Holiday)$/i;
/** CaseFeed and the feeds of other objects hold the same posts as FeedItem. */
const feedOf = (object: string): string => (/\wfeed$/.test(object) ? 'feeditem' : object);
const LONG_TYPES = new Set(['longtextarea', 'html', 'textarea']);
/** These mark text for or by staff whatever else the name says. */
const INTERNAL_WORDS = new Set(['internal', 'staff', 'admin', 'canned', 'backoffice']);
/** Paperwork that employees fill in, so a request or claim about it is theirs too. */
const EMPLOYEE_WORDS = new Set(['expense', 'timesheet', 'payroll', 'pto', 'performance', 'approval', 'approver', 'leave']);
/** Decisions that staff explain. */
const DECISION_WORDS = new Set(['resolution', 'closure', 'rejection', 'denial', 'decision']);
/** Content that staff publish or set up. */
const PUBLISHED_WORDS = new Set([
  'template', 'faq', 'faqs', 'announcement', 'broadcast', 'newsletter', 'news', 'banner', 'notice', 'disclaimer', 'boilerplate', 'snippet', 'macro',
  'script', 'playbook', 'runbook', 'knowledge', 'glossary', 'config', 'configuration', 'setting', 'catalog', 'catalogue', 'debug', 'system', 'error', 'holiday',
]);
/** Staff, when they come before a word such as `Comments`. */
const STAFF_PEOPLE_WORDS = new Set(['agent', 'employee', 'manager', 'supervisor']);
/** Mostly written by staff, though customers can write about them, as in Policy_Claim__c. */
const STAFF_TOPIC_WORDS = new Set(['policy', 'policies', 'article', 'legal', 'terms', 'training', 'procedure', 'guide', 'log', 'audit']);
/** These say outright who wrote the text. */
const PEOPLE_WORDS = new Set(['customer', 'client', 'guest', 'visitor', 'patient', 'member', 'shopper', 'buyer', 'applicant', 'claimant', 'tenant', 'consumer', 'subscriber']);
/** What outsiders write about something, even about staff or published content. */
const OPINION_WORDS = new Set(['feedback', 'review', 'complaint', 'testimonial', 'enquiry', 'inquiry', 'claim', 'dispute', 'rating']);
/** What outsiders send even about employee paperwork. */
const REACTION_WORDS = new Set(['feedback', 'complaint', 'appeal', 'testimonial', 'enquiry', 'inquiry', 'dispute']);
/** What people outside the company submit. As the last word of a name, it outweighs a word for published content or a decision. */
const SUBMITTED_WORDS = new Set([
  ...OPINION_WORDS, ...REACTION_WORDS, 'comment', 'request', 'requested', 'desired', 'preferred', 'report', 'booking', 'reservation', 'application', 'registration',
  'submission', 'nomination', 'entry', 'ticket', 'incident', 'suggestion', 'appointment', 'petition', 'referral',
]);
const CONVERSATION_WORDS = new Set(['chat', 'message', 'conversation', 'email', 'transcript', 'sms']);
const CUSTOMER_WORDS = new Set([
  ...PEOPLE_WORDS, ...OPINION_WORDS, ...CONVERSATION_WORDS, 'comment', 'survey', 'answer', 'response', 'question', 'reason', 'remark', 'opinion',
  'reply', 'suggestion', 'request', 'application', 'appeal', 'incident', 'ticket', 'case', 'return', 'post',
]);
/** Forms, whose questions and introductions staff write. */
const FORM_WORDS = new Set(['survey', 'quiz', 'form', 'poll', 'questionnaire', 'assessment']);
const FORM_ANSWER_WORDS = new Set(['answer', 'response', 'comment', 'feedback', 'remark', 'reply', 'suggestion', 'complaint']);
/** The catalogue, unless the name also says that customers write it, as in Product_Review__c. */
const CATALOGUE_WORDS = new Set(['product', 'products', 'item', 'sku', 'service', 'offer', 'promotion', 'promo', 'store', 'location']);
/** Words that name free text, for fields whose type is not in the project or that hold short text. */
const TEXT_WORDS = new Set([
  'body', 'text', 'note', 'notes', 'detail', 'details', 'description', 'comment', 'comments', 'message', 'content', 'feedback',
  'transcript', 'answer', 'response', 'testimonial', 'complaint', 'remark', 'remarks', 'subject', 'title', 'headline', 'reason',
  'review', 'question', 'reply', 'suggestion', 'statement', 'story', 'explanation', 'instructions',
]);
const VALUE_WORDS = new Set([
  'count', 'date', 'time', 'id', 'status', 'type', 'rating', 'score', 'number', 'is', 'has', 'code', 'url', 'by', 'category', 'total', 'sent',
  'length', 'at', 'on', 'language', 'channel', 'sentiment', 'opt',
]);
/** Objects behind standard relationship names. */
const RELATIONSHIPS: Record<string, string> = {
  casecomments: 'CaseComment', emails: 'EmailMessage', emailmessages: 'EmailMessage', cases: 'Case', comments: 'FeedComment', feedcomments: 'FeedComment',
  feeds: 'FeedItem', tasks: 'Task', events: 'Event', activityhistories: 'Task', openactivities: 'Task', attachments: 'Attachment',
  livechattranscripts: 'LiveChatTranscript', leads: 'Lead', workorders: 'WorkOrder', serviceappointments: 'ServiceAppointment', returnorders: 'ReturnOrder',
  // `Parent` belongs to comments and emails, whose parent is a case
  parent: 'Case', case: 'Case', contact: 'Contact', account: 'Account',
};

/** Whether any of the words, or its singular, is in the set. */
const has = (list: string[], set: Set<string>): boolean => list.some((w) => set.has(w) || set.has(w.replace(/s$/, '')));

/**
 * Who a name says wrote the text. The last word names the thing itself: a Return_Policy__c is a policy,
 * and a Policy_Claim__c is a claim. `mixed` when the name has words for both and customers could have.
 */
function writer(name: string[], isField: boolean): 'staff' | 'mixed' | 'customer' | undefined {
  const last = name.slice(-1);
  const people = has(name, PEOPLE_WORDS);
  if (has(name, INTERNAL_WORDS)) return people ? 'mixed' : 'staff';
  if (has(name, EMPLOYEE_WORDS) || /\btime off\b/.test(name.join(' '))) return people || has(last, REACTION_WORDS) ? 'mixed' : 'staff';
  if (has(name, DECISION_WORDS) || has(name, PUBLISHED_WORDS)) return people || has(last, SUBMITTED_WORDS) ? 'mixed' : 'staff';
  if (has(name, STAFF_PEOPLE_WORDS)) return people || has(last, isField ? OPINION_WORDS : CUSTOMER_WORDS) ? 'mixed' : 'staff';
  if (has(name, STAFF_TOPIC_WORDS)) return people || has(last, CUSTOMER_WORDS) || has(name, CONVERSATION_WORDS) ? 'mixed' : 'staff';
  return has(name, CUSTOMER_WORDS) ? 'customer' : undefined;
}

/** The questions and introduction of a survey or form, as opposed to its answers. */
function isFormContent(object: string[], field: string[]): boolean {
  if (has(field, PEOPLE_WORDS) || has(field, FORM_ANSWER_WORDS)) return false;
  return has(object, FORM_WORDS) && (has(field, new Set(['question'])) || has(object.slice(-1), new Set([...FORM_WORDS, 'question'])));
}

/** Field types and relationships from the project's object files. */
export class ObjectSchema {
  private readonly types = new Map<string, string>();
  private readonly children = new Map<string, string>();
  private readonly parents = new Map<string, string>();
  private readonly fields = new Map<string, string[]>();

  public add(object: string, xml: string): void {
    const tag = (name: string): string | undefined => new RegExp(`<${name}>\\s*([^<]*?)\\s*</${name}>`, 'i').exec(xml)?.[1];
    const name = tag('fullName');
    if (!name) return;
    const key = object.toLowerCase();
    this.types.set(`${key}.${name.toLowerCase()}`, (tag('type') ?? '').toLowerCase());
    this.fields.set(key, [...(this.fields.get(key) ?? []), name]);
    const parent = tag('referenceTo');
    const relationship = tag('relationshipName');
    if (parent && relationship) this.children.set(`${parent}.${relationship}__r`.toLowerCase(), object);
    if (parent) this.parents.set(`${object}.${name.replace(/__c$/i, '__r')}`.toLowerCase(), parent);
  }

  /** The object that a relationship leads to, such as `Guest_Reviews__r` on a resort. */
  public related(object: string, relationship: string): string {
    const key = `${object}.${relationship}`.toLowerCase();
    const anyParent = [...this.children].find(([k]) => k.endsWith(`.${relationship.toLowerCase()}`))?.[1];
    return (
      this.children.get(key) ??
      this.parents.get(key) ??
      RELATIONSHIPS[relationship.toLowerCase()] ??
      anyParent ??
      relationship.replace(/__r$/i, '__c')
    );
  }

  /** Fields that the project defines on the object. */
  public fieldsOf(object: string): string[] {
    return this.fields.get(object.toLowerCase()) ?? [];
  }

  /** Type of a field that the project defines, in lower case. */
  public typeOf(object: string, field: string): string | undefined {
    return this.types.get(`${object}.${field}`.toLowerCase());
  }

  /** Every field of the object that holds customer-written text. */
  public textOf(object: string): TextSource[] {
    const key = object.toLowerCase();
    const names = [...(STANDARD_TEXT[key] ?? []), ...(STANDARD_POSSIBLE[feedOf(key)] ?? []), ...(this.fields.get(key) ?? [])];
    return names.flatMap((f) => this.source(object, f) ?? []);
  }

  public source(object: string, field: string): TextSource | undefined {
    const author = this.author(object, field);
    return author && { object, field, author };
  }

  private author(object: string, field: string): Authorship | undefined {
    if (STAFF_OBJECT_RE.test(object)) return undefined;
    const listed = (table: Record<string, string[]>): boolean =>
      table[feedOf(object.toLowerCase())]?.some((f) => f.toLowerCase() === field.toLowerCase()) ?? false;
    if (listed(STANDARD_TEXT)) return 'customer';
    if (listed(STANDARD_POSSIBLE)) return 'possible';
    if (!/__c$/i.test(field)) return undefined;

    const type = this.typeOf(object, field);
    const long = type !== undefined && LONG_TYPES.has(type);
    if (type !== undefined && !long && type !== 'text') return undefined;
    const ofField = words(field.replace(/__c$/i, ''));
    const ofObject = words(object.replace(/__\w$/i, ''));
    // A name such as Comment_Count__c says it isn't text
    if (!long && (!ofField.some((w) => TEXT_WORDS.has(w)) || ofField.some((w) => VALUE_WORDS.has(w)))) return undefined;
    if (isFormContent(ofObject, ofField)) return undefined;
    const byField = writer(ofField, true);
    if (byField === 'staff') return undefined;
    if (byField === 'mixed') return 'possible';
    if (has(ofField, PEOPLE_WORDS)) return 'customer';
    const byObject = writer(ofObject, false);
    if (byObject === 'staff') {
      const aboutEmployees = has(ofObject, EMPLOYEE_WORDS) || has(ofObject, INTERNAL_WORDS) || /\btime off\b/.test(ofObject.join(' '));
      return has(ofField.slice(-1), aboutEmployees ? REACTION_WORDS : SUBMITTED_WORDS) || has(ofField, REACTION_WORDS) ? 'possible' : undefined;
    }
    if (byObject === 'mixed') return 'possible';
    if (byField === 'customer' || byObject === 'customer') return 'customer';
    return type === 'text' || has(ofObject, CATALOGUE_WORDS) ? undefined : 'possible';
  }
}

/** Files under a folder whose name ends in one of the endings. */
export function filesEndingWith(dir: string, endings: string[]): string[] {
  const out: string[] = [];
  const walk = (at: string): void => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(at, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (e.name.startsWith('.') || e.name === 'node_modules') continue;
      const full = path.join(at, e.name);
      if (e.isDirectory()) walk(full);
      else if (e.isFile() && endings.some((ending) => e.name.endsWith(ending))) out.push(full);
    }
  };
  walk(dir);
  return out.sort();
}

export function loadObjectSchema(dir: string): ObjectSchema {
  const schema = new ObjectSchema();
  for (const file of filesEndingWith(dir, ['.field-meta.xml', '.object-meta.xml', '.object'])) {
    const xml = fs.readFileSync(file, 'utf8');
    if (file.endsWith('.field-meta.xml')) schema.add(path.basename(path.dirname(path.dirname(file))), xml);
    else {
      // Older projects keep the fields in the object's own file
      const object = path.basename(file).replace(/\.object(?:-meta\.xml)?$/, '');
      for (const m of xml.matchAll(/<fields>([\s\S]*?)<\/fields>/g)) schema.add(object, m[1]);
    }
  }
  return schema;
}
