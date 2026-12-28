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
  /(?:__mdt|__kav|__ka)$|^(?:Knowledge\w*|Product2|Product\w*Category|Pricebook2|PricebookEntry|EmailTemplate|Organization|RecordType|Campaign|User|BusinessHours|Holiday)$/i;
const LONG_TYPES = new Set(['longtextarea', 'html', 'textarea']);
const STAFF_WORDS = new Set([
  'internal', 'staff', 'admin', 'agent', 'employee', 'manager', 'supervisor', 'policy', 'policies', 'article', 'knowledge', 'template',
  'script', 'approval', 'approver', 'performance', 'system', 'log', 'logs', 'error', 'debug', 'audit', 'resolution', 'terms',
  'legal', 'expense', 'timesheet', 'payroll', 'pto', 'training', 'procedure', 'guide', 'config', 'setting', 'settings', 'catalog',
]);
/** These say outright who wrote the text, so they win over a staff word in the object's name. */
const PEOPLE_WORDS = new Set(['customer', 'client', 'guest', 'visitor', 'patient', 'member', 'shopper', 'buyer', 'applicant', 'claimant', 'tenant', 'consumer', 'subscriber']);
const CUSTOMER_WORDS = new Set([
  ...PEOPLE_WORDS, 'review', 'reviews', 'feedback', 'comment', 'comments', 'survey', 'answer', 'answers', 'response', 'responses',
  'message', 'messages', 'complaint', 'complaints', 'testimonial', 'enquiry', 'inquiry', 'question', 'questions', 'transcript',
  'chat', 'email', 'reason', 'remark', 'remarks', 'opinion', 'reply', 'suggestion', 'request', 'claim', 'dispute', 'application',
  'incident', 'ticket', 'case', 'return', 'rating', 'post',
]);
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

  /** Every field of the object that holds customer-written text. */
  public textOf(object: string): TextSource[] {
    const key = object.toLowerCase();
    const names = [...(STANDARD_TEXT[key] ?? []), ...(STANDARD_POSSIBLE[key] ?? []), ...(this.fields.get(key) ?? [])];
    return names.flatMap((f) => this.source(object, f) ?? []);
  }

  public source(object: string, field: string): TextSource | undefined {
    const author = this.author(object, field);
    return author && { object, field, author };
  }

  private author(object: string, field: string): Authorship | undefined {
    if (STAFF_OBJECT_RE.test(object)) return undefined;
    const listed = (table: Record<string, string[]>): boolean =>
      table[object.toLowerCase()]?.some((f) => f.toLowerCase() === field.toLowerCase()) ?? false;
    if (listed(STANDARD_TEXT)) return 'customer';
    if (listed(STANDARD_POSSIBLE)) return 'possible';
    if (!/__c$/i.test(field)) return undefined;

    const type = this.types.get(`${object}.${field}`.toLowerCase());
    const long = type !== undefined && LONG_TYPES.has(type);
    if (type !== undefined && !long && type !== 'text') return undefined;
    const ofField = words(field.replace(/__c$/i, ''));
    const ofObject = words(object.replace(/__\w$/i, ''));
    // A name such as Comment_Count__c says it isn't text
    if (!long && (!ofField.some((w) => TEXT_WORDS.has(w)) || ofField.some((w) => VALUE_WORDS.has(w)))) return undefined;
    const has = (list: string[], set: Set<string>): boolean => list.some((w) => set.has(w));
    const byCustomer = has(ofField, PEOPLE_WORDS);
    if (!byCustomer && has(ofField, STAFF_WORDS)) return undefined;
    if (!byCustomer && (has(ofObject, STAFF_WORDS) || /\btime off\b|\bleave\b/.test(ofObject.join(' '))) && !has(ofObject, PEOPLE_WORDS)) return undefined;
    if (has(ofField, CUSTOMER_WORDS) || has(ofObject, CUSTOMER_WORDS)) return 'customer';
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
