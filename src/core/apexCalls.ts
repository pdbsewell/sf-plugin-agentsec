/**
 * Joins an action's Apex class with the methods it calls in other classes of the project, so that
 * their queries and changes can be checked with the arguments passed in.
 *
 * Each call gets its own copy of the method. Local variables, parameters and fields are renamed in
 * the copy, so one flat text can be checked without mixing up variables from different classes.
 * Calls that can't be followed are listed, never dropped.
 */

import { argumentsAt, endOf, GENERIC, splitTop } from './apexScope.js';

export interface HandOff {
  /** What is called, as written: `OrderCancelService.cancel`. */
  label: string;
  /** Arguments, and the object the method is called on, in the names used by the joined code. */
  args: string[];
  /** Counts as not limited whatever is passed, because code that is there was not read. */
  always: boolean;
}

export interface LinkedApex {
  /** The action's class, followed by a copy of every method it reaches in other classes. */
  code: string;
  /** The same code, with every call left in the method that makes it, where its local variables have their values. */
  inPlace: string;
  /** The action's class alone. */
  own: string;
  /** Variables whose type is a class of the action's own file, such as its request class. */
  requests: Set<string>;
  /** Parameters of the invocable method: everything the agent sends arrives here. */
  inputs: Set<string>;
  /** Every variable, parameter and field, by its name in the joined code. */
  variables: Set<string>;
  /** Fields of the class behind a variable, for classes that keep what their methods receive. */
  contents: Map<string, string[]>;
  handOffs: HandOff[];
}

interface Parameter {
  name: string;
  type: string;
}

interface Method {
  name: string;
  owner: ApexClass;
  returnType: string;
  parameters: Parameter[];
  /** Position of the text between the braces. Undefined when there is no body. */
  body?: [number, number];
  invocable: boolean;
}

interface Field {
  name: string;
  type: string;
  owner: ApexClass;
  /** Position of the initial value. */
  value?: [number, number];
  /** Position of the text between the braces of a property. */
  accessors?: [number, number];
}

interface ApexClass {
  id: number;
  name: string;
  /** Text of the file the class is in, without comments. */
  file: string;
  outer?: ApexClass;
  parents: string[];
  isTest: boolean;
  isEnum: boolean;
  inner: ApexClass[];
  methods: Method[];
  fields: Field[];
  /** `static { ... }` and `{ ... }` blocks. */
  blocks: Array<[number, number]>;
}

/** A piece of code that was read, with the type of its value. */
interface Read {
  out: string;
  end: number;
  type?: TypeRef;
  /** The value comes from a platform class or a record, so calls on it can be trusted. */
  platform?: boolean;
}

interface Scope {
  owner: ApexClass;
  /** Type of each local variable and parameter, by lower-case name. */
  locals: Map<string, string>;
  /** Added to local names. Empty in the action's own class. */
  suffix: string;
}

/** Type of an expression, and the class whose names it is written in. */
interface TypeRef {
  name: string;
  from: ApexClass;
}

/** After this many copies of one method, or of all methods, further calls share a copy that gets all their arguments. */
const MAX_COPIES_EACH = 6;
const MAX_COPIES = 300;
/** Calls inside calls that are followed. Anything deeper is reported as not read. */
const MAX_DEPTH = 100;
const SUFFIX_RE = /_zz\w*?_(?!\w)/g;
const PLAIN_TYPE = String.raw`[A-Za-z_][\w.]*(?:\s*${GENERIC})?`;
const TYPE = String.raw`${PLAIN_TYPE}(?:\s*\[\s*\])*`;
const KEYWORD_RE =
  /^(?:return|throw|if|else|for|while|do|try|catch|finally|switch|when|insert|update|upsert|delete|undelete|merge|instanceof|break|continue|null|true|false|static|final|public|private|global|protected|virtual|override|abstract|transient|void|class|in)$/i;
const DECLARATION_MODIFIER_RE =
  /^(?:(?:public|private|global|protected|static|final|virtual|override|abstract|transient|testmethod|webservice)\b|(?:with|without|inherited)\s+sharing\b)\s*/i;
/** Platform classes. What they do with a value is known, or doesn't concern records. */
const PLATFORM_RE =
  /^(?:AccessLevel|AccessType|Address|ApexPages|Approval|Assert|AsyncOptions|Auth|Blob|Boolean|BusinessHours|Cache|Collator|Comparator|ConnectApi|Cookie|Crypto|Database|DataWeave|Date|Datetime|Decimal|Describe\w*Result|DisplayType|Dom|Double|EncodingUtil|EventBus|FeatureManagement|Formula|Http|HttpRequest|HttpResponse|Id|Integer|Iterable|Iterator|JSON|JSONGenerator|JSONParser|JSONToken|Label|Limits|List|Location|LoggingLevel|Long|Map|Matcher|Math|Messaging|Metadata|Network|Object|OrgLimits|Page|PageReference|Pattern|QueueableContext|Quiddity|RecordTypeInfo|Request|ResetPasswordResult|RestContext|RestRequest|RestResponse|RoundingMode|SObject|SObjectAccessDecision|SObjectField|SObjectType|Savepoint|Schema|Search|Security|SelectOption|Set|Site|SoapType|StatusCode|String|System|Test|Time|TimeZone|Trigger|TriggerOperation|Type|URL|UserInfo|UUID|Version|XmlStreamReader|XmlStreamWriter|\w*Exception)$/i;
/** Methods that every record has. */
const RECORD_METHOD_RE =
  /^(?:addError|clear|clone|equals|get|getAll|getErrors|getPopulatedFieldsAsMap|getSObject|getSObjects|getSObjectType|hasErrors|hashCode|isClone|isSet|put|putSObject|recalculateFormulas|setOptions|toString)$/i;
/** Methods that a class of the project can inherit from a platform type. */
const PLATFORM_METHOD_RE =
  /^(?:add|addAll|addDays|addHours|addMinutes|addMonths|addSeconds|addYears|abbreviate|capitalize|charAt|contains|containsAll|containsAny|containsIgnoreCase|containsKey|containsNone|containsOnly|countMatches|date|day|daysBetween|deepClone|deleteWhitespace|difference|divide|doubleValue|endsWith|endsWithIgnoreCase|equalsIgnoreCase|escapeHtml4|find|format|formatGmt|getBody|getBodyAsBlob|getCause|getChildRelationships|getDescribe|getDmlFieldNames|getDmlMessage|getErrors|getGlobalDescribe|getId|getInaccessibleFields|getLabel|getLineNumber|getMap|getMessage|getName|getNumDml|getPicklistValues|getRecordTypeInfosByDeveloperName|getRecordTypeInfosByName|getRecordTypeId|getRecords|getRemovedFields|getSObjectField|getStackTraceString|getStatus|getStatusCode|getTime|getTypeName|getValue|group|groupCount|hasMoreElements|hasNext|hour|indexOf|indexOfIgnoreCase|initCause|intValue|intersect|isAccessible|isAlpha|isAlphanumeric|isAutoNumber|isCreateable|isDeletable|isEmpty|isNumeric|isSameDay|isSuccess|isUpdateable|iterator|join|keySet|lastIndexOf|left|leftPad|length|longValue|matches|mid|millisecond|minute|month|monthsBetween|name|newInstance|next|normalizeSpace|ordinal|pow|precision|remove|removeAll|removeEnd|removeEndIgnoreCase|removeStart|removeStartIgnoreCase|repeat|replace|replaceAll|replaceFirst|retainAll|reverse|right|rightPad|round|scale|second|send|set|setMessage|setScale|size|sort|split|splitByCharacterType|startsWith|startsWithIgnoreCase|stripHtmlTags|stripTrailingZeros|substring|substringAfter|substringAfterLast|substringBefore|substringBeforeLast|substringBetween|swapCase|time|to15|to18|toLowerCase|toPlainString|toStartOfMonth|toStartOfWeek|toUpperCase|trim|uncapitalize|unescapeHtml4|values|year)$/i;
/** Standard objects, for calls on a record that the project never queries. */
export const STANDARD_OBJECT_RE =
  /^(?:Account|AggregateResult|Asset|Attachment|Campaign|CampaignMember|AccountContactRelation|AccountTeamMember|AgentWork|AssignedResource|Case|CaseComment|Contact|ContentDocument|ContentDocumentLink|ContentVersion|Contract|ContractLineItem|CreditMemo|EmailMessage|Entitlement|Event|FeedComment|FeedItem|FulfillmentOrder|Group|GroupMember|Individual|Invoice|Lead|LiveChatTranscript|MessagingEndUser|MessagingSession|Opportunity|OpportunityContactRole|OpportunityLineItem|Order|OrderItem|OrderSummary|Payment|PermissionSet|PermissionSetAssignment|Pricebook2|PricebookEntry|Product2|Profile|Quote|QuoteLineItem|RecordType|ReturnOrder|ReturnOrderLineItem|ServiceAppointment|ServiceContract|ServiceResource|ServiceTerritory|Survey|SurveyInvitation|SurveyResponse|Task|Topic|TopicAssignment|User|VoiceCall|WorkOrder|WorkOrderLineItem|\w+__\w+)$/i;
/** Classes that Salesforce runs later, after they are queued or scheduled. */
const ASYNC_PARENT_RE = /(?:^|\.)(?:Queueable|Batchable|Schedulable|Finalizer)$/i;

/** Empty method before the action's class, and the first method after it, in joined code. */
export const OWN_START = 'own_zz_';
export const OWN_END = 'others_zz_';

/** Turns names in joined code back into the ones in the source. */
export function originalNames(text: string): string {
  return text.replace(SUFFIX_RE, '');
}

/** `Refund_Policy__mdt.getInstance('Default')` reads custom metadata or a custom setting. */
const isSetting = (path: string[], method: string): boolean =>
  path.length === 1 && /__(?:mdt|c)$/i.test(path[0]) && /^(?:getInstance|getAll|getValues|getOrgDefaults)$/i.test(method);

/** `System.Callable` is `Callable`: every class in that namespace can be written without it. */
const isPlatformType = (name: string): boolean => {
  const [first, second] = baseType(name).split('.');
  return PLATFORM_RE.test(second !== undefined && /^System$/i.test(first) ? second : first);
};

const same = (a: string, b: string): boolean => a.toLowerCase() === b.toLowerCase();
const baseType = (type: string): string => type.replace(/\s*<[\s\S]*$/, '').replace(/\s*\[\s*\]/g, '').trim();
/** `Order` for `List<Order>`, `Map<Id, Order>` and `Order[]`. */
const isArray = (type: string): boolean => /\]\s*$/.test(type);
const elementType = (type: string): string | undefined => {
  if (isArray(type)) return type.replace(/\[\s*\]\s*$/, '').trim();
  const inside = /^[\w.]+\s*<([\s\S]*)>\s*$/.exec(type)?.[1];
  if (inside === undefined) return undefined;
  let depth = 0;
  let from = 0;
  for (let i = 0; i < inside.length; i++) {
    if (inside[i] === '<') depth += 1;
    else if (inside[i] === '>') depth -= 1;
    else if (inside[i] === ',' && depth === 0) from = i + 1;
  }
  return inside.slice(from).trim();
};

const isQuery = (text: string, at: number): boolean => text[at] === '[' && /^\[\s*(?:select|find)\b/i.test(text.slice(at, at + 40));

function endOfString(text: string, at: number): number {
  let i = at + 1;
  while (i < text.length && text[i] !== "'") i += text[i] === '\\' ? 2 : 1;
  return i + 1;
}

/** End of `a.b(c)[0].d`, `new T(a).b()` or `(x).b()` at the start of the text. */
function endOfChain(text: string): number {
  const made = new RegExp(String.raw`^new\s+${PLAIN_TYPE}\s*(?=[({[])`, 'i').exec(text)?.[0];
  let end = text.startsWith('(') ? endOf(text, 0) : (made ?? /^\w+/.exec(text)?.[0] ?? '').length;
  for (;;) {
    const next = /^\s*(?:\??\.\s*[A-Za-z_]\w*|(?=[(\[]))/.exec(text.slice(end))?.[0];
    if (next === undefined && !(made && /^\s*\{/.test(text.slice(end)))) return end;
    const at = end + (next ?? /^\s*/.exec(text.slice(end))![0]).length;
    end = '([{'.includes(text[at] ?? ' ') && !next?.trim() ? endOf(text, at) : at;
  }
}

/** End of the first value in the text, with the casts in front of it. */
function endOfOperand(text: string): number {
  const cast = new RegExp(String.raw`^\(\s*${TYPE}\s*\)\s*(?=[A-Za-z_('\[])`, 'i').exec(text)?.[0].length ?? 0;
  if (cast > 0) return cast + endOfOperand(text.slice(cast));
  if (text.startsWith("'")) return endOfString(text, 0);
  return text.startsWith('[') ? endOf(text, 0) : endOfChain(text);
}

/** Text with strings and queries emptied, at the same length. */
function blank(text: string): string {
  let out = '';
  for (let i = 0; i < text.length; ) {
    const end = text[i] === "'" ? endOfString(text, i) : isQuery(text, i) ? endOf(text, i) : i + 1;
    out += end === i + 1 ? text[i] : `0${' '.repeat(Math.min(end, text.length) - i - 1)}`;
    i = end;
  }
  return out;
}

function readParameters(list: string): Parameter[] {
  return splitTop(list.replace(new RegExp(GENERIC, 'g'), (g) => g.replace(/,/g, ' ')), /,/).flatMap((p) => {
    const m = new RegExp(String.raw`^\s*(?:final\s+)?(${TYPE})\s+([A-Za-z_]\w*)\s*$`, 'i').exec(p);
    return m ? [{ type: m[1], name: m[2] }] : [];
  });
}

/** Reads the members of the class whose `{` is at `open`. */
function readMembers(cls: ApexClass, open: number, nextId: () => number): void {
  const { file } = cls;
  const close = endOf(file, open) - 1;
  let at = open + 1;
  while (at < close) {
    let i = at;
    let equals = -1;
    while (i < close && file[i] !== ';' && (file[i] !== '{' || equals >= 0)) {
      if (file[i] === '=' && equals < 0) equals = i;
      if (file[i] === "'") i = endOfString(file, i);
      else if ('([{'.includes(file[i])) i = endOf(file, i);
      else i += 1;
    }
    if (i >= close) return;
    const braces: [number, number] | undefined = file[i] === '{' ? [i + 1, endOf(file, i) - 1] : undefined;
    let header = file.slice(at, equals >= 0 ? equals : i).trim();
    const annotations: string[] = [];
    for (let m = /^@(\w+)\s*/.exec(header); m; m = /^@(\w+)\s*/.exec(header)) {
      annotations.push(m[1].toLowerCase());
      header = header.slice(header[m[0].length] === '(' ? endOf(header, m[0].length) : m[0].length).trim();
    }
    for (let before = ''; before !== header; ) {
      before = header;
      header = header.replace(DECLARATION_MODIFIER_RE, '');
    }

    const type = /^(?:class|interface|enum)\s+([A-Za-z_]\w*)([\s\S]*)$/i.exec(header);
    const callable = new RegExp(String.raw`^(?:(${TYPE})\s+)?([A-Za-z_]\w*)\s*(?=\()`, 'i').exec(header);
    const field = new RegExp(String.raw`^(${TYPE})\s+([A-Za-z_]\w*)((?:\s*,\s*[A-Za-z_]\w*)*)$`, 'i').exec(header);
    if (type && braces) {
      cls.inner.push(readClass(file, header, i, nextId, cls));
    } else if (header === '' && braces) {
      cls.blocks.push(braces);
    } else if (callable && endOf(header, callable[0].length) === header.length) {
      cls.methods.push({
        name: callable[2],
        owner: cls,
        returnType: callable[1] ?? 'void',
        parameters: readParameters(header.slice(callable[0].length + 1, -1)),
        body: braces,
        invocable: annotations.includes('invocablemethod'),
      });
    } else if (field) {
      const names = [field[2], ...field[3].split(',').map((n) => n.trim()).filter(Boolean)];
      names.forEach((name, n) =>
        cls.fields.push({
          name,
          type: field[1],
          owner: cls,
          value: equals >= 0 && n === names.length - 1 ? [equals + 1, i] : undefined,
          accessors: braces,
        })
      );
    }
    at = braces ? braces[1] + 1 : i + 1;
  }
}

function readClass(file: string, header: string, open: number, nextId: () => number, outer?: ApexClass): ApexClass {
  const [, name = '', rest = ''] = /\b(?:class|interface|enum)\s+([A-Za-z_]\w*)([\s\S]*)$/i.exec(header) ?? [];
  const parents = splitTop(rest.replace(/\b(?:extends|implements)\b/gi, ',').replace(/<[\s\S]*?>/g, ''), /,/).map((p) => p.trim());
  const isTest = outer?.isTest ?? /@isTest\b/i.test(header);
  const cls: ApexClass = { id: nextId(), name, file, outer, isTest, isEnum: /\benum\b/i.test(header), parents: parents.filter(Boolean), inner: [], methods: [], fields: [], blocks: [] };
  if (!cls.isEnum) readMembers(cls, open, nextId);
  return cls;
}

/** The classes of a project, by the names Apex code uses for them. */
export class ApexProject {
  private readonly classes = new Map<string, ApexClass>();
  private readonly linked = new Map<string, LinkedApex>();
  private readonly all: ApexClass[] = [];
  private readonly objects = new Set<string>();

  /** Takes the source of each file, without comments. */
  public constructor(files: string[]) {
    let id = 0;
    const nextId = (): number => (id += 1);
    for (const file of files) {
      for (const m of file.matchAll(/\bfrom\s+([A-Za-z_]\w*)/gi)) this.objects.add(m[1].toLowerCase());
      const plain = blank(file);
      const open = /\b(?:class|interface|enum)\s+[A-Za-z_]\w*[^{;]*\{/i.exec(plain);
      if (!open) continue;
      const at = open.index + open[0].length - 1;
      const cls = readClass(file, plain.slice(0, at), at, nextId);
      this.classes.set(cls.name.toLowerCase(), cls);
      this.all.push(cls, ...cls.inner);
    }
  }

  /** The named class joined with everything it calls. */
  public link(name: string, code: string): LinkedApex {
    const key = name.toLowerCase();
    const known = this.linked.get(key);
    if (known) return known;
    const entry = this.all.find((c) => !c.outer && c.file === code);
    // Without a class to read, nothing about this file can be cleared
    const unread: LinkedApex = { code, inPlace: code, own: code, requests: new Set(), inputs: new Set(), variables: new Set(), contents: new Map(), handOffs: [{ label: name, args: [], always: true }] };
    const result = entry ? new Joiner(this, entry).join() : unread;
    this.linked.set(key, result);
    return result;
  }

  /** The class and everything that extends it. */
  public family(cls: ApexClass): ApexClass[] {
    return this.all.filter((c) => c === cls || this.lineage(c).includes(cls));
  }

  /** Whether a name is a class of the project, a platform class or a record type. */
  public knowsType(name: string): boolean {
    return isPlatformType(name) || this.isRecord(name) || this.all.some((c) => same(c.name, name));
  }

  public isRecord(type: string): boolean {
    return STANDARD_OBJECT_RE.test(type) || this.objects.has(type.toLowerCase());
  }

  public resolve(type: string, from: ApexClass): ApexClass | undefined {
    if (isArray(type)) return undefined;
    const [first, second, ...more] = baseType(type).toLowerCase().split('.');
    if (more.length > 0) return undefined;
    const named = (list: ApexClass[], name: string): ApexClass | undefined => list.find((c) => c.name.toLowerCase() === name);
    let found: ApexClass | undefined;
    for (const c of this.lineage(from)) found ??= named([c, ...c.inner], first);
    if (from.outer) found ??= named([from.outer, ...from.outer.inner], first);
    found ??= this.classes.get(first);
    return second === undefined ? found : found && named(found.inner, second);
  }

  /** The class, then its superclasses and interfaces. */
  public lineage(cls: ApexClass): ApexClass[] {
    const out: ApexClass[] = [cls];
    for (const c of out) {
      for (const parent of c.parents) {
        const [first, second] = baseType(parent).toLowerCase().split('.');
        const top = c.outer?.inner.find((i) => i.name.toLowerCase() === first) ?? this.classes.get(first);
        const found = second === undefined ? top : top?.inner.find((i) => i.name.toLowerCase() === second);
        if (found && !out.includes(found)) out.push(found);
      }
    }
    return out;
  }

  /** Every method a call can run: the inherited one, and those of subclasses that replace it. */
  public methods(cls: ApexClass, name: string, count: number, exact = false): Method[] {
    const own = (c: ApexClass): Method[] => c.methods.filter((m) => m.body && same(m.name, name) && m.parameters.length === count);
    const inherited = this.lineage(cls).map(own).find((m) => m.length > 0) ?? [];
    if (exact) return inherited;
    const replaced = this.all.filter((c) => c !== cls && !c.isTest && this.lineage(c).includes(cls)).flatMap(own);
    return [...new Set([...inherited, ...replaced])];
  }

  public field(cls: ApexClass, name: string): Field | undefined {
    const search = [...this.lineage(cls), ...(cls.outer ? this.lineage(cls.outer) : [])];
    return search.flatMap((c) => c.fields).find((f) => same(f.name, name));
  }
}

class Joiner {
  private readonly before: string[] = [];
  private readonly copies: string[] = [];
  private readonly calls: string[] = [];
  /** `before` and `copies` with the calls left in place. */
  private readonly beforeInPlace: string[] = [];
  private readonly copiesInPlace: string[] = [];
  /** Calls that the body being rewritten makes. A field's initial value has no body to keep them in. */
  private here: string[] | undefined;
  private readonly loose: string[] = [];
  /** Constructors the action's own class runs. */
  private readonly ownCalls: string[] = [];
  private readonly handOffs: HandOff[] = [];
  private readonly requests = new Set<string>();
  private readonly others = new Set<string>();
  private readonly contents = new Map<string, string[]>();
  private readonly loaded = new Set<ApexClass>();
  /** Methods being copied now, so that a recursive call goes back to the same copy. */
  private readonly active = new Map<string, string>();
  /** Copies by method and arguments, so that the same call is copied once. */
  private readonly made = new Map<string, string>();
  private readonly shared = new Map<string, string>();
  private readonly countOf = new Map<string, number>();
  private count = 0;
  private depth = 0;

  public constructor(
    private readonly project: ApexProject,
    private readonly entry: ApexClass
  ) {}

  public join(): LinkedApex {
    const { file } = this.entry;
    const inputs = new Set<string>();
    const pieces: Array<{ at: [number, number]; text: string; inPlace: string }> = [];
    const visit = (cls: ApexClass): void => {
      const scopeFor = (body: [number, number], parameters: Parameter[] = []): Scope => this.scopeOf(cls, body, parameters, '');
      for (const m of cls.methods) {
        if (m.invocable) for (const p of m.parameters) inputs.add(p.name.toLowerCase());
        if (m.body) pieces.push({ at: m.body, ...this.body(() => this.rewrite(file.slice(...m.body!), scopeFor(m.body!, m.parameters))) });
      }
      const known = (at: [number, number]): boolean => pieces.some((p) => p.at[0] === at[0]);
      for (const f of cls.fields) {
        this.noteRequest(f.name, f.type, cls);
        if (f.value && !known(f.value)) {
          const text = this.rewrite(file.slice(...f.value), scopeFor(f.value));
          pieces.push({ at: f.value, text, inPlace: text });
        }
        if (f.accessors && !known(f.accessors)) pieces.push({ at: f.accessors, ...this.body(() => this.rewrite(file.slice(...f.accessors!), scopeFor(f.accessors!))) });
      }
      for (const at of cls.blocks) pieces.push({ at, ...this.body(() => this.rewrite(file.slice(...at), scopeFor(at))) });
      cls.inner.forEach(visit);
    };
    visit(this.entry);
    for (const parent of this.project.lineage(this.entry).slice(1)) this.load(parent);

    pieces.sort((a, b) => a.at[0] - b.at[0]);
    const ownCode = (key: 'text' | 'inPlace'): string => {
      let own = '';
      let from = 0;
      for (const piece of pieces) {
        own += file.slice(from, piece.at[0]) + piece[key];
        from = piece.at[1];
      }
      return own + file.slice(from);
    };
    const method = (name: string, lines: string[]): string => `static void ${name}() {\n${lines.join('\n')}\n}`;
    return {
      code: [...this.before, method(OWN_START, []), ownCode('text'), method('calls_zz_', this.ownCalls), method(OWN_END, this.calls), ...this.copies].join('\n'),
      inPlace: [...this.beforeInPlace, ownCode('inPlace'), method('calls_zz_', this.loose), ...this.copiesInPlace].join('\n'),
      own: file,
      requests: new Set([...this.requests].filter((r) => !this.others.has(r))),
      inputs,
      variables: new Set([...this.requests, ...this.others]),
      contents: this.contents,
      handOffs: this.handOffs,
    };
  }

  /** Notes a call that the rewritten expression no longer shows. */
  private move(call: string, to = this.calls): void {
    to.push(call);
    (this.here ?? this.loose).push(call);
  }

  /** Rewrites a body, and gives it a second time with the calls it makes at the end. */
  private body(rewrite: () => string): { text: string; inPlace: string } {
    const outer = this.here;
    this.here = [];
    const text = rewrite();
    const inPlace = [text, ...this.here].join('\n');
    this.here = outer;
    return { text, inPlace };
  }

  private isEntry(cls: ApexClass): boolean {
    return cls.file === this.entry.file;
  }

  private noteRequest(name: string, type: string, from: ApexClass): void {
    let inner = type;
    for (let next: string | undefined = inner; next !== undefined; next = elementType(inner)) inner = next;
    const cls = this.project.resolve(inner, from);
    (cls && this.isEntry(cls) ? this.requests : this.others).add(name.toLowerCase());
    if (cls) this.noteContents(name, cls);
  }

  /** Whether a method, getter or setter can read the field without naming the object. */
  private isRead(field: Field): boolean {
    return this.project.family(field.owner).some((c) => c.methods.some((m) => m.body) || c.fields.some((f) => f.accessors && c.file.slice(...f.accessors).includes('{')));
  }

  private noteContents(name: string, cls: ApexClass): void {
    const fields = this.project.lineage(cls).flatMap((c) => c.fields.filter((f) => this.isRead(f)));
    if (fields.length === 0) return;
    const known = this.contents.get(name.toLowerCase()) ?? [];
    this.contents.set(name.toLowerCase(), [...new Set([...known, ...fields.map((f) => this.fieldName(f).toLowerCase())])]);
  }

  private scopeOf(owner: ApexClass, body: [number, number], parameters: Parameter[], suffix: string): Scope {
    const locals = new Map<string, string>();
    const add = (name: string, type: string): void => {
      locals.set(name.toLowerCase(), type);
      this.noteRequest(name + suffix, type, owner);
    };
    for (const p of parameters) add(p.name, p.type);
    const text = blank(owner.file.slice(...body));
    const declaration = new RegExp(String.raw`(?<![\w.]|\bas\s+)(${TYPE})\s+([A-Za-z_]\w*)((?:\s*,\s*[A-Za-z_]\w*)*)\s*(?==(?!=)|[;:)])`, 'gi');
    for (const m of text.matchAll(declaration)) {
      if (KEYWORD_RE.test(m[1]) || /^(?:new|as|instanceof)$/i.test(m[1]) || KEYWORD_RE.test(m[2])) continue;
      for (const name of [m[2], ...m[3].split(',').map((n) => n.trim()).filter(Boolean)]) add(name, m[1]);
    }
    return { owner, locals, suffix };
  }

  /** Adds the fields of a class, with their initial values and property code. */
  private load(cls: ApexClass): void {
    if (this.loaded.has(cls) || this.isEntry(cls)) return;
    if (this.depth >= MAX_DEPTH) {
      this.handOff(cls.name, [], true);
      return;
    }
    this.depth += 1;
    this.loaded.add(cls);
    for (const parent of this.project.lineage(cls).slice(1)) this.load(parent);
    const suffix = `_zz${cls.id}p_`;
    const outer = this.here;
    this.here = undefined;
    const code = (at: [number, number]): string => this.rewrite(cls.file.slice(...at), this.scopeOf(cls, at, [], suffix));
    for (const f of cls.fields) {
      const name = this.fieldName(f);
      this.noteRequest(name, f.type, cls);
      const declared = f.value ? `${f.type} ${name} = ${code(f.value)};` : `${f.type} ${name};`;
      this.before.push(declared);
      this.beforeInPlace.push(declared);
      if (!f.accessors || !/\{/.test(cls.file.slice(...f.accessors))) continue;
      // The getter's result is a value of the property, and the setter receives one.
      const given = `value_zz${cls.id}${f.name}_`;
      const renamed = (text: string): string => text.replace(/\breturn\b(?=\s*[^\s;])/gi, `${name} =`).replace(/\bvalue\b/gi, given);
      const accessors = this.body(() => code(f.accessors!));
      this.before.push(`Object ${given} = ${name};`, `{${renamed(accessors.text)}}`);
      this.beforeInPlace.push(`Object ${given} = ${name};`, `{${renamed(accessors.inPlace)}}`);
    }
    for (const at of cls.blocks) {
      const block = this.body(() => code(at));
      this.before.push(`{${block.text}}`);
      this.beforeInPlace.push(`{${block.inPlace}}`);
    }
    this.here = outer;
    this.depth -= 1;
  }

  private fieldName(field: Field): string {
    return this.isEntry(field.owner) ? field.name : `${field.name}_zz${field.owner.id}c_`;
  }

  /** Copies the methods for a call with these arguments, and returns the name of the copy. Undefined when it is too deep. */
  private copy(methods: Method[], args: string[]): string | undefined {
    const key = methods.map((m) => `${m.owner.id}:${m.body![0]}`).join();
    const running = this.active.get(key) ?? this.made.get(`${key}(${args.join()})`) ?? this.shared.get(key);
    if (running) return running;
    if (this.depth >= MAX_DEPTH) return undefined;
    this.depth += 1;
    this.count += 1;
    const each = (this.countOf.get(key) ?? 0) + 1;
    this.countOf.set(key, each);
    const suffix = `_zz${this.count}_`;
    const name = methods[0].name + suffix;
    if (each > MAX_COPIES_EACH || this.count > MAX_COPIES) this.shared.set(key, name);
    else this.made.set(`${key}(${args.join()})`, name);
    this.active.set(key, name);
    for (const m of methods) {
      this.load(m.owner);
      const scope = this.scopeOf(m.owner, m.body!, m.parameters, suffix);
      const parameters = m.parameters.map((p) => `${p.type} ${p.name}${suffix}`).join(', ');
      const { text, inPlace } = this.body(() => this.rewrite(m.owner.file.slice(...m.body!), scope));
      const head = `static ${m.returnType} ${name}(${parameters})`;
      this.copies.push(`${head} {${text}}`);
      this.copiesInPlace.push(`${head} {${inPlace}}`);
    }
    this.active.delete(key);
    this.depth -= 1;
    return name;
  }

  private handOff(label: string, args: string[], always = false): void {
    this.handOffs.push({ label, args, always });
  }

  /** The call to a copy of the methods, or undefined after noting that it was too deep to follow. */
  private follow(methods: Method[], args: string[], label: string): string | undefined {
    const copy = this.copy(methods, args);
    if (!copy) this.handOff(label, args, true);
    return copy && `${copy}(${args.join(', ')})`;
  }

  /** Whether a member missing from the class can only come from a platform class such as Exception. */
  private isPlatformMember(cls: ApexClass, name: string): boolean {
    if (cls.isEnum) return /^(?:equals|hashCode|name|ordinal|toString|valueOf|values)$/i.test(name);
    // Declared here without a body, so the code that runs is somewhere else
    if (this.project.lineage(cls).some((c) => c.methods.some((m) => same(m.name, name)))) return false;
    const parents = this.project.lineage(cls).flatMap((c) => c.parents.filter((p) => !this.project.resolve(p, c)));
    return (PLATFORM_METHOD_RE.test(name) || RECORD_METHOD_RE.test(name)) && parents.every((p) => isPlatformType(p) || ASYNC_PARENT_RE.test(p));
  }

  private isException(cls: ApexClass): boolean {
    return this.project.lineage(cls).some((c) => c.parents.some((p) => /Exception$/i.test(p) && !this.project.resolve(p, c)));
  }

  /** `new Service(...)`: runs the constructor, and the rest later when it is an async job. */
  private construct(cls: ApexClass, args: string[], from: ApexClass): void {
    if (this.isEntry(cls)) {
      this.passToOwn(cls, args);
      return;
    }
    this.load(cls);
    this.runConstructor(cls, args, from);
    if (!this.project.lineage(cls).some((c) => c.parents.some((p) => ASYNC_PARENT_RE.test(p)))) return;
    const run = (name: string, values: string[]): string | undefined => {
      const methods = this.project.methods(cls, name, values.length, true);
      return methods.length > 0 ? this.follow(methods, values, `${cls.name}.${name}`) : undefined;
    };
    const start = run('start', ['null']);
    const later = [start, run('execute', ['null']), run('execute', ['null', start ?? 'null']), run('finish', ['null'])];
    for (const call of later) if (call) this.move(`${call};`);
  }

  /**
   * Constructors in the action's own file are already in the text. Their parameters get a value that carries
   * chat input but is never trusted: the fields they fill can be overwritten in too many ways to follow.
   */
  private passToOwn(cls: ApexClass, args: string[]): void {
    for (const m of cls.methods.filter((c) => same(c.name, cls.name) && c.parameters.length === args.length)) {
      m.parameters.forEach((p, i) => this.calls.push(`${p.name} = argument_zz0_(${args[i]});`));
    }
  }

  private runConstructor(cls: ApexClass, args: string[], from: ApexClass): void {
    const methods = cls.methods.filter((m) => m.body && same(m.name, cls.name) && m.parameters.length === args.length);
    if (methods.length === 0) {
      if (args.length > 0 && !this.isException(cls)) this.handOff(`new ${cls.name}`, args);
      return;
    }
    const run = this.follow(methods, args, `new ${cls.name}`);
    if (run) this.move(`${run};`, this.isEntry(from) ? this.ownCalls : this.calls);
  }

  /** Renames variables in a piece of code and points its calls at copies of the methods. */
  private rewrite(text: string, scope: Scope): string {
    let out = '';
    for (let i = 0; i < text.length; ) {
      if (text[i] === "'") {
        const end = endOfString(text, i);
        // Dynamic queries name their variables inside the string
        out += text.slice(i, end).replace(/:(\s*)([A-Za-z_]\w*)/g, (_, space: string, name: string) => `:${space}${this.variable(name, scope)}`);
        i = end;
      } else if (isQuery(text, i)) {
        const end = endOf(text, i);
        out += this.rewriteQuery(text.slice(i, end), scope);
        i = end;
      } else if (/[A-Za-z_]/.test(text[i])) {
        const type = new RegExp(String.raw`(${TYPE})(\s+)(?!(?:instanceof|in|as)\b)(?=[A-Za-z_])`, 'iy');
        type.lastIndex = i;
        const m = type.exec(text);
        const word = /^\w+/.exec(text.slice(i))![0];
        const mode = /^as\s+(?:user|system)\b/i.exec(text.slice(i))?.[0];
        if (mode ?? KEYWORD_RE.test(word)) {
          out += mode ?? word;
          i += (mode ?? word).length;
        } else if (m && !/^(?:new|this|super)$/i.test(word)) {
          out += m[0];
          i += m[0].length;
        } else {
          const read = this.readChain(text, i, scope);
          out += read.out;
          i = read.end;
        }
      } else if (/\d/.test(text[i])) {
        const number = /^\w+/.exec(text.slice(i))![0];
        out += number;
        i += number.length;
      } else if (text[i] === '(') {
        const read = this.readGroup(text, i, scope);
        out += read.out;
        i = read.end;
      } else if (text[i] === '.' && /^\.\s*[A-Za-z_]/.test(text.slice(i))) {
        // `'text'.contains(x)` or `[SELECT ...].Name.contains(x)`
        const read = this.readCalls(text, i, scope, { out: '', type: undefined, platform: /['\]]\s*$/.test(out) });
        out += read.out;
        i = read.end;
      } else {
        out += text[i];
        i += 1;
      }
    }
    return out;
  }

  /** Reads `(...)` and what is called on it, as in `((OrderService) x).cancel(id)`. */
  private readGroup(text: string, at: number, scope: Scope): Read {
    const end = endOf(text, at);
    const read = this.evaluate(text.slice(at + 1, end - 1), scope);
    return this.readCalls(text, end, scope, { ...read, out: `(${read.out})` });
  }

  /** Rewrites a whole expression and finds the type of its value. */
  private evaluate(expression: string, scope: Scope): Omit<Read, 'end'> {
    const text = expression.trim();
    const cast = new RegExp(String.raw`^\(\s*(${TYPE})\s*\)\s*(?=[A-Za-z_('\[])`, 'i').exec(text);
    // `(String) a == b ? c : d`: the cast is only for the first value
    if (cast && endOfOperand(text.slice(cast[0].length)) === text.length - cast[0].length) return { out: cast[0] + this.rewrite(text.slice(cast[0].length), scope), type: { name: cast[1], from: scope.owner } };

    const word = /^\w*/.exec(text)![0];
    if (/^[A-Za-z_(]/.test(text) && !KEYWORD_RE.test(word) && endOfChain(text) === text.length) {
      return text.startsWith('(') ? this.readGroup(text, 0, scope) : this.readChain(text, 0, scope);
    }
    const [target, ...assigned] = splitTop(text, /(?<![=!<>+\-*/])=(?![=>])/);
    if (assigned.length > 0) {
      const value = this.evaluate(assigned.join('='), scope);
      return { ...value, out: `${this.rewrite(target, scope)} = ${value.out}` };
    }
    const [condition, ...picks] = splitTop(text, /(?<!\?)\?(?![.?])/);
    const [first, ...rest] = splitTop(picks.join('?'), /:/);
    if (picks.length > 0 && rest.length > 0) {
      const values = [first, rest.join(':')].map((v) => this.evaluate(v, scope));
      return { ...this.eitherOf(values), out: `${this.rewrite(condition, scope)} ? ${values.map((v) => v.out).join(' : ')}` };
    }
    const fallbacks = splitTop(text, /\?\?/);
    if (fallbacks.length > 1) {
      const values = fallbacks.map((v) => this.evaluate(v, scope));
      return { ...this.eitherOf(values), out: values.map((v) => v.out).join(' ?? ') };
    }
    // Other operators and literals give text, numbers and Booleans. A query gives records.
    const plain = /^(?:['\d[!-]|(?:true|false|null)$)/i.test(text) || splitTop(text, /[+\-*/<>&|^]|[=!]=|\binstanceof\b/).length > 1;
    return { out: this.rewrite(text, scope), platform: plain };
  }

  /** The type of a value that is one of several, if they agree. */
  private eitherOf(values: Array<Omit<Read, 'end'>>): { type?: TypeRef; platform?: boolean } {
    const real = values.filter((v) => !/^null$/i.test(v.out.trim()));
    const isPlatform = (v: Omit<Read, 'end'>): boolean => v.platform === true || (v.type !== undefined && !this.project.resolve(v.type.name, v.type.from) && isPlatformType(v.type.name) && !v.type.name.includes('<'));
    if (real.every(isPlatform)) return { platform: true };
    const [first] = real;
    const cls = first.type && this.project.resolve(first.type.name, first.type.from);
    return cls && real.every((v) => v.type && this.project.resolve(v.type.name, v.type.from) === cls) ? { type: first.type } : {};
  }

  /** Only the bound values of a query are code. */
  private rewriteQuery(query: string, scope: Scope): string {
    let out = '';
    for (let i = 0; i < query.length; ) {
      const bind = /^:\s*(?=[A-Za-z_(])/.exec(query.slice(i))?.[0];
      if (query[i] === "'") {
        const end = endOfString(query, i);
        out += query.slice(i, end);
        i = end;
      } else if (bind) {
        i += bind.length;
        if (query[i] === '(') {
          const end = endOf(query, i);
          out += bind + this.rewrite(query.slice(i, end), scope);
          i = end;
        } else {
          const read = this.readChain(query, i, scope);
          out += bind + read.out;
          i = read.end;
        }
      } else {
        out += query[i];
        i += 1;
      }
    }
    return out;
  }

  private variable(name: string, scope: Scope): string {
    if (scope.locals.has(name.toLowerCase())) return name + scope.suffix;
    const field = this.project.field(scope.owner, name);
    if (!field) return name;
    this.load(field.owner);
    return this.fieldName(field);
  }

  private argumentsOf(text: string, open: number, scope: Scope, named = false): string[] {
    return argumentsAt(text, open)
      .filter((a) => a !== '')
      .map((a) => {
        // `new Order(Status = status)`: the first name is a field of the record
        const field = named ? /^[A-Za-z_]\w*\s*=(?!=)\s*/.exec(a)?.[0] : undefined;
        return field ? field + this.rewrite(a.slice(field.length), scope) : this.rewrite(a, scope);
      });
  }

  /** Reads `a.b(c)[0].d` from its first name on. */
  private readChain(text: string, at: number, scope: Scope): Read {
    const { owner } = scope;
    const word = /^\w+/.exec(text.slice(at))![0];
    const end = at + word.length;
    const bracket = /^\s*(?=\()/.exec(text.slice(end))?.[0];
    const open = bracket === undefined ? -1 : end + bracket.length;

    if (/^new$/i.test(word)) {
      const type = new RegExp(String.raw`\s+(${PLAIN_TYPE})\s*`, 'iy');
      type.lastIndex = end;
      const m = type.exec(text);
      if (!m) return { out: word, end };
      const next = type.lastIndex;
      const made: TypeRef = { name: m[1], from: owner };
      if (text[next] === '{' || text[next] === '[') {
        // `new List<Id>{ a, b }`, `new Id[2]` or `new Id[]{ a, b }`
        const array = text[next] === '[' ? endOf(text, next) : next;
        const items = array + /^\s*/.exec(text.slice(array))![0].length;
        const close = text[items] === '{' ? endOf(text, items) : array;
        const type = array === next ? made : { ...made, name: `${m[1]}[]` };
        return this.readCalls(text, close, scope, { out: text.slice(at, next) + this.rewrite(text.slice(next, close), scope), type });
      }
      if (text[next] !== '(') return { out: text.slice(at, next), end: next };
      const args = this.argumentsOf(text, next, scope, true);
      const cls = this.project.resolve(m[1], owner);
      if (cls) this.construct(cls, args, owner);
      else if (!isPlatformType(m[1]) && args.some((a) => !/^[A-Za-z_]\w*\s*=(?!=)/.test(a))) this.handOff(`new ${baseType(m[1])}`, args);
      return this.readCalls(text, endOf(text, next), scope, { out: `new ${m[1]}(${args.join(', ')})`, type: made });
    }
    if (/^(?:this|super)$/i.test(word)) {
      const self = /^this$/i.test(word);
      const parent = self ? owner : this.project.lineage(owner)[1];
      if (open >= 0) {
        const args = this.argumentsOf(text, open, scope);
        if (this.isEntry(owner) && self) this.passToOwn(owner, args);
        if (this.isEntry(owner) && self) return { out: `${word}(${args.join(', ')})`, end: endOf(text, open) };
        if (parent && !this.isEntry(parent)) this.runConstructor(parent, args, owner);
        else if (args.length > 0 && !this.isException(owner)) this.handOff(word, args);
        return { out: '', end: endOf(text, open) };
      }
      const member = /^\s*\.\s*([A-Za-z_]\w*)/.exec(text.slice(end));
      if (!member) {
        const whole = `${word}_zz${owner.id}s_`;
        this.noteContents(whole, owner);
        this.others.add(whole.toLowerCase());
        return { out: whole, end };
      }
      const from = end + member[0].length;
      if (/^\s*\(/.test(text.slice(from))) {
        const called: TypeRef | undefined = parent && { name: parent.outer ? `${parent.outer.name}.${parent.name}` : parent.name, from: owner };
        return this.readCalls(text, end, scope, { out: word, type: called, exact: !self });
      }
      const field = this.project.field(owner, member[1]);
      if (!field) return { out: text.slice(at, from), end: from };
      this.load(field.owner);
      const name = this.fieldName(field);
      return this.readCalls(text, from, scope, { out: name, type: { name: field.type, from: field.owner } });
    }
    if (open >= 0) {
      const args = this.argumentsOf(text, open, scope);
      const holder = [owner, ...(owner.outer ? [owner.outer] : [])].find((c) => this.project.methods(c, word, args.length).length > 0);
      const read = this.call(holder && this.project.methods(holder, word, args.length), word, word, args, '');
      return this.readCalls(text, endOf(text, open), scope, read);
    }
    const local = scope.locals.get(word.toLowerCase());
    // `Ids.collect(ids)` next to a variable `ids`: names ignore case, so check which one has the method
    const called = /^\s*\.\s*([A-Za-z_]\w*)\s*\(/.exec(text.slice(end))?.[1];
    const named = this.project.resolve(word, owner);
    const has = (cls: ApexClass | undefined): boolean =>
      cls !== undefined && this.project.lineage(cls).some((c) => c.methods.some((m) => same(m.name, called ?? '')));
    if (local !== undefined && has(named) && !has(this.project.resolve(local, owner))) {
      return this.readCalls(text, end, scope, { out: word, type: undefined, path: [word] });
    }
    if (local !== undefined) return this.readCalls(text, end, scope, { out: word + scope.suffix, type: { name: local, from: owner } });
    const field = this.project.field(owner, word);
    if (field) return this.readCalls(text, end, scope, { out: this.variable(word, scope), type: { name: field.type, from: field.owner } });
    return this.readCalls(text, end, scope, { out: word, type: undefined, path: [word] });
  }

  /** Reads the `.name`, `.name(...)` and `[index]` parts that follow a value or a class name. */
  private readCalls(
    text: string,
    at: number,
    scope: Scope,
    start: { out: string; type?: TypeRef; path?: string[]; exact?: boolean; platform?: boolean }
  ): Read {
    let { out, type, path, platform } = start;
    let end = at;
    for (;;) {
      const rest = text.slice(end);
      if (/^\s*\[/.test(rest) && !path && !/^\s*\[\s*(?:select|find)\b/i.test(rest)) {
        const open = end + rest.indexOf('[');
        const close = endOf(text, open);
        out += `[${this.rewrite(text.slice(open + 1, close - 1), scope)}]`;
        const element = type && elementType(type.name);
        type = element === undefined ? undefined : { name: element, from: type!.from };
        end = close;
        continue;
      }
      const m = /^\s*\??\.\s*([A-Za-z_]\w*)(\s*\()?/.exec(rest);
      if (!m) return { out, end, type, platform };
      const [, name] = m;
      const next = end + m[0].length;
      // A class of the project named by the path so far, unless a longer path names an inner class
      const holder = path ? this.project.resolve(path.join('.'), scope.owner) : type && this.project.resolve(type.name, type.from);
      if (!m[2]) {
        const field = holder && this.project.field(holder, name);
        const inner = path && holder && this.project.resolve([...path, name].join('.'), scope.owner);
        if (field && !this.isEntry(field.owner) && (path ?? this.isRead(field))) {
          this.load(field.owner);
          if (out.includes('(')) this.move(`${out};`);
          out = this.fieldName(field);
          path = undefined;
        } else if (field && path && this.isEntry(field.owner) && !/^class$/i.test(name)) {
          out = field.name;
          path = undefined;
        } else {
          out += `.${name}`;
          if (path && !field) path = [...path, name];
          else path = undefined;
        }
        const owner = type && baseType(type.name);
        platform = !path && !field && (platform === true || (owner !== undefined && !holder && (isPlatformType(owner) || this.project.isRecord(owner))));
        type = inner ? undefined : field && { name: field.type, from: field.owner };
        end = next;
        continue;
      }
      const open = next - 1;
      const args = this.argumentsOf(text, open, scope);
      const label = originalNames(`${path || out.length > 60 || /[()]/.test(out) ? (path?.join('.') ?? holder?.name ?? '') : out}.${name}`).replace(/^\./, '');
      end = endOf(text, open);
      if (holder) {
        const methods = this.project.methods(holder, name, args.length, start.exact && out === start.out);
        if (methods.length === 0 && this.isPlatformMember(holder, name)) out += `.${name}(${args.join(', ')})`;
        else {
          ({ out, type } = this.call(methods, `${out}.${name}`, label, args, path ? '' : out));
          platform = undefined;
          path = undefined;
          continue;
        }
        type = undefined;
        platform = true;
        path = undefined;
        continue;
      }
      const base = path ? path.join('.') : type && baseType(type.name);
      const record = base !== undefined && !path && this.project.isRecord(base);
      const known =
        platform === true ||
        (type !== undefined && isArray(type.name)) ||
        (record && RECORD_METHOD_RE.test(name)) ||
        (base !== undefined && isPlatformType(base)) ||
        (path !== undefined &&
          (path.some((p) => /^(?:class|sObjectType)$/i.test(p)) ||
            /^(?:getSObjectType|getDescribe)$/i.test(name) ||
            isSetting(path, name) ||
            // A value of an enum in the project
            (path.length > 1 && /^(?:name|ordinal|equals|hashCode|toString)$/i.test(name) && this.project.resolve(path.slice(0, -1).join('.'), scope.owner) !== undefined)));
      const receiver = out;
      out += `.${name}(${args.join(', ')})`;
      // `JSON.deserialize(text, Order.class)` can fill any field
      if (known && /^deserialize/i.test(name)) {
        for (const m of args.join().matchAll(/([A-Za-z_][\w.]*)\.class\b/gi)) this.fill(m[1], args[0], scope.owner);
      }
      if (!known) {
        this.handOff(label, path ? args : [...args, receiver]);
      }
      const element = type && elementType(type.name);
      if (element !== undefined && /^(?:get|remove|next)$/i.test(name)) type = { name: element, from: type!.from };
      else if (element !== undefined && /^(?:values|clone|deepClone|iterator)$/i.test(name)) type = { name: `List<${element}>`, from: type!.from };
      else {
        type = undefined;
        platform = known;
      }
      path = undefined;
    }
  }

  private fill(type: string, value: string, from: ApexClass): void {
    const cls = this.project.resolve(type, from);
    if (!cls) return;
    this.load(cls);
    for (const f of this.project.lineage(cls).flatMap((c) => c.fields)) {
      if (this.isRead(f)) this.move(`${this.fieldName(f)} = argument_zz0_(${value});`);
    }
  }

  /** Points a call at a copy of the method, or notes that it can't be followed. */
  private call(methods: Method[] | undefined, written: string, label: string, args: string[], receiver: string): { out: string; type: TypeRef | undefined } {
    const raw = `${written}(${args.join(', ')})`;
    if (!methods || methods.length === 0) {
      this.handOff(label, receiver ? [...args, receiver] : args);
      return { out: raw, type: undefined };
    }
    const type: TypeRef = { name: methods[0].returnType, from: methods[0].owner };
    // The action's own methods are already part of the text
    const others = methods.filter((m) => !this.isEntry(m.owner));
    if (others.length === 0) return { out: raw, type };
    if (receiver.includes('(')) this.move(`${receiver};`);
    if (others.length < methods.length) {
      const extra = this.follow(others, args, label);
      if (extra) this.move(`${extra};`);
      return { out: raw, type };
    }
    return { out: this.follow(others, args, label) ?? raw, type };
  }
}
