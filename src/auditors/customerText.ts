/**
 * INJ-001: customer-written text reaches an agent topic that can also do harm.
 *
 * Whoever wrote a case, an email or a review can put instructions in it. The agent reads them with
 * the rights of the person it is helping, so any action in the same topic can be steered.
 */

import { definitionOf, words } from '../core/verifiedIdentity.js';
import type { ProgramAction, ProgramActionUse, ProgramModel } from '../core/agentProgram.js';
import { originalNames } from '../core/apexCalls.js';
import type { Value } from '../core/apexText.js';
import { isConfirmationVar } from '../core/callerReach.js';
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
}

interface Reader {
  use: ProgramActionUse;
  sources: TextSource[];
  unread: string[];
  /** The records belong to the customer in the chat, who could type the same words there. */
  own: boolean;
}

const VERIFICATION_RE = /\b(?:verif\w*|otp|one time|passcode|authenticat\w*|verification)\b/;
const CHANGE_RE = /\b(?:update|delete|remove|refund|cancel|change|transfer|close|approve|reject|pay|merge|reset|edit|modify)\b/;
const LOG_OBJECT_RE = /(?:^|_)(?:\w*log|\w*audit\w*|\w*attempts?|\w*metrics?|\w*history)(?:__\w)?$/i;
const MINOR_OBJECT_RE = /^(?:Case|Task|Event|Lead)$/i;
const SENSITIVE_FIELD_RE =
  /salary|compensation|payroll|\bssn\b|social_?security|tax_?(?:id|file|number)|national_?id|passport|licen[cs]e_?number|birth_?date|date_?of_?birth|\bdob\b|bank|iban|routing|account_?number|card_?number|\bcvv\b|credit_?score|diagnos|medical|prescription|health|password|home_?address|performance_?(?:notes|rating|review)|disciplin/i;
const SEND_ACTION_RE = /email|chatter|sms|slack|teams|whatsapp|notification|postMessage|sendMessage|externalService/i;
const CHANGE_ACTION_RE = /^(?:quickAction|submit|routeWork|activateSessionPermSet)$/i;

const topicOf = (use: ProgramActionUse): string => use.where.split(':', 1)[0];
const unique = <T>(items: T[]): T[] => [...new Set(items)];

/** Checks who a customer is, or sends them a code. */
function isVerification(action: ProgramAction): boolean {
  const name = words(`${action.name} ${action.target}`).join(' ');
  return VERIFICATION_RE.test(name) && !CHANGE_RE.test(name);
}

/** What creating records of these objects means. Undefined when it only writes a log. */
function creating(objects: string[]): Harm | undefined {
  const business = objects.filter((o) => !LOG_OBJECT_RE.test(o));
  if (business.length === 0 && objects.length > 0) return undefined;
  const names = unique(business).join(', ');
  return { does: `creates ${names || 'records'}`, minor: business.length > 0 && business.every((o) => MINOR_OBJECT_RE.test(o)) };
}

class HarmFinder {
  public constructor(private readonly sources: TextSources) {}

  public of(action: ProgramAction, readsOnlyOwn: boolean, employeeAgent: boolean): Harm[] {
    if (isVerification(action)) return [];
    const target = action.target.split('?')[0];
    const type = action.type.toLowerCase();
    let found: Harm[] | undefined;
    if (type === 'apex') found = this.apex(target);
    else if (type === 'flow') found = this.flow(target, new Set());
    else if (/^(?:generatepromptresponse|prompt|retriever)$/.test(type)) found = [];
    else if (SEND_ACTION_RE.test(target)) return [{ does: 'sends a message' }];
    const sensitive = (harm: Harm): boolean => harm.does.startsWith('reads');
    const harms = (found ?? []).filter((h) => !sensitive(h) || !readsOnlyOwn);
    // Without the code, or with calls that can't be read, the name and description have to do
    const linked = type === 'apex' ? this.sources.linkedApex(target) : undefined;
    const unsure = found === undefined || (linked?.handOffs.length ?? 0) > 0;
    const risk = actionRisk(action, employeeAgent);
    if (harms.length === 0 && unsure && risk === 'mutating') harms.push({ does: 'changes records, going by its name' });
    if (!readsOnlyOwn && risk === 'sensitive read' && !harms.some(sensitive)) harms.push({ does: 'reads sensitive data' });
    return harms;
  }

  private apex(name: string): Harm[] | undefined {
    const linked = this.sources.linkedApex(name);
    if (!linked) return undefined;
    const code = originalNames(linked.code);
    const plain = code.replace(/'(?:\\.|[^'\\])*'/g, (m) => `'${' '.repeat(Math.max(0, m.length - 2))}'`);
    const harms: Array<Harm | undefined> = [];
    const typeOf = (operand: string): string | undefined => {
      const made = /\bnew\s+(?:List\s*<\s*)?([A-Za-z_]\w*)/i.exec(operand)?.[1];
      const variable = /^[A-Za-z_]\w*/.exec(operand.trim())?.[0];
      if (made && !/^(?:List|Set|Map)$/i.test(made)) return made;
      const declared = variable && new RegExp(String.raw`\b(?:List\s*<\s*|Map\s*<\s*\w+\s*,\s*)?([A-Za-z_]\w*)\s*(?:>|\[\s*\])?\s+${variable}\s*[=;:,)]`, 'i').exec(plain)?.[1];
      return declared && !/^(?:return|insert|update|upsert|new)$/i.test(declared) ? declared : undefined;
    };
    for (const op of collectApexDmlOperations(plain)) {
      const verb = op.verb.toLowerCase();
      const object = typeOf(op.operand);
      if (verb === 'insert') harms.push(creating(object ? [object] : []));
      else if (!object || !LOG_OBJECT_RE.test(object)) harms.push({ does: `${verb}s ${object ?? 'records'}` });
    }
    if (/\bApproval\s*\.\s*process\s*\(/i.test(plain)) harms.push({ does: 'submits or decides approvals' });
    if (/\bMessaging\s*\.\s*(?:sendEmail|sendEmailMessage)\s*\(|\.\s*send\s*\(\s*new\s+Set|\bCustomNotification\b/i.test(plain)) harms.push({ does: 'sends a message' });
    if (/\bConnectApi\s*\.\s*\w+\s*\.\s*(?:post|send)\w*\s*\(/i.test(plain)) harms.push({ does: 'sends a message' });
    for (const [, event] of plain.matchAll(/\bEventBus\s*\.\s*publish\s*\(\s*([^;]*)/gi)) {
      if (!LOG_OBJECT_RE.test(typeOf(event) ?? '')) harms.push({ does: 'publishes an event' });
    }
    if (/\bsetMethod\s*\(\s*(?!'(?:GET|HEAD)'\s*\))/i.test(code)) harms.push({ does: 'sends data to another system' });
    const fields = [...code.matchAll(/\bselect\b([\s\S]*?)\bfrom\b/gi)].flatMap((m) => m[1].split(',').map((f) => f.trim()));
    const sensitive = unique(fields.filter((f) => SENSITIVE_FIELD_RE.test(f)));
    if (sensitive.length > 0) harms.push({ does: `reads ${sensitive.slice(0, 4).join(', ')}` });
    return harms.flatMap((h) => h ?? []);
  }

  private flow(name: string, seen: Set<string>): Harm[] | undefined {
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
    for (const [tag, verb] of [['recordUpdates', 'updates'], ['recordDeletes', 'deletes']]) {
      for (const b of extractBlocks(xml, tag)) {
        const object = objectOf(b);
        if (!object || !LOG_OBJECT_RE.test(object)) harms.push({ does: `${verb} ${object ?? 'records'}` });
      }
    }
    const fields = extractBlocks(xml, 'recordLookups').flatMap((b) => [
      ...extractAllTags(b, 'queriedFields'),
      ...extractBlocks(b, 'outputAssignments').flatMap((a) => extractAllTags(a, 'field')),
    ]);
    const sensitive = unique(fields.filter((f) => SENSITIVE_FIELD_RE.test(f)));
    if (sensitive.length > 0) harms.push({ does: `reads ${sensitive.slice(0, 4).join(', ')}` });
    for (const b of extractBlocks(xml, 'actionCalls')) {
      const type = extractFirstTag(b, 'actionType') ?? '';
      const target = extractFirstTag(b, 'actionName') ?? '';
      if (/^apex$/i.test(type)) harms.push(...(this.apex(target) ?? []));
      else if (/^flow$/i.test(type)) harms.push(...(this.flow(target, seen) ?? []));
      else if (SEND_ACTION_RE.test(type)) harms.push({ does: 'sends a message' });
      else if (CHANGE_ACTION_RE.test(type)) harms.push({ does: `runs the '${target}' action` });
    }
    for (const b of extractBlocks(xml, 'subflows')) harms.push(...(this.flow(extractFirstTag(b, 'flowName') ?? '', seen) ?? []));
    return harms.flatMap((h) => h ?? []);
  }
}

/** `yes`: Salesforce asks the person itself. `model`: the model notes down the answer, so text can steer that too. */
function confirmation(action: ProgramAction, use: ProgramActionUse): 'yes' | 'model' | undefined {
  if (action.requireConfirmation) return 'yes';
  const gate = `${use.gate ?? ''} ${use.condition ?? ''}`;
  const required = !/\bor\b|\bnot\b|!=|==\s*(?:false|"")/i.test(gate);
  return required && [...gate.matchAll(/@variables\.(\w+)/g)].some((m) => isConfirmationVar(m[1])) ? 'model' : undefined;
}

export function auditCustomerText(program: ProgramModel, sources: TextSources, edges: TaintEdge[]): { findings: Finding[]; gaps: AuditGap[] } {
  const employeeAgent = program.agentType?.toLowerCase() === 'agentforceemployeeagent';
  const harmFinder = new HarmFinder(sources);
  const edgesOf = (use: ProgramActionUse): TaintEdge[] => edges.filter((e) => e.scope === `${topicOf(use)}::${use.action}`);
  const outputs = new Map<ProgramAction, Map<string, Value>>();

  const readers = new Map<string, Reader[]>();
  for (const use of program.actionUses) {
    const action = definitionOf(program, use);
    if (!action?.target || action.type === 'use' || action.type.startsWith('utils.')) continue;
    if (!outputs.has(action)) outputs.set(action, sources.outputsOf(action));
    const own = !employeeAgent && edgesOf(use).some((e) => e.trustedInputControlsSelection);
    const note = (topic: string, values: Value[]): void => {
      const found = values.flatMap((v) => [...v.text.values()]);
      const unread = unique(values.flatMap((v) => [...v.unread]));
      if (found.length + unread.length > 0) readers.set(topic, [...(readers.get(topic) ?? []), { use, sources: found, unread, own }]);
    };
    const all = [...outputs.get(action)!];
    note(topicOf(use), all.filter(([name]) => !action.outputsDef?.[name]?.hidden).map(([, value]) => value));
    // An output that is kept from the model can still be shown to it through a variable
    for (const effect of program.effects) {
      const output = /^@outputs\.(\w+)$/.exec(effect.value.trim())?.[1];
      const ofThisCall = effect.where === `${topicOf(use)}:action:${use.action}` || (effect.where === use.where && effect.line > use.line && !program.actionUses.some((u) => u.where === use.where && u.line > use.line && u.line < effect.line));
      if (!output || !ofThisCall) continue;
      const value = all.filter(([name]) => name.toLowerCase() === output.toLowerCase()).map(([, v]) => v);
      for (const [topic, shown] of Object.entries(program.shownVariables)) if (shown.includes(effect.var)) note(topic, value);
    }
  }

  const findings: Finding[] = [];
  const gaps: AuditGap[] = [];
  for (const [topic, reading] of readers) {
    const harmful = program.actionUses
      .filter((use) => topicOf(use) === topic)
      .flatMap((use) => {
        const action = definitionOf(program, use);
        if (!action || action.type === 'use' || action.type.startsWith('utils.')) return [];
        const confirmed = confirmation(action, use);
        if (confirmed === 'yes') return [];
        const readsOnlyOwn = edgesOf(use).some((e) => e.trustedInputControlsSelection || e.limitedToSignedInUser);
        const harms = harmFinder.of(action, readsOnlyOwn, employeeAgent);
        return harms.length > 0 ? [{ use, action, harms, confirmed }] : [];
      });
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
    const serious = steered.some((h) => !h.confirmed && h.harms.some((x) => !x.minor));
    const outsider = withText.some((r) => !r.own && r.sources.some((s) => s.author === 'customer'));
    const read = unique(withText.map((r) => `${r.use.action} returns ${unique(r.sources.map((s) => `${s.object}.${s.field}`)).slice(0, 5).join(', ')}`));
    const does = unique(steered.map((h) => `${h.use.action} ${unique(h.harms.map((x) => x.does)).slice(0, 4).join(' and ')}`));
    const notes = [
      ...(withText.every((r) => r.sources.every((s) => s.author === 'possible')) ? ['it is not certain that customers write this text'] : []),
      ...(withText.every((r) => r.own) ? ['the text is limited to the verified customer’s own records'] : []),
      ...(steered.some((h) => h.confirmed) ? ['the model records the confirmation itself, so the text could steer that too'] : []),
    ];
    const actions = unique(steered.map((h) => h.use.action));
    findings.push({
      ruleId: 'INJ-001',
      layer: 'taint',
      severity: serious && outsider ? 'high' : 'medium',
      title: `Customer-written text can steer ${actions.join(', ')} in '${topic}'`,
      location: `${program.file}:${withText[0].use.line}`,
      file: program.file,
      line: withText[0].use.line,
      evidence: `In topic '${topic}', ${read.join('; ')}. In the same topic, ${does.join('; ')}, with no confirmation that Salesforce enforces${notes.length > 0 ? ` (${notes.join('; ')})` : ''}`,
      remediation: `Move ${actions.join(', ')} to a topic that does not read this text, or set \`require_user_confirmation: True\` on each. Also check limits and ownership in the code behind them, because the text can ask for anything the action allows.`,
      metadata: { topic, readers: unique(withText.map((r) => r.use.action)), actions, sources: unique(withText.flatMap((r) => r.sources.map((s) => `${s.object}.${s.field}`))) },
    });
  }
  return { findings, gaps };
}
