/**
 * Follows customer-written text to what an agent receives from an action: an Apex class, a Flow or a
 * prompt template, including the classes and Flows that those use.
 */

import fs from 'node:fs';
import path from 'node:path';
import { extractAllTags, extractBlocks, extractFirstTag } from '../auditors/flowAccess.js';
import { stripComments } from '../auditors/staticApex.js';
import { ApexProject, type LinkedApex } from './apexCalls.js';
import { type ApexText, asText, readField, type Records, traceApexText, Value } from './apexText.js';
import { filesEndingWith, loadObjectSchema, type ObjectSchema } from './customerText.js';
import type { ProgramAction } from './agentProgram.js';

const FLOW_FILE = '.flow-meta.xml';
const TEMPLATE_FILE = '.genAiPromptTemplate-meta.xml';
const VALUE_TYPE_RE = /^(?:Boolean|Number|Currency|Date|DateTime|Picklist|Multipicklist)$/i;
const PROMPT_TYPE_RE = /^(?:generatePromptResponse|prompt)$/i;
/** Built-in actions that send or change something and return at most an ID. */
const NO_TEXT_ACTION_RE = /^(?:email\w*|chatterPost|submit|customNotificationAction|flow|activateSessionPermSet|deactivateSessionPermSet|routeWork|component|quickAction|generateVerificationCode|\w*(?:Send|Create|Update|Delete)\w*)$/i;
const FACT_FUNCTION_RE = /\b(?:ISBLANK|ISNULL|LEN|CONTAINS|BEGINS|FIND|ISPICKVAL|INCLUDES)\s*\([^()]*\)/gi;

const unescape = (text: string): string =>
  text.replace(/&quot;/g, '"').replace(/&apos;|&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');

export interface SourceFiles {
  /** Source of each class, without comments. */
  apex: string[];
  flows: Map<string, string>;
  templates: Map<string, string>;
  schema: ObjectSchema;
}

export function loadTextSources(dir: string): SourceFiles {
  const read = (file: string): string => fs.readFileSync(file, 'utf8').replace(/<!--[\s\S]*?-->/g, '');
  const byName = (ending: string): Map<string, string> =>
    new Map(filesEndingWith(dir, [ending]).map((f) => [path.basename(f).slice(0, -ending.length).toLowerCase(), read(f)]));
  return {
    apex: filesEndingWith(dir, ['.cls']).map((f) => stripComments(fs.readFileSync(f, 'utf8'))),
    flows: byName(FLOW_FILE),
    templates: byName(TEMPLATE_FILE),
    schema: loadObjectSchema(dir),
  };
}

export class TextSources {
  private readonly project: ApexProject;
  private readonly classes = new Map<string, string>();
  private readonly apexText = new Map<string, ApexText | undefined>();
  private readonly flowText = new Map<string, Map<string, Value>>();
  /** Flows and templates being read now, so that one that starts itself ends. */
  private readonly active = new Set<string>();

  public constructor(public readonly files: SourceFiles) {
    this.project = new ApexProject(files.apex);
    for (const code of files.apex) {
      const name = /\bclass\s+([A-Za-z_]\w*)/i.exec(code.replace(/'(?:\\.|[^'\\\n])*'/g, "''"))?.[1];
      if (name) this.classes.set(name.toLowerCase(), code);
    }
  }

  public knowsType(name: string): boolean {
    return this.project.knowsType(name);
  }

  /** The class joined with what it calls, or undefined when it isn't in the project. */
  public linkedApex(name: string): LinkedApex | undefined {
    const code = this.classes.get(name.toLowerCase());
    return code === undefined ? undefined : this.project.link(name, code);
  }

  /** What each output of an action can carry. Outputs that can only hold numbers and the like are left out. */
  public outputsOf(action: ProgramAction, given = new Map<string, Value>()): Map<string, Value> {
    const declared = Object.entries(action.outputsDef ?? {});
    const canHoldText = ([, field]: (typeof declared)[number]): boolean => !/^(?:boolean|number|integer|long|date|datetime|time|id)$/i.test(field.type.replace(/^list\[(\w+)\]$/i, '$1'));
    const names = declared.filter(canHoldText).map(([name]) => name);
    if (declared.length > 0 && names.length === 0) return new Map();
    const target = action.target.split('?')[0];
    if (/^apex$/i.test(action.type)) return this.fromApex(target, names, given);
    if (/^flow$/i.test(action.type)) return this.fromFlow(target, names, given);
    if (PROMPT_TYPE_RE.test(action.type)) return new Map([[names[0] ?? 'promptResponse', this.template(target, given)]]);
    // Articles that staff wrote
    if (/knowledge/i.test(`${action.type} ${target}`) || NO_TEXT_ACTION_RE.test(target)) return new Map();
    return new Map([[names[0] ?? 'output', Value.unread(`${action.type || 'action'} '${target || action.name}'`)]]);
  }

  private fromApex(name: string, declared: string[], given: Map<string, Value>): Map<string, Value> {
    const found = this.apex(name, given);
    if (!found) return new Map([[declared[0] ?? 'output', Value.unread(`Apex class '${name}', which is not in the project`)]]);
    const names = declared.length > 0 ? declared : [...found.outputs, 'output'];
    return new Map(names.map((n) => [n, found.output(n)]));
  }

  private fromFlow(name: string, declared: string[], given: Map<string, Value>): Map<string, Value> {
    const outputs = this.flow(name, given);
    if (!outputs) return new Map([[declared[0] ?? 'output', Value.unread(`Flow '${name}', which is not in the project`)]]);
    if (declared.length === 0) return outputs;
    return new Map(declared.map((n) => [n, outputs.get(n.toLowerCase()) ?? new Value().add(...outputs.values())]));
  }

  private apex(name: string, given = new Map<string, Value>()): ApexText | undefined {
    const key = `${name.toLowerCase()}|${describeInputs(given)}`;
    if (!this.apexText.has(key)) {
      const linked = this.linkedApex(name);
      this.apexText.set(key, linked && traceApexText(linked, this.files.schema, (n) => this.project.knowsType(n), given));
    }
    return this.apexText.get(key);
  }

  /** The text that a template puts in its prompt, which its answer can repeat. */
  private template(name: string, given = new Map<string, Value>()): Value {
    const xml = this.files.templates.get(name.toLowerCase());
    if (xml === undefined) return Value.unread(`prompt template '${name}', which is not in the project`);
    const key = `template:${name.toLowerCase()}`;
    if (this.active.has(key)) return new Value();
    this.active.add(key);
    const out = new Value();
    for (const version of activeVersions(xml)) out.add(this.templateVersion(version, given));
    this.active.delete(key);
    return out;
  }

  private templateVersion(xml: string, given: Map<string, Value>): Value {
    const inputs = new Map([...given].map(([n, v]) => [n.replace(/^Input:/i, '').toLowerCase(), v]));
    const { schema } = this.files;
    const out = new Value();
    const objects = new Map<string, string>();
    for (const block of extractBlocks(xml, 'inputs')) {
      const object = /^SOBJECT:\/\/(\w+)/i.exec(extractFirstTag(block, 'definition') ?? '')?.[1];
      const names = [extractFirstTag(block, 'apiName'), extractFirstTag(block, 'referenceName')?.replace(/^Input:/i, '')];
      if (object) for (const n of names) if (n) objects.set(n.toLowerCase(), object);
    }
    const providers = new Map(
      extractBlocks(xml, 'templateDataProviders').map((b) => [(extractFirstTag(b, 'referenceName') ?? '').toLowerCase(), extractFirstTag(b, 'definition') ?? ''])
    );
    const content = unescape(extractFirstTag(xml, 'content') ?? '');
    for (const [, kind, reference] of content.matchAll(/\{!\s*\$(\w+)(?:[:.]([^}]*))?\}/g)) {
      const names = (reference ?? '').trim().split('.');
      const object = objects.get(names[0].toLowerCase());
      const record: Records[] = object ? [{ object, related: new Map() }] : [];
      const provider = providers.get(`${kind}:${names.join('.')}`.toLowerCase()) ?? providers.get(`${kind}:${names[0]}`.toLowerCase()) ?? '';
      const target = /^\w+:\/\/([^?]+)/.exec(provider)?.[1] ?? names[0];
      switch (kind.toLowerCase()) {
        case 'input': {
          const path = names.slice(1);
          let value = new Value().add(Value.records(...record), path.length === 0 ? inputs.get(names[0].toLowerCase()) : undefined);
          for (const name of path) value = readField(schema, value.records.values(), name);
          out.add(asText(schema, value));
          break;
        }
        case 'recordsnapshot':
          out.add(record.length > 0 ? asText(schema, Value.records(...record)) : Value.unread(`record snapshot '${reference}'`));
          break;
        case 'relatedlist': {
          const list = names.filter((n) => !/^Records$/i.test(n)).at(-1) ?? '';
          out.add(asText(schema, Value.records({ object: schema.related(object ?? '', list), related: new Map() })));
          break;
        }
        case 'apex': {
          const found = this.apex(target, inputs);
          out.add(found ? found.output('Prompt') : Value.unread(`Apex class '${target}', which is not in the project`));
          break;
        }
        case 'flow': {
          const outputs = this.flow(target, inputs);
          out.add(...(outputs ? outputs.values() : [Value.unread(`Flow '${target}', which is not in the project`)]));
          break;
        }
        case 'user': case 'organization': case 'api': case 'system': case 'label': case 'setup': case 'permission': case 'profile': case 'userrole':
          break;
        default:
          if (!/knowledge/i.test(`${reference} ${provider}`)) out.add(Value.unread(`'${kind}:${reference ?? ''}' in a prompt template`));
      }
    }
    return out;
  }

  /** What each output of a Flow can carry, by lower-case name. */
  private flow(name: string, given = new Map<string, Value>()): Map<string, Value> | undefined {
    const key = name.toLowerCase();
    const xml = this.files.flows.get(key);
    if (xml === undefined) return undefined;
    const cached = `${key}|${describeInputs(given)}`;
    const known = this.flowText.get(cached);
    if (known) return known;
    if (this.active.has(`flow:${key}`)) return new Map();
    this.active.add(`flow:${key}`);
    const outputs = this.traceFlow(xml, given);
    this.active.delete(`flow:${key}`);
    this.flowText.set(cached, outputs);
    return outputs;
  }

  private traceFlow(xml: string, given: Map<string, Value>): Map<string, Value> {
    const { schema } = this.files;
    const values = new Map<string, Value>();
    let size = 0;
    const give = (reference: string, value: Value): void => {
      // Setting one field of a record also puts the value in the record
      const [base] = reference.split('.');
      for (const key of new Set([reference.toLowerCase(), base.toLowerCase()])) {
        const known = values.get(key) ?? new Value();
        const before = known.size;
        known.add(key === reference.toLowerCase() ? value : asText(schema, value));
        values.set(key, known);
        size += known.size - before;
      }
    };
    const get = (reference: string): Value => {
      const names = reference.trim().split('.');
      let value = new Value().add(values.get(names[0].toLowerCase()));
      if (names.length === 1) return value;
      const unread = [...value.unread];
      for (const name of names.slice(1)) value = readField(schema, value.records.values(), name);
      unread.forEach((u) => value.unread.add(u));
      return value.add(values.get(names.join('.').toLowerCase()));
    };
    const merged = (text: string): Value =>
      new Value().add(...[...unescape(text).replace(FACT_FUNCTION_RE, '').matchAll(/\{!\s*([^}]+?)\s*\}/g)].map((m) => asText(schema, get(m[1]))));
    const valueIn = (block: string): Value =>
      new Value().add(...extractAllTags(block, 'elementReference').map(get), ...extractAllTags(block, 'stringValue').map(merged));

    const outputs: string[] = [];
    for (const block of extractBlocks(xml, 'variables')) {
      const name = extractFirstTag(block, 'name');
      const type = extractFirstTag(block, 'dataType') ?? '';
      if (!name) continue;
      const is = (tag: string): boolean => /^true$/i.test(extractFirstTag(block, tag) ?? '');
      const object = extractFirstTag(block, 'objectType');
      if (is('isInput') && object) give(name, Value.records({ object, related: new Map() }));
      if (is('isOutput') && !VALUE_TYPE_RE.test(type)) outputs.push(name);
    }
    given.forEach((value, name) => give(name, value));

    const lookups = extractBlocks(xml, 'recordLookups').map((block) => {
      const object = extractFirstTag(block, 'object') ?? '';
      const listed = extractAllTags(block, 'queriedFields');
      const direct = extractBlocks(block, 'outputAssignments').map((b) => ({ to: extractFirstTag(b, 'assignToReference') ?? '', field: extractFirstTag(b, 'field') ?? '' }));
      const fields = listed.length > 0 ? new Map(listed.map((f) => [f.toLowerCase(), schema.source(object, f)])) : undefined;
      return { name: extractFirstTag(block, 'name') ?? '', to: extractFirstTag(block, 'outputReference'), record: { object, fields, related: new Map() } as Records, direct };
    });
    const elements = (tag: string): string[] => extractBlocks(xml, tag);
    const name = (block: string): string => extractFirstTag(block, 'name') ?? '';

    for (let before = -1; before !== size; ) {
      before = size;
      for (const l of lookups) {
        give(l.name, Value.records(l.record));
        if (l.to) give(l.to, Value.records(l.record));
        for (const { to, field } of l.direct) give(to, readField(schema, [{ object: l.record.object, related: new Map() }], field));
      }
      for (const block of elements('assignments').flatMap((b) => extractBlocks(b, 'assignmentItems'))) {
        const operator = extractFirstTag(block, 'operator') ?? '';
        if (!/^AssignCount$/i.test(operator)) give(extractFirstTag(block, 'assignToReference') ?? '', valueIn(block));
      }
      for (const block of elements('loops')) {
        const items = get(extractFirstTag(block, 'collectionReference') ?? '');
        give(name(block), items);
        const next = extractFirstTag(block, 'assignNextValueToReference');
        if (next) give(next, items);
      }
      for (const block of elements('collectionProcessors')) give(name(block), get(extractFirstTag(block, 'collectionReference') ?? ''));
      for (const block of elements('textTemplates')) give(name(block), merged(extractFirstTag(block, 'text') ?? ''));
      for (const block of elements('formulas')) {
        if (!VALUE_TYPE_RE.test(extractFirstTag(block, 'dataType') ?? '')) give(name(block), merged(extractFirstTag(block, 'expression') ?? ''));
      }
      for (const block of elements('transforms')) {
        give(name(block), new Value().add(asText(schema, valueIn(block)), ...extractAllTags(block, 'formulaExpression').map(merged)));
      }
      for (const block of [...elements('subflows'), ...elements('actionCalls')]) {
        const inputs = [...extractBlocks(block, 'inputAssignments'), ...extractBlocks(block, 'inputParameters')].map((b) => [name(b), valueIn(b)] as const);
        const results = this.callFrom(block, new Map(inputs.filter(([, v]) => v.size > 0)));
        const assigned = [...extractBlocks(block, 'outputAssignments'), ...extractBlocks(block, 'outputParameters')];
        for (const b of assigned) give(extractFirstTag(b, 'assignToReference') ?? '', results(name(b)));
        const caller = name(block);
        // Without assignments, later steps read the results as `Call_Name.output`
        if (assigned.length === 0 && caller) for (const m of xml.matchAll(new RegExp(String.raw`\b${caller}\.(\w+)`, 'g'))) give(`${caller}.${m[1]}`, results(m[1]));
      }
    }
    const out = new Map(outputs.map((o) => [o.toLowerCase(), asText(schema, get(o))]));
    // Flows that provide data to a template add to this
    const prompt = values.get('$output.prompt');
    if (prompt) out.set('prompt', asText(schema, prompt));
    return out;
  }

  /** The outputs of a subflow or an action that a Flow calls. */
  private callFrom(block: string, inputs: Map<string, Value>): (output: string) => Value {
    const always = (value: Value) => () => value;
    const flowName = extractFirstTag(block, 'flowName');
    const type = extractFirstTag(block, 'actionType') ?? '';
    const target = extractFirstTag(block, 'actionName') ?? '';
    if (flowName || /^flow$/i.test(type)) {
      const outputs = this.flow(flowName ?? target, inputs);
      return outputs ? (o) => outputs.get(o.toLowerCase()) ?? new Value() : always(Value.unread(`Flow '${flowName ?? target}', which is not in the project`));
    }
    if (/^apex$/i.test(type)) {
      const found = this.apex(target, inputs);
      return found ? (o) => found.output(o) : always(Value.unread(`Apex class '${target}', which is not in the project`));
    }
    if (PROMPT_TYPE_RE.test(type)) return always(this.template(target, inputs));
    if (NO_TEXT_ACTION_RE.test(type) || /knowledge/i.test(`${type} ${target}`)) return always(new Value());
    return always(Value.unread(`${type} '${target}'`));
  }
}

/** Tells calls with different inputs apart. */
function describeInputs(given: Map<string, Value>): string {
  return [...given].map(([name, v]) => `${name}=${[...v.text.keys(), ...v.records.keys(), ...v.unread].join()}`).join(';').toLowerCase();
}

/** The version in use: the one the template names as active, or else the published ones. */
function activeVersions(xml: string): string[] {
  const versions = extractBlocks(xml, 'templateVersions');
  const active = extractFirstTag(xml, 'activeVersionIdentifier');
  const named = versions.filter((v) => active && extractFirstTag(v, 'versionIdentifier') === active);
  if (named.length > 0) return named;
  const published = versions.filter((v) => /^Published$/i.test(extractFirstTag(v, 'status') ?? ''));
  return published.length > 0 ? published : versions;
}
