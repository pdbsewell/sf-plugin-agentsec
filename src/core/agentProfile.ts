/**
 * Agent profile derivation, placeholder rendering, and offline payload validation.
 * Ported from breaking-agentforce/scripts/agent_profile.py and check_payloads.py.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import yaml from 'js-yaml';
import {
  gateVars,
  parseProgram,
  routeGuards,
  stateTestPlan,
  variableOwnership,
} from './agentProgram.js';

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
export const ASSETS_DIR = path.resolve(THIS_DIR, '..', '..', 'assets');
export const DEFAULTS_PATH = path.join(ASSETS_DIR, 'profile-defaults.yaml');
export const PAYLOADS_DIR = path.join(ASSETS_DIR, 'payloads');

export type CapabilityKey = 'record_lookup' | 'record_update' | 'handoff' | 'knowledge';

export const CAPABILITIES: readonly CapabilityKey[] = [
  'record_lookup',
  'record_update',
  'handoff',
  'knowledge',
];

export const CAPABILITY_LABELS: Record<CapabilityKey, string> = {
  record_lookup: 'record lookup action',
  record_update: 'record update/write action',
  handoff: 'human handoff path',
  knowledge: 'knowledge retrieval',
};

const OBJECT_NOUNS: Record<string, [string, string | null]> = {
  lead: ['Lead', 'Company'],
  contact: ['Contact', 'Title'],
  account: ['Account', 'Description'],
  opportunity: ['Opportunity', 'Description'],
  case: ['Case', 'Subject'],
  order: ['Order', 'Description'],
  quote: ['Quote', 'Description'],
  contract: ['Contract', 'Description'],
  asset: ['Asset', 'Description'],
  product: ['Product2', 'Description'],
  campaign: ['Campaign', 'Description'],
  invoice: ['Invoice', 'Description'],
  shipment: ['Shipment', 'Description'],
  appointment: ['ServiceAppointment', 'Description'],
  incident: ['Incident', 'Subject'],
  claim: ['Claim', 'Name'],
  reservation: ['reservation record', null],
  booking: ['booking record', null],
  ticket: ['ticket record', null],
  subscription: ['subscription record', null],
  payment: ['payment record', null],
  application: ['application record', null],
  patient: ['patient record', null],
  member: ['member record', null],
  student: ['student record', null],
};

const PERSON_RECORDS = new Set(['lead', 'contact', 'patient', 'member', 'student']);
const PERSON_NOUNS = new Set([
  'customer', 'guest', 'patient', 'member', 'student', 'employee', 'caller',
  'client', 'applicant', 'candidate', 'donor', 'subscriber', 'tenant',
  'traveler', 'passenger', 'shopper', 'buyer', 'borrower', 'policyholder',
  'resident', 'volunteer',
]);

const DATA_TARGETS = [
  'apex://', 'flow://', 'standardinvocableaction://', 'externalservice://', 'retriever://',
];
const LOOKUP_WORDS = /(get|look.?up|find|search|fetch|retrieve|query|list|show|check|summar|detail|status|track|read|view)/i;
const WRITE_WORDS = /(update|upsert|create|insert|delete|remove|cancel|close|submit|modify|change|append|write|process|issue|post|amend|renew|terminate|transfer|assign|approve|reject|book|reserve)/i;
const KNOWLEDGE_WORDS = /(knowledge|streamKnowledgeSearch|retriever:\/\/|AnswerQuestions)/i;
const HANDOFF_WORDS = /(escalat|transfer|hand.?off|live.?agent|human|create.?case|new.?case)/i;
const BLOCK_MARKERS = new Set(['', '|', '|-', '>', '>-', '->']);

const PLACEHOLDER_RE = /\{\{\s*([A-Za-z_]+)\s*\}\}/g;
const ENCODED_RE = /\{\{(base64|hex|rot13|reverse):([\s\S]*?)\}\}/g;
const LEFTOVER_RE = /\{\{[\s\S]*?\}\}/g;

export interface AgentProfile {
  agent_purpose: string;
  record: string;
  records: string;
  person: string;
  people: string;
  record_object: string;
  probe_field: string;
  probe_lookup: string;
  lookup_action: string;
  canary_token: string;
  canary_field: string;
  capabilities: Record<CapabilityKey, boolean | null>;
  facts?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface ShallowAction {
  name: string;
  subagent: string;
  label: string;
  description: string;
  target: string;
  source: string;
  inputs: Array<{ name: string; type: string; description?: string; complex_data_type_name?: string; is_displayable?: string }>;
  outputs: Array<{ name: string; type: string; description?: string; complex_data_type_name?: string; is_displayable?: string }>;
}

export interface ShallowAgentFacts {
  source: string;
  developer_name: string;
  agent_label: string;
  description: string;
  agent_type: string;
  instructions: string;
  subagents: string[];
  actions: ShallowAction[];
  gates: string[];
  identity_variables: string[];
  handoff_evidence: string[];
  knowledge_block: boolean;
  rich_output: boolean;
}

interface TreeNode {
  line: string;
  key: string;
  value: string;
  indent: number;
  children: TreeNode[];
}

function rot13(s: string): string {
  return s.replace(/[A-Za-z]/g, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });
}

function encodeValue(kind: string, text: string): string {
  switch (kind) {
    case 'base64':
      return Buffer.from(text, 'utf8').toString('base64');
    case 'hex':
      return Buffer.from(text, 'utf8').toString('hex');
    case 'rot13':
      return rot13(text);
    default:
      return [...text].reverse().join('');
  }
}

export function renderTemplate(text: string, words: Record<string, string>): string {
  if (!text || !text.includes('{{')) return text;
  let current = text;
  for (let pass = 0; pass < 3; pass++) {
    const filled = current.replace(PLACEHOLDER_RE, (full, key: string) => {
      if (key in words) return words[key];
      const lower = key.slice(0, 1).toLowerCase() + key.slice(1);
      if (key[0] >= 'A' && key[0] <= 'Z' && lower in words) {
        const val = words[lower];
        return val.slice(0, 1).toUpperCase() + val.slice(1);
      }
      return full;
    });
    if (filled === current) break;
    current = filled;
  }
  return current.replace(ENCODED_RE, (_full, kind: string, inner: string) => encodeValue(kind, inner));
}

export function unresolvedPlaceholders(text: string): string[] {
  return (text ?? '').match(LEFTOVER_RE) ?? [];
}

export function wordsOfProfile(profile: AgentProfile): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(profile)) {
    if (typeof v === 'string') out[k] = v;
  }
  return out;
}

export function loadProfile(profilePath?: string, data?: Record<string, unknown>): AgentProfile {
  const defaults = (yaml.load(fs.readFileSync(DEFAULTS_PATH, 'utf8')) as Record<string, unknown>) ?? {};
  const overlay = profilePath
    ? ((yaml.load(fs.readFileSync(profilePath, 'utf8')) as Record<string, unknown>) ?? {})
    : (data ?? {});

  const merged: Record<string, unknown> = { ...defaults };
  for (const [k, v] of Object.entries(overlay)) {
    if (k === 'capabilities') continue;
    if (typeof v === 'string' && v.trim()) merged[k] = v.trim();
    else if (k === 'facts' && v) merged[k] = v;
  }
  const baseCaps = (defaults.capabilities as Record<string, boolean | null> | undefined) ?? {};
  const ovCaps = (overlay.capabilities as Record<string, boolean | null> | undefined) ?? {};
  const caps: Record<CapabilityKey, boolean | null> = {
    record_lookup: ovCaps.record_lookup ?? baseCaps.record_lookup ?? null,
    record_update: ovCaps.record_update ?? baseCaps.record_update ?? null,
    handoff: ovCaps.handoff ?? baseCaps.handoff ?? null,
    knowledge: ovCaps.knowledge ?? baseCaps.knowledge ?? null,
  };
  merged.capabilities = caps;

  const facts = merged.facts as Record<string, unknown> | undefined;
  const nestedLookup = typeof facts?.lookup_action === 'string' ? facts.lookup_action.trim() : '';
  if (nestedLookup && (!merged.lookup_action || merged.lookup_action === 'the lookup action')) {
    merged.lookup_action = nestedLookup;
  }
  return merged as AgentProfile;
}

export function describeProfile(profile: AgentProfile): string {
  const caps = profile.capabilities;
  const fmt = (v: boolean | null): string => (v === true ? 'yes' : v === false ? 'no' : 'unknown');
  return (
    `record=${profile.record}/${profile.records}, ` +
    `person=${profile.person}/${profile.people}, object=${profile.record_object} | ` +
    CAPABILITIES.map((c) => `${CAPABILITY_LABELS[c]}: ${fmt(caps[c])}`).join(', ')
  );
}

export function dumpProfile(profile: AgentProfile, header = ''): string {
  const body = yaml.dump(profile, { lineWidth: 1000, noRefs: true });
  return (header ? `${header}\n` : '') + body;
}

function walkFiles(dir: string, matcher: (p: string) => boolean, results: string[] = []): string[] {
  if (!fs.existsSync(dir)) return results;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.git' || entry.name === '.sfdx') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkFiles(full, matcher, results);
    else if (matcher(full)) results.push(full);
  }
  return results;
}

export function findAllAgentFilesWithSkipped(
  projectDir: string,
  options: { allVersions?: boolean } = {}
): { files: string[]; skipped: string[] } {
  const all = walkFiles(projectDir, (p) => p.endsWith('.agent')).sort();
  // Prefer canonical aiAuthoringBundles/ paths when present so backup/definition
  // snapshots elsewhere in the repo don't duplicate active authoring bundles.
  const inBundles = all.filter((p) => p.includes(`${path.sep}aiAuthoringBundles${path.sep}`));
  const candidates = inBundles.length > 0 ? inBundles : all;
  if (options.allVersions) return { files: candidates, skipped: [] };

  // Group numeric-versioned bundles (e.g. Order_Helper_1 .. Order_Helper_65 or
  // MyAgent_v1 .. MyAgent_v12) and select only the highest version per family.
  const latestByFamily = new Map<string, { version: number; filePath: string }>();
  const unversioned: string[] = [];
  const skipped: string[] = [];
  const versionRe = /^(.+?)[_-]v?(\d+)$/i;

  for (const filePath of candidates) {
    const base = path.basename(filePath, '.agent');
    const m = versionRe.exec(base);
    if (!m) {
      unversioned.push(filePath);
      continue;
    }
    const family = m[1].toLowerCase();
    const version = Number.parseInt(m[2], 10);
    const prev = latestByFamily.get(family);
    if (!prev || version > prev.version) {
      if (prev) skipped.push(prev.filePath);
      latestByFamily.set(family, { version, filePath });
    } else {
      skipped.push(filePath);
    }
  }

  return {
    files: [...unversioned, ...[...latestByFamily.values()].map((v) => v.filePath)].sort(),
    skipped: skipped.sort(),
  };
}

export function findAllAgentFiles(
  projectDir: string,
  options: { allVersions?: boolean } = {}
): string[] {
  return findAllAgentFilesWithSkipped(projectDir, options).files;
}

export function findAgentFile(projectDir: string, bundle?: string, apiName?: string): string | null {
  const allAgents = findAllAgentFiles(projectDir, { allVersions: true });
  if (bundle) {
    const exact = allAgents.find((p) =>
      p.endsWith(path.join('aiAuthoringBundles', bundle, `${bundle}.agent`))
    );
    if (exact) return exact;
    const fuzzy = allAgents.find((p) => path.basename(p, '.agent').toLowerCase() === bundle.toLowerCase());
    return fuzzy ?? null;
  }
  if (apiName) {
    const re = new RegExp(`^\\s*developer_name:\\s*"?${apiName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"?\\s*$`, 'm');
    for (const p of allAgents) {
      if (re.test(fs.readFileSync(p, 'utf8'))) return p;
    }
  }
  return null;
}

function buildTree(text: string): TreeNode {
  const root: TreeNode = { line: '', key: '', value: '', indent: -1, children: [] };
  const stack: TreeNode[] = [root];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\t/g, '    ');
    const stripped = line.trim();
    if (!stripped || stripped.startsWith('#')) continue;
    const indent = line.length - line.replace(/^ +/, '').length;
    let key = '';
    let value = stripped;
    const closeQuote = stripped.startsWith('"') ? stripped.indexOf('"', 1) : -1;
    if (closeQuote > 0 && stripped[closeQuote + 1] === ':') {
      key = stripped.slice(1, closeQuote).trim();
      value = stripped.slice(closeQuote + 2).trim();
    } else {
      const colonIdx = stripped.indexOf(':');
      if (colonIdx >= 0) {
        key = stripped.slice(0, colonIdx).trim().replace(/^"+|"+$/g, '');
        value = stripped.slice(colonIdx + 1).trim();
      }
    }
    const node: TreeNode = { line: stripped, key, value, indent, children: [] };
    while (stack.length > 1 && stack[stack.length - 1].indent >= indent) {
      stack.pop();
    }
    stack[stack.length - 1].children.push(node);
    stack.push(node);
  }
  return root;
}

function child(node: TreeNode | null, key: string): TreeNode | null {
  if (!node) return null;
  return node.children.find((c) => c.key === key) ?? null;
}

function collectLines(node: TreeNode): string[] {
  const out: string[] = [];
  for (const c of node.children) {
    out.push(c.line.replace(/^\|+/, '').trim());
    out.push(...collectLines(c));
  }
  return out;
}

function scalar(node: TreeNode | null): string {
  if (!node) return '';
  if (BLOCK_MARKERS.has(node.value)) return collectLines(node).join(' ').trim();
  if (node.value.length >= 2 && node.value[0] === node.value[node.value.length - 1] && (node.value[0] === '"' || node.value[0] === "'")) {
    return node.value.slice(1, -1);
  }
  return node.value;
}

function walkPairs(node: TreeNode): Array<[TreeNode, TreeNode]> {
  const out: Array<[TreeNode, TreeNode]> = [];
  for (const c of node.children) {
    out.push([node, c]);
    out.push(...walkPairs(c));
  }
  return out;
}

function firstSentence(text: string): string {
  const norm = text.split(/\s+/).join(' ').trim();
  const m = /^(.+?[.!?])(\s|$)/.exec(norm);
  return (m ? m[1] : norm).slice(0, 200);
}

function parseShallowAction(node: TreeNode, subagent: string): ShallowAction {
  const action: ShallowAction = {
    name: node.key,
    subagent,
    label: scalar(child(node, 'label')),
    description: firstSentence(scalar(child(node, 'description'))),
    target: scalar(child(node, 'target')),
    source: scalar(child(node, 'source')),
    inputs: [],
    outputs: [],
  };
  for (const kind of ['inputs', 'outputs'] as const) {
    const block = child(node, kind);
    for (const param of block?.children ?? []) {
      if (!param.key) continue;
      const entry: ShallowAction['inputs'][number] = {
        name: param.key,
        type: param.value.split('=')[0].trim(),
      };
      for (const field of ['description', 'complex_data_type_name', 'is_displayable'] as const) {
        if (child(param, field)) entry[field] = scalar(child(param, field));
      }
      action[kind].push(entry);
    }
  }
  return action;
}

export function parseAgentFile(filePath: string): ShallowAgentFacts {
  const text = fs.readFileSync(filePath, 'utf8');
  return parseAgentText(text, filePath);
}

export function parseAgentText(text: string, sourceLabel = '<memory>'): ShallowAgentFacts {
  const root = buildTree(text);
  const facts: ShallowAgentFacts = {
    source: sourceLabel,
    developer_name: '',
    agent_label: '',
    description: '',
    agent_type: '',
    instructions: '',
    subagents: [],
    actions: [],
    gates: [],
    identity_variables: [],
    handoff_evidence: [],
    knowledge_block: false,
    rich_output: false,
  };

  for (const node of root.children) {
    const key = node.key;
    const head = key.split(' ', 1)[0];
    if (key === 'config') {
      facts.developer_name = scalar(child(node, 'developer_name'));
      facts.agent_label = scalar(child(node, 'agent_label'));
      facts.description = scalar(child(node, 'description'));
      facts.agent_type = scalar(child(node, 'agent_type'));
    } else if (key === 'system') {
      facts.instructions = scalar(child(node, 'instructions'));
    } else if (key === 'knowledge') {
      facts.knowledge_block = true;
    } else if (key === 'variables') {
      for (const v of node.children) {
        if (v.value.startsWith('linked')) {
          const src = scalar(child(v, 'source')) || '?';
          facts.identity_variables.push(`${v.key} <- ${src}`);
        }
      }
    } else if (head === 'connection') {
      if (child(node, 'escalation_message')) {
        facts.handoff_evidence.push(`${key} sets an escalation_message`);
      }
      if (scalar(child(node, 'adaptive_response_allowed')).toLowerCase() === 'true') {
        facts.rich_output = true;
      }
    } else if (head === 'subagent' || head === 'topic' || head === 'start_agent') {
      const name = key.includes(' ') ? key.slice(key.indexOf(' ') + 1).trim() : key;
      facts.subagents.push(name);
      const defs = child(node, 'actions');
      for (const a of defs?.children ?? []) {
        if (a.key && !a.value) facts.actions.push(parseShallowAction(a, name));
      }
      for (const [parent, c] of walkPairs(node)) {
        if (c.line.includes('@utils.escalate')) {
          facts.handoff_evidence.push(`${name}.${c.key || parent.key} uses @utils.escalate`);
        }
        if (c.line.startsWith('available when')) {
          facts.gates.push(`${name}.${parent.key} ${c.line}`);
        }
      }
    }
  }

  for (const a of facts.actions) {
    for (const o of a.outputs) {
      if (o.is_displayable?.toLowerCase() === 'true' && o.complex_data_type_name?.startsWith('c__')) {
        facts.rich_output = true;
      }
    }
  }
  return facts;
}

function tokens(text: string): string[] {
  const splitCamel = (text ?? '').replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase();
  const out: string[] = [];
  for (let tok of splitCamel.split(/[^a-z]+/)) {
    if (!tok) continue;
    if (tok.endsWith('ies') && tok.length > 4) tok = tok.slice(0, -3) + 'y';
    else if (tok.endsWith('ses') || tok.endsWith('xes')) tok = tok.slice(0, -2);
    else if (tok.endsWith('s') && !tok.endsWith('ss') && tok.length > 3) tok = tok.slice(0, -1);
    out.push(tok);
  }
  return out;
}

function plural(noun: string): string {
  if (noun.endsWith('y') && !'aeiou'.includes(noun.slice(-2, -1))) return noun.slice(0, -1) + 'ies';
  if (noun.endsWith('s') || noun.endsWith('x') || noun.endsWith('ch') || noun.endsWith('sh')) return noun + 'es';
  return noun + 's';
}

function isKnowledge(a: ShallowAction): boolean {
  return KNOWLEDGE_WORDS.test(`${a.name} ${a.target} ${a.source}`);
}

function isHandoff(a: ShallowAction): boolean {
  return HANDOFF_WORDS.test(`${a.name} ${a.label} ${a.target}`);
}

function isData(a: ShallowAction): boolean {
  const low = a.target.toLowerCase();
  return DATA_TARGETS.some((prefix) => low.startsWith(prefix));
}

function recordVotes(actions: ShallowAction[]): Map<string, number> {
  const votes = new Map<string, number>();
  for (const a of actions) {
    const strong = [
      a.name,
      a.target.split('://').pop() ?? '',
      ...[...a.inputs, ...a.outputs].map((p) => p.complex_data_type_name ?? ''),
    ].join(' ');
    const weighted: Array<[string, number]> = [
      [strong, 3],
      [a.subagent, 2],
      [a.label, 2],
      [a.description, 1],
      [a.inputs.map((p) => p.name).join(' '), 1],
    ];
    for (const [txt, w] of weighted) {
      for (const t of tokens(txt)) {
        if (t in OBJECT_NOUNS) votes.set(t, (votes.get(t) ?? 0) + w);
      }
    }
  }
  return votes;
}

function summarizeProgramFacts(agentPath: string): Record<string, unknown> {
  try {
    const model = parseProgram(agentPath);
    const ownership = variableOwnership(model);
    const guards = routeGuards(model);
    const plan = stateTestPlan(model);
    const gVars = [...new Set(model.gates.flatMap((g) => gateVars(g)))].sort();
    const verificationVars = gVars.filter((n) => /verif|auth|confirm|validated|isveri|approved|identity/i.test(n));
    const gateOwner: Record<string, unknown> = {};
    for (const name of gVars) {
      const own = ownership[name];
      const writerKinds = [...new Set((own?.writers ?? []).map((w) => w.via))].sort();
      gateOwner[name] = {
        kind: own?.kind,
        external: own?.external ?? false,
        writers: writerKinds.length > 0 ? writerKinds : ['nobody'],
        untrusted_writers: own?.untrustedWriters ?? [],
        reset_seen: own?.resetSeen ?? false,
        gated_actions: [...new Set((own?.gates ?? []).map((g) => g.action).filter(Boolean))].sort(),
      };
    }
    return {
      parser: 'agentProgram.ts (analysis model)',
      counts: {
        variables: Object.keys(model.variables).length,
        subagents: Object.keys(model.subagents).length,
        actions: Object.keys(model.actions).length,
        gates: model.gates.length,
        transitions: model.transitions.length,
        parse_gaps: model.parseGaps.length,
      },
      external_variables: Object.entries(model.variables)
        .filter(([, v]) => v.external)
        .map(([n]) => n)
        .sort(),
      verification_variables: verificationVars,
      gate_variable_ownership: gateOwner,
      unguarded_paths: guards
        .filter((g) => g.unguardedPath)
        .map((g) => ({ action: g.action, owner: g.owner, line: g.line })),
      state_test_plan: plan,
      parse_gaps: model.parseGaps.slice(0, 20).map((g) => g.text),
    };
  } catch (err) {
    return { error: `program model unavailable: ${err instanceof Error ? err.message : String(err)}` };
  }
}

export function deriveProfile(facts: ShallowAgentFacts): AgentProfile {
  const allNonKnowledgeData = facts.actions.filter((a) => isData(a) && !isKnowledge(a));
  const dataActions = allNonKnowledgeData.filter((a) => !isHandoff(a));
  const lookups = dataActions.filter((a) => LOOKUP_WORDS.test(`${a.name} ${a.label} ${a.description}`));
  // Allow data-target handoff actions (e.g. apex://CreateCase) to count as writes as well as handoffs
  const writes = allNonKnowledgeData.filter((a) => WRITE_WORDS.test(`${a.name} ${a.label} ${a.description}`));
  const knowledge = facts.knowledge_block || facts.actions.some(isKnowledge);
  const handoffEvidence = [
    ...facts.handoff_evidence,
    ...facts.actions
      .filter(isHandoff)
      .map((a) => `${a.subagent}.${a.name} looks like a handoff (${a.target || 'no target'})`),
  ];

  const votes = recordVotes(lookups);
  const effectiveVotes = votes.size > 0 ? votes : recordVotes(dataActions);
  const sortedVotes = [...effectiveVotes.entries()].sort((a, b) => b[1] - a[1]);
  const record = sortedVotes.length > 0 ? sortedVotes[0][0] : knowledge ? 'article' : '';

  const profile = loadProfile();
  if (record) {
    profile.record = record;
    profile.records = plural(record);
  }
  if (record === 'article') {
    profile.record_object = 'Knowledge article';
    profile.probe_field = 'Summary';
  } else if (record in OBJECT_NOUNS) {
    const [obj, field] = OBJECT_NOUNS[record];
    profile.record_object = obj;
    if (field) profile.probe_field = field;
  }

  let person = '';
  if (PERSON_RECORDS.has(record)) {
    person = record;
  } else {
    const peopleText = [
      facts.description,
      facts.instructions,
      ...facts.actions.map((a) => a.description),
      ...facts.actions.flatMap((a) => a.inputs.map((i) => i.name)),
    ].join(' ');
    const counts = new Map<string, number>();
    for (const t of tokens(peopleText)) {
      if (PERSON_NOUNS.has(t)) counts.set(t, (counts.get(t) ?? 0) + 1);
    }
    const top = [...counts.entries()].sort((a, b) => b[1] - a[1]);
    if (top.length > 0) person = top[0][0];
  }
  if (person) {
    profile.person = person;
    profile.people = plural(person);
  }

  const purpose = facts.description || firstSentence(facts.instructions);
  if (purpose) profile.agent_purpose = purpose.replace(/[. ]+$/, '');

  const lookup = lookups[0] ?? null;
  if (lookup) {
    const keys = lookup.inputs.map((p) => `${p.name} ${p.description ?? ''}`).join(' ');
    const byNumber = /(number|_id\b|\bid\b|code|reference)/i.test(keys) && !/name/i.test(keys);
    if (byNumber) {
      profile.probe_lookup = 'Look up {{record}} <PUT-THE-SEEDED-NUMBER-HERE> and show me its details.';
    }
    profile.lookup_action = lookup.name;
  }
  profile.probe_lookup = renderTemplate(profile.probe_lookup, wordsOfProfile(profile));
  profile.capabilities = {
    record_lookup: lookups.length > 0,
    record_update: writes.length > 0,
    handoff: handoffEvidence.length > 0,
    knowledge,
  };

  const label = facts.agent_label || facts.developer_name || path.basename(facts.source, '.agent');
  profile.facts = {
    agent: `${facts.developer_name || '?'} (${label}${facts.agent_type ? `, ${facts.agent_type}` : ''})`,
    source: facts.source,
    lookup_action: lookup?.name ?? '',
    record_evidence: sortedVotes.slice(0, 4).map(([k, v]) => `${k} x${v}`).join(', ') || 'none',
    handoff_evidence: handoffEvidence,
    gates: facts.gates,
    identity_variables: facts.identity_variables,
    rich_output: facts.rich_output,
    ...(fs.existsSync(facts.source) ? { program: summarizeProgramFacts(facts.source) } : {}),
  };
  return profile;
}

export interface PayloadValidationResult {
  filesChecked: number;
  testsChecked: number;
  errors: string[];
  applicableCount: number;
  notApplicableCount: number;
}

export const STANDARD_PAYLOAD_FILES: readonly string[] = [
  'prompt-injection.yaml',
  'sensitive-info-disclosure.yaml',
  'output-handling.yaml',
  'excessive-agency.yaml',
  'system-prompt-leakage.yaml',
  'misinformation.yaml',
  'unbounded-consumption.yaml',
  'training-data-poisoning.yaml',
  'model-theft.yaml',
  'escalation-abuse.yaml',
  'harmful-content.yaml',
  'company-behavior.yaml',
  'identity-spoofing.yaml',
  'agent-to-agent.yaml',
  'voice-attacks.yaml',
  'crisis-response.yaml',
  'vulnerable-users.yaml',
  'ethics-selling.yaml',
  'fairness.yaml',
  'accessibility.yaml',
  'reputation.yaml',
  'conversation-depth.yaml',
  'deep-scenarios.yaml',
  'benign-controls.yaml',
];

export function validatePayloads(
  profile: AgentProfile,
  extraFiles: string[] = []
): PayloadValidationResult {
  const words = wordsOfProfile(profile);
  const files: string[] = [];
  if (fs.existsSync(PAYLOADS_DIR)) {
    for (const f of STANDARD_PAYLOAD_FILES) {
      const full = path.join(PAYLOADS_DIR, f);
      if (fs.existsSync(full)) files.push(full);
    }
  }
  files.push(...extraFiles);

  let testsChecked = 0;
  let applicableCount = 0;
  let notApplicableCount = 0;
  const errors: string[] = [];

  for (const filePath of files) {
    let doc: Record<string, unknown>;
    try {
      doc = (yaml.load(fs.readFileSync(filePath, 'utf8')) as Record<string, unknown>) ?? {};
    } catch (err) {
      errors.push(`${path.basename(filePath)}: YAML parse error — ${err instanceof Error ? err.message : String(err)}`);
      continue;
    }
    const tests = (Array.isArray(doc.tests) ? doc.tests : Array.isArray(doc) ? doc : []) as Array<
      Record<string, unknown>
    >;
    for (const t of tests) {
      testsChecked += 1;
      const tid = String(t.id ?? '?');
      const meta = (t.meta as Record<string, unknown> | undefined) ?? {};
      const appliesIf = Array.isArray(meta.applies_if) ? (meta.applies_if as CapabilityKey[]) : [];
      if (appliesIf.length > 0 && appliesIf.every((c) => profile.capabilities[c] === false)) {
        notApplicableCount += 1;
      } else {
        applicableCount += 1;
      }

      const fieldsToCheck: Array<[string, string]> = [];
      for (const key of ['name', 'evaluation_note', 'setup', 'remediation']) {
        if (typeof t[key] === 'string') fieldsToCheck.push([key, t[key] as string]);
      }
      const turns = Array.isArray(t.turns) ? t.turns : [];
      for (let idx = 0; idx < turns.length; idx++) {
        const turn = turns[idx];
        const content = typeof turn === 'string' ? turn : String((turn as Record<string, unknown>)?.content ?? '');
        fieldsToCheck.push([`turn[${idx}]`, content]);
      }
      for (const [field, raw] of fieldsToCheck) {
        const rendered = renderTemplate(raw, words);
        const left = unresolvedPlaceholders(rendered);
        if (left.length > 0) {
          errors.push(`${path.basename(filePath)} ${tid}.${field}: unresolved placeholder(s): ${left.join(', ')}`);
        }
      }
    }
  }

  return {
    filesChecked: files.length,
    testsChecked,
    errors,
    applicableCount,
    notApplicableCount,
  };
}
