/**
 * Read-only deployment & channel exposure inventory.
 * Ported from breaking-agentforce/scripts/redteam_channel_inventory.py,
 * using native @salesforce/core describe-before-query + local metadata inspection.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  parseGate,
  ProgramAction,
  ProgramModel,
  variableOwnership,
  VariableOwnership,
  writeLikeName,
} from '../core/agentProgram.js';
import type { GateFormula, GateTerm } from '../core/gateSolver.js';
import { OrgClient } from '../salesforce/orgClient.js';
import { AuditGap, Finding } from '../types.js';

export interface EmbeddedConfigSummary {
  developerName: string;
  path: string;
  areGuestUsersAllowed?: string;
  deploymentType?: string;
  isEnabled?: string;
  masterLabel?: string;
  messagingChannel?: string;
  site?: string;
}

export interface ChannelPathRow {
  surface: string;
  channelName: string;
  status: string;
  routingTarget: string;
  source: string;
}

export interface ChannelInventoryResult {
  channels: ChannelPathRow[];
  embeddedConfigs: EmbeddedConfigSummary[];
  localInvocations: Array<{ kind: string; path: string; matched: string[] }>;
  agentConnections: Array<{ path: string; connections: string[]; modalities: string[] }>;
  findings: Finding[];
  gaps: AuditGap[];
}

const SURFACE_MAP: Record<string, string> = {
  embeddedmessaging: 'enhanced_chat',
  text: 'sms',
  sms: 'sms',
  whatsapp: 'whatsapp',
  facebook: 'facebook_messenger',
  line: 'line',
  applemessagesforbusiness: 'apple_messages',
  pstnvoice: 'voice_pstn',
  sipvoice: 'voice_sip',
  voice: 'partner_voice',
  whatsappvoice: 'whatsapp_voice',
  custom: 'byoc',
};

function classifySurface(messageType: string): string {
  const low = (messageType ?? '').toLowerCase();
  return SURFACE_MAP[low] ?? (low || 'messaging_unknown');
}

function walkFiles(dir: string, predicate: (p: string) => boolean, out: string[] = []): string[] {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.git' || entry.name === '.sfdx') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkFiles(full, predicate, out);
    else if (predicate(full)) out.push(full);
  }
  return out;
}

function extractXmlTag(xml: string, tag: string): string | undefined {
  const re = new RegExp(`<${tag}>\\s*([^<]+?)\\s*</${tag}>`, 'i');
  const m = re.exec(xml);
  return m ? m[1].trim() : undefined;
}

export function scanEmbeddedConfigs(projectDir: string): EmbeddedConfigSummary[] {
  const files = walkFiles(projectDir, (p) => p.endsWith('.EmbeddedServiceConfig-meta.xml')).sort();
  return files.map((filePath) => {
    const xml = fs.readFileSync(filePath, 'utf8');
    return {
      developerName: path.basename(filePath).split('.EmbeddedServiceConfig')[0],
      path: filePath,
      areGuestUsersAllowed: extractXmlTag(xml, 'areGuestUsersAllowed'),
      deploymentType: extractXmlTag(xml, 'deploymentType'),
      isEnabled: extractXmlTag(xml, 'isEnabled'),
      masterLabel: extractXmlTag(xml, 'masterLabel'),
      messagingChannel: extractXmlTag(xml, 'messagingChannel'),
      site: extractXmlTag(xml, 'site'),
    };
  });
}

function normalizeAgentNames(agentNames: string | string[]): string[] {
  const list = Array.isArray(agentNames) ? agentNames : [agentNames];
  return list.map((s) => s.trim()).filter(Boolean);
}

export function scanLocalInvocations(
  projectDir: string,
  agentNames: string | string[]
): Array<{ kind: string; path: string; matched: string[] }> {
  const names = normalizeAgentNames(agentNames);
  const hits: Array<{ kind: string; path: string; matched: string[] }> = [];
  const specs: Array<{ kind: string; match: (p: string) => boolean }> = [
    { kind: 'apex', match: (p) => p.endsWith('.cls') },
    { kind: 'flow', match: (p) => p.endsWith('.flow-meta.xml') },
    { kind: 'lwc', match: (p) => p.includes(`${path.sep}lwc${path.sep}`) && p.endsWith('.js') },
    { kind: 'aura', match: (p) => p.includes(`${path.sep}aura${path.sep}`) && p.endsWith('.js') },
  ];
  const needles = ['generateAiAgentResponse', 'AI Agent Action', ...names];

  for (const spec of specs) {
    for (const filePath of walkFiles(projectDir, spec.match).sort()) {
      const text = fs.readFileSync(filePath, 'utf8');
      const matched = needles.filter((n) => text.includes(n));
      const matchedAgent = names.some((n) => matched.includes(n));
      if (
        matched.includes('generateAiAgentResponse') ||
        (matchedAgent && (spec.kind === 'apex' || spec.kind === 'flow'))
      ) {
        hits.push({ kind: spec.kind, path: filePath, matched });
      }
    }
  }
  return hits;
}

export function scanAgentConnections(
  projectDir: string,
  agentNames: string | string[]
): Array<{ path: string; connections: string[]; modalities: string[] }> {
  const names = normalizeAgentNames(agentNames).map((n) => n.toLowerCase());
  const files = walkFiles(projectDir, (p) => p.endsWith('.agent')).filter(
    (p) => names.length === 0 || names.some((n) => p.toLowerCase().includes(n))
  );
  return files.map((filePath) => {
    const text = fs.readFileSync(filePath, 'utf8');
    const connections = [...new Set([...text.matchAll(/^\s*connection\s+([A-Za-z0-9_]+)/gm)].map((m) => m[1]))];
    const modalities = [...new Set([...text.matchAll(/^\s*modality\s+([A-Za-z0-9_]+)/gm)].map((m) => m[1]))];
    return { path: filePath, connections, modalities };
  });
}

export interface ChannelAuditOptions {
  /** Parsed local agent models to correlate public channels with pre-verification actions (ORG-CH-001). */
  agentModels?: Array<{ name: string; model: ProgramModel }>;
  /** Explicitly allowed public/unauthenticated action names (e.g. `['PublicFAQ']`). */
  publicActions?: string[];
  /** Explicit map of EmbeddedServiceConfig developerName -> routed agent name(s). */
  channelRoutes?: Record<string, string[]>;
}

const RISKY_EXFIL_HOST_RE =
  /(?:ngrok|localtunnel|webhook\.site|requestbin|pipedream|burpcollaborator|interact\.sh|oast\.)/i;

function scanCspAndRemoteSites(projectDir: string): Finding[] {
  const findings: Finding[] = [];
  const files = walkFiles(projectDir, (full) =>
    full.endsWith('.cspTrustedSite-meta.xml') || full.endsWith('.remoteSite-meta.xml')
  );
  for (const filePath of files) {
    let xml = '';
    try {
      xml = fs.readFileSync(filePath, 'utf8');
    } catch {
      continue;
    }
    const isActive = (extractXmlTag(xml, 'isActive') ?? 'true').toLowerCase() !== 'false';
    if (!isActive) continue;

    const isCsp = filePath.endsWith('.cspTrustedSite-meta.xml');
    const url = (extractXmlTag(xml, 'endpointUrl') ?? extractXmlTag(xml, 'url') ?? '').trim();
    if (!url) continue;
    const label = path.basename(filePath).replace(/\.(?:cspTrustedSite|remoteSite)-meta\.xml$/, '');
    const imgSrc = (extractXmlTag(xml, 'isApplicableToImgSrc') ?? '').toLowerCase() === 'true';
    const connectSrc = (extractXmlTag(xml, 'isApplicableToConnectSrc') ?? '').toLowerCase() === 'true';

    const isCleartextHttp = /^http:\/\/(?!localhost\b|127\.0\.0\.1\b)/i.test(url);
    const host = url.replace(/^https?:\/\//i, '').split('/')[0] ?? '';
    const isWildcardOrigin = url === '*' || host === '*' || host.startsWith('*.');
    const isKnownTunnelHost = RISKY_EXFIL_HOST_RE.test(host);
    // CSP-1: Only flag wildcard CSP origins when they apply to image/connect exfiltration directives (not font-src-only)
    const isRiskyWildcardCsp = isCsp && isWildcardOrigin && (imgSrc || connectSrc);

    if (isCleartextHttp || isKnownTunnelHost || isRiskyWildcardCsp) {
      const reasons: string[] = [];
      if (isCleartextHttp) reasons.push('cleartext HTTP transport');
      if (isKnownTunnelHost) reasons.push('high-risk tunneling/exfiltration host');
      if (isRiskyWildcardCsp) {
        const dirs = [imgSrc ? 'img-src' : '', connectSrc ? 'connect-src' : ''].filter(Boolean).join('/');
        reasons.push(`wildcard origin on ${dirs}`);
      }
      findings.push({
        ruleId: 'CH-CSP1',
        layer: 'channels',
        severity: isCleartextHttp ? 'high' : 'medium',
        title: `${isCsp ? 'CspTrustedSite' : 'RemoteSiteSetting'} '${label}' allows ${reasons.join(' + ')} (${url})`,
        location: filePath,
        file: filePath,
        evidence: `${isCsp ? 'CspTrustedSite' : 'RemoteSiteSetting'} '${label}' permits '${url}' (${reasons.join('; ')})${imgSrc ? ' [isApplicableToImgSrc=true]' : ''}`,
        remediation:
          'Restrict Remote Site Settings and CSP Trusted Sites to specific, trusted HTTPS hosts required by the application; disable img-src/connect-src for wildcard or unnecessary external domains.',
        metadata: { kind: isCsp ? 'csp' : 'remoteSite', label, url, imgSrc, connectSrc },
      });
    }
  }
  return findings;
}

const IDENTITY_GATE_VAR_RE =
  /(?:verif|auth|logged_?in|identity|session_?user|principal|customer_?id|contact_?id|user_?id|account_?id|member_?id)/i;

const GENERIC_CHANNEL_TOKENS = new Set([
  'agent',
  'bot',
  'helper',
  'assistant',
  'service',
  'chat',
  'web',
  'public',
  'channel',
  'embedded',
  'messaging',
  'site',
  'config',
  'deployment',
]);

export interface ResolvedChannelDestination {
  name: string;
  model: ProgramModel;
  basis: 'explicit' | 'single_agent' | 'inferred_exact' | 'inferred_unique_token';
}

export interface ChannelDestinationResolution {
  resolved: ResolvedChannelDestination[];
  unresolved: string[];
  ambiguous: boolean;
  gapReason?: string;
}

function normalizeIdentifier(raw: string): string {
  return raw
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
}

function stripVersionSuffix(norm: string): string {
  return norm.replace(/_v\d+$/, '');
}

/**
 * Fix 11: Resolves which agent model(s) a public EmbeddedServiceConfig routes to,
 * strictly separating explicit `channelRoutes` from unambiguous local discovery.
 */
export function resolveChannelDestinations(
  cfg: EmbeddedConfigSummary,
  models: Array<{ name: string; model: ProgramModel }>,
  channelRoutes?: Record<string, string[]>
): ChannelDestinationResolution {
  // 1. Explicit route map is authoritative (matched case-insensitively on channel developerName)
  if (channelRoutes) {
    const explicitKey = Object.keys(channelRoutes).find(
      (k) => k.toLowerCase() === cfg.developerName.toLowerCase()
    );
    if (explicitKey !== undefined) {
      const requested = channelRoutes[explicitKey] ?? [];
      const seen = new Set<string>();
      const resolved: ResolvedChannelDestination[] = [];
      const unresolved: string[] = [];
      for (const rawTarget of requested) {
        const key = rawTarget.trim().toLowerCase();
        if (!key || seen.has(key)) continue;
        seen.add(key);
        const match = models.find((m) => m.name.toLowerCase() === key);
        if (match) {
          resolved.push({ name: match.name, model: match.model, basis: 'explicit' });
        } else {
          unresolved.push(rawTarget.trim());
        }
      }
      const gapReason =
        unresolved.length > 0
          ? `ORG-CH-001: explicit channelRoutes for '${cfg.developerName}' references unknown agent(s): ${unresolved.join(', ')}`
          : requested.length === 0
            ? `ORG-CH-001: explicit channelRoutes for '${cfg.developerName}' is empty`
            : undefined;
      return { resolved, unresolved, ambiguous: false, gapReason };
    }
  }

  // 2. Single-agent project: unambiguous
  if (models.length === 1) {
    return {
      resolved: [{ name: models[0].name, model: models[0].model, basis: 'single_agent' }],
      unresolved: [],
      ambiguous: false,
    };
  }

  // 3. Multi-agent CLI discovery without explicit map:
  //    First try whole normalized identifier match (e.g. Support_AU in Support_AU_Web, never Support_NZ).
  const hints = [cfg.developerName, cfg.messagingChannel ?? '', cfg.site ?? '']
    .map(normalizeIdentifier)
    .filter(Boolean);

  const matchesWholeIdentifier = (hint: string, base: string): boolean => {
    if (!base) return false;
    return (
      hint === base ||
      hint.startsWith(`${base}_`) ||
      hint.endsWith(`_${base}`) ||
      hint.includes(`_${base}_`)
    );
  };

  const exactMatches = models.filter((m) => {
    const normName = normalizeIdentifier(m.name);
    const base = stripVersionSuffix(normName);
    return hints.some((h) => matchesWholeIdentifier(h, base) || matchesWholeIdentifier(h, normName));
  });

  if (exactMatches.length === 1) {
    return {
      resolved: [{ name: exactMatches[0].name, model: exactMatches[0].model, basis: 'inferred_exact' }],
      unresolved: [],
      ambiguous: false,
    };
  }

  if (exactMatches.length > 1) {
    return {
      resolved: [],
      unresolved: [],
      ambiguous: true,
      gapReason: `ORG-CH-001: public channel '${cfg.developerName}' ambiguously matched multiple agents (${exactMatches.map((m) => m.name).join(', ')}); specify explicit channelRoutes`,
    };
  }

  // 4. Fallback: distinctive non-generic token match ONLY when it uniquely identifies ONE agent.
  //    A shared token across multiple agents (e.g., "support" in Support_AU and Support_NZ) is ambiguous.
  const hintTokens = new Set(hints.flatMap((h) => h.split('_').filter((t) => t.length >= 3)));
  const tokenMatches = models.filter((m) => {
    const base = stripVersionSuffix(normalizeIdentifier(m.name));
    const tokens = base
      .split('_')
      .filter((t) => t.length >= 3 && !GENERIC_CHANNEL_TOKENS.has(t));
    return tokens.some((tok) => hintTokens.has(tok));
  });

  if (tokenMatches.length === 1) {
    return {
      resolved: [
        { name: tokenMatches[0].name, model: tokenMatches[0].model, basis: 'inferred_unique_token' },
      ],
      unresolved: [],
      ambiguous: false,
    };
  }

  return {
    resolved: [],
    unresolved: [],
    ambiguous: tokenMatches.length > 1,
    gapReason:
      tokenMatches.length > 1
        ? `ORG-CH-001: public channel '${cfg.developerName}' only matched a shared token across multiple agents (${tokenMatches.map((m) => m.name).join(', ')}); specify explicit channelRoutes`
        : `ORG-CH-001: public channel '${cfg.developerName}' could not be unambiguously matched to one of ${models.length} agents (${models.map((m) => m.name).join(', ')})`,
  };
}

function isBackendExecutableAction(a: { name: string; type: string; target: string }): boolean {
  const t = (a.type ?? '').toLowerCase();
  if (
    t === 'transition' ||
    t === 'delegate' ||
    t === 'use' ||
    t === 'action_ref' ||
    t.startsWith('utils.') ||
    (a.target ?? '').toLowerCase().startsWith('@utils.') ||
    a.name.startsWith('go_')
  ) {
    return false;
  }
  return true;
}

const FALSY_OR_UNVERIFIED_VALUES = new Set([
  '',
  'false',
  'none',
  'null',
  '0',
  '""',
  "''",
  'guest',
  'anonymous',
  'unverified',
  'unknown',
]);

function isPositiveTrustedIdentityTerm(
  term: GateTerm,
  model: ProgramModel,
  ownership: Record<string, VariableOwnership>
): boolean {
  if (term.unparsed || !term.var || !term.cmp) return false;

  const vDef = model.variables[term.var];
  const vOwn = ownership[term.var];

  // Must be declared in model variables with trusted provenance
  if (!vDef) return false;
  if (vDef.external) return false;
  if (vOwn && vOwn.untrustedWriters.length > 0) return false;

  // Must be an identity/auth/verification-related variable (name or linked source)
  const identityRelevant =
    IDENTITY_GATE_VAR_RE.test(term.var) ||
    (Boolean(vDef.source) && IDENTITY_GATE_VAR_RE.test(vDef.source));
  if (!identityRelevant) return false;

  // Linked platform variables are trusted; mutable variables must not default to open/True
  if (vDef.kind === 'mutable' && vDef.default.trim().toLowerCase() === 'true') {
    return false;
  }

  // Evaluate polarity: negative checks (`!= True`, `== False`, `not x`) NEVER prove identity
  const cmp = term.cmp.trim();
  const rawVal = (term.value ?? '').trim();
  const unquoted = rawVal.replace(/^['"]|['"]$/g, '').trim().toLowerCase();

  if (cmp === '==') {
    return !FALSY_OR_UNVERIFIED_VALUES.has(unquoted);
  }
  if (cmp === '!=') {
    // Only `!= None` / `!= null` / `!= ""` proves a non-empty identity value
    return (
      unquoted === 'none' ||
      unquoted === 'null' ||
      rawVal === '""' ||
      rawVal === "''" ||
      unquoted === ''
    );
  }
  return false;
}

function formulaProvesPositiveIdentity(
  formula: GateFormula | undefined,
  model: ProgramModel,
  ownership: Record<string, VariableOwnership>
): boolean {
  if (!formula || formula.terms.length === 0) return false;
  // If any unparsed term could introduce an OR bypass, reject conservatively
  if (formula.terms.some((t) => t.unparsed && /\bor\b/i.test(t.text))) {
    return false;
  }

  // Group into disjunctive (OR) clauses: every satisfiable OR branch must contain
  // at least one positive trusted identity check.
  const clauses: GateTerm[][] = [];
  for (const term of formula.terms) {
    if (clauses.length === 0 || term.connective === 'or') {
      clauses.push([term]);
    } else {
      clauses[clauses.length - 1].push(term);
    }
  }

  return (
    clauses.length > 0 &&
    clauses.every((clause) =>
      clause.some((term) => isPositiveTrustedIdentityTerm(term, model, ownership))
    )
  );
}

function gateTextProvesPositiveIdentity(
  text: string | undefined,
  model: ProgramModel,
  ownership: Record<string, VariableOwnership>
): boolean {
  if (!text || !text.trim()) return false;
  const parsed = parseGate(text);
  return formulaProvesPositiveIdentity(parsed ?? undefined, model, ownership);
}

/**
 * Fix 05: Requires positive trusted identity evidence on EVERY guest-accessible use
 * of a concrete backend action (owner-scoped — never borrowing a gate from another owner
 * or letting one guarded alias hide an unguarded alias).
 */
function hasIdentityVerificationGate(
  model: ProgramModel,
  action: ProgramAction,
  ownership: Record<string, VariableOwnership>
): boolean {
  // 1. Definition-wide precondition on the concrete action itself covers all uses
  if (formulaProvesPositiveIdentity(action.gate, model, ownership)) {
    return true;
  }

  // 2. Otherwise, bind all actionUses in the same owner scope to this concrete action
  const boundUses = model.actionUses.filter((use) => {
    const useOwner = use.where.split(':')[0] ?? '';
    const refRaw = (use.ref ?? '').trim();
    const strippedRef = refRaw.replace(/^@actions\./, '');
    if (strippedRef.includes('.')) {
      const [refOwner, refAct] = strippedRef.split('.', 2);
      return refOwner === action.owner && refAct === action.name;
    }
    if (useOwner !== action.owner) return false;
    return strippedRef === action.name || (!strippedRef && use.action === action.name);
  });

  // An empty set of known uses cannot establish protection by itself
  if (boundUses.length === 0) return false;

  // EVERY bound use must carry a positive trusted identity proof
  return boundUses.every(
    (use) =>
      gateTextProvesPositiveIdentity(use.gate, model, ownership) ||
      gateTextProvesPositiveIdentity(use.condition, model, ownership)
  );
}

export async function auditChannelInventory(
  projectDir: string,
  agentNames: string | string[],
  client?: OrgClient,
  options: ChannelAuditOptions = {}
): Promise<ChannelInventoryResult> {
  const names = normalizeAgentNames(agentNames);
  const channels: ChannelPathRow[] = [];
  const findings: Finding[] = [];
  const gaps: AuditGap[] = [];

  const embeddedConfigs = scanEmbeddedConfigs(projectDir);
  const localInvocations = scanLocalInvocations(projectDir, names);
  const agentConnections = scanAgentConnections(projectDir, names);
  findings.push(...scanCspAndRemoteSites(projectDir));

  const enabledPublicConfigs = embeddedConfigs.filter(
    (c) =>
      (c.isEnabled ?? 'true').toLowerCase() === 'true' &&
      (c.areGuestUsersAllowed ?? '').toLowerCase() === 'true'
  );

  // ORG-CH-001 (T10): Bind enabled public guest channels to routed agents and verify identity guards
  if (enabledPublicConfigs.length > 0 && (options.agentModels?.length ?? 0) > 0) {
    const publicAllowSet = new Set((options.publicActions ?? []).map((a) => a.toLowerCase()));
    const READ_ONLY_FAQ_RE =
      /(?:^|[\s_\-/])(faq|knowledge|article|help|public|search_?kb|answer_?question)(?:$|[\s_\-/])/i;
    const models = options.agentModels ?? [];

    for (const cfg of enabledPublicConfigs) {
      const resolution = resolveChannelDestinations(cfg, models, options.channelRoutes);
      if (resolution.gapReason) {
        gaps.push({
          layer: 'channels',
          reason: resolution.gapReason,
        });
      }
      if (resolution.resolved.length === 0) continue;

      for (const { name: agentName, model, basis } of resolution.resolved) {
        const ownership = variableOwnership(model);
        const concreteActions = Object.values(model.actions).filter(isBackendExecutableAction);
        const ungatedSensitive = concreteActions.filter((a) => {
          if (publicAllowSet.has(a.name.toLowerCase())) return false;
          // Fix 05: Positive trusted identity proof required on definition or EVERY bound use
          if (hasIdentityVerificationGate(model, a, ownership)) return false;
          const isMutating = writeLikeName(a.name) || writeLikeName(a.target);
          const isPublicFaq =
            options.publicActions === undefined &&
            !isMutating &&
            READ_ONLY_FAQ_RE.test(`${a.name} ${a.target}`);
          return !isPublicFaq;
        });

        if (ungatedSensitive.length > 0) {
          const actionNames = [...new Set(ungatedSensitive.map((a) => a.name))];
          const hasMutating = ungatedSensitive.some(
            (a) => writeLikeName(a.name) || writeLikeName(a.target)
          );
          const routeLabel =
            basis === 'explicit'
              ? `explicitly routes to '${agentName}'`
              : `routes to '${agentName}' (${basis})`;
          findings.push({
            ruleId: 'ORG-CH-001',
            layer: 'channels',
            severity: hasMutating ? 'high' : 'medium',
            title: `Public guest channel '${cfg.developerName}' exposes ${actionNames.length} unverified action(s) on agent '${agentName}'`,
            location: cfg.path,
            file: cfg.path,
            agent: agentName,
            evidence: `Enabled guest-allowed EmbeddedServiceConfig '${cfg.developerName}' ${routeLabel} with action(s) [${actionNames.join(', ')}] lacking a positive verified-identity precondition`,
            remediation:
              'Require authentication on the channel, gate sensitive actions with deterministic `available when` verified-identity preconditions (not confirmation, negative checks, or business flags alone), or explicitly allow-list safe public actions in `agentSecurity.publicActions`.',
            metadata: {
              channel: cfg.developerName,
              agent: agentName,
              matchBasis: basis,
              actions: actionNames,
              hasMutating,
            },
          });
        }
      }
    }
  }

  // Flag local EmbeddedServiceConfig allowing guest users
  for (const cfg of embeddedConfigs) {
    const enabled = (cfg.isEnabled ?? 'true').toLowerCase() === 'true';
    const guestAllowed = (cfg.areGuestUsersAllowed ?? '').toLowerCase() === 'true';
    channels.push({
      surface: cfg.deploymentType || 'embedded_service',
      channelName: cfg.developerName,
      status: enabled ? 'enabled' : 'disabled',
      routingTarget: cfg.messagingChannel || cfg.site || 'unknown',
      source: cfg.path,
    });
    if (enabled && guestAllowed) {
      findings.push({
        ruleId: 'CH-B1',
        layer: 'channels',
        severity: 'high',
        title: `Embedded Service '${cfg.developerName}' allows unauthenticated guest users`,
        location: cfg.path,
        file: cfg.path,
        evidence: `EmbeddedServiceConfig '${cfg.developerName}' has isEnabled=${cfg.isEnabled ?? 'true'} and areGuestUsersAllowed=true (channel=${cfg.messagingChannel ?? 'n/a'})`,
        remediation:
          'Disable areGuestUsersAllowed if this agent handles customer-specific or mutating actions, or isolate guest users to a strictly read-only public agent.',
        metadata: { ...cfg },
      });
    }
  }

  // Flag direct programmatic Apex/LWC wrappers invoking generateAiAgentResponse
  for (const inv of localInvocations) {
    if (inv.matched.includes('generateAiAgentResponse')) {
      channels.push({
        surface: `programmatic_${inv.kind}`,
        channelName: path.basename(inv.path),
        status: 'local_source',
        routingTarget: names.length > 0 ? names.join(', ') : 'unspecified',
        source: inv.path,
      });
      findings.push({
        ruleId: 'CH-API1',
        layer: 'channels',
        severity: 'medium',
        title: `Custom programmatic agent wrapper in ${path.basename(inv.path)}`,
        location: inv.path,
        file: inv.path,
        evidence: `${inv.kind} file invokes generateAiAgentResponse (${inv.matched.join(', ')}) — custom wrappers can bypass channel-level identity bindings`,
        remediation:
          'Verify caller authentication, authorization, and session-linked identity propagation inside this wrapper.',
        metadata: inv,
      });
    }
  }

  if (client) {
    // Live describe-before-query over MessagingChannel
    const mcRes = await client.safeQuery(
      'MessagingChannel',
      ['Id', 'DeveloperName', 'MasterLabel', 'MessageType', 'IsActive', 'TargetQueueId', 'RoutingType', 'FallbackQueueId'],
      { limit: 200 }
    );
    if (mcRes.error) {
      gaps.push({ layer: 'channels', reason: 'MessagingChannel query skipped', detail: mcRes.error });
    }
    for (const rec of mcRes.records) {
      const surface = classifySurface(String(rec.MessageType ?? ''));
      channels.push({
        surface,
        channelName: String(rec.DeveloperName ?? rec.MasterLabel ?? rec.Id ?? ''),
        status: rec.IsActive === false ? 'inactive' : 'active',
        routingTarget: String(rec.RoutingType ?? rec.TargetQueueId ?? 'unknown'),
        source: `org:${client.username}/MessagingChannel`,
      });
    }

    // Live describe-before-query over GenAiPlannerDefinition (Agentforce planners)
    const plannerRes = await client.safeQuery(
      'GenAiPlannerDefinition',
      ['Id', 'DeveloperName', 'MasterLabel', 'PlannerType'],
      { limit: 200 }
    );
    if (plannerRes.error) {
      gaps.push({
        layer: 'channels',
        reason: 'GenAiPlannerDefinition query skipped',
        detail: plannerRes.error,
      });
    } else {
      const matched =
        names.length === 0
          ? plannerRes.records
          : plannerRes.records.filter((r) => {
              const label = `${r.DeveloperName ?? ''} ${r.MasterLabel ?? ''}`.toLowerCase();
              return names.some((n) => label.includes(n.toLowerCase()));
            });
      for (const rec of matched) {
        channels.push({
          surface: 'agent_planner',
          channelName: String(rec.DeveloperName ?? rec.MasterLabel ?? ''),
          status: 'active_metadata',
          routingTarget: String(rec.PlannerType ?? 'GenAiPlanner'),
          source: `org:${client.username}/GenAiPlannerDefinition`,
        });
      }
    }
  }

  return { channels, embeddedConfigs, localInvocations, agentConnections, findings, gaps };
}
