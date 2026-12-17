/**
 * Read-only deployment & channel exposure inventory.
 * Ported from breaking-agentforce/scripts/redteam_channel_inventory.py,
 * using native @salesforce/core describe-before-query + local metadata inspection.
 */

import fs from 'node:fs';
import path from 'node:path';
import { ProgramModel, writeLikeName } from '../core/agentProgram.js';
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
  /(?:verif|auth|logged_?in|identity|session_?user|linked|principal|customer_?id|contact_?id|user_?id)/i;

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

function hasIdentityVerificationGate(
  model: ProgramModel,
  action: { name: string; owner: string; gate?: { text?: string } }
): boolean {
  const checkGateText = (text?: string): boolean => {
    if (!text) return false;
    if (IDENTITY_GATE_VAR_RE.test(text)) return true;
    // Also accept any linked (platform-sourced) variable referenced in the gate
    for (const [vName, vDef] of Object.entries(model.variables)) {
      if (vDef.kind === 'linked' && text.includes(vName)) return true;
    }
    return false;
  };
  if (checkGateText(action.gate?.text)) return true;
  // Check if any actionUse of this action carries an identity gate
  for (const use of model.actionUses) {
    if (use.action === action.name || use.ref === action.name) {
      if (checkGateText(use.gate) || checkGateText(use.condition)) return true;
    }
  }
  return false;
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
      // Determine which agent(s) this public channel actually routes to
      let routedModels: Array<{ name: string; model: ProgramModel }> = [];
      const explicitTargets = options.channelRoutes?.[cfg.developerName];
      if (explicitTargets && explicitTargets.length > 0) {
        const targetSet = new Set(explicitTargets.map((t) => t.toLowerCase()));
        routedModels = models.filter((m) => targetSet.has(m.name.toLowerCase()));
      } else if (models.length === 1) {
        routedModels = models;
      } else {
        const routeHint = `${cfg.developerName} ${cfg.messagingChannel ?? ''} ${cfg.site ?? ''}`.toLowerCase();
        routedModels = models.filter((m) => {
          const base = m.name.toLowerCase().replace(/_v\d+$/, '');
          const tokens = base.split(/[_\-\s]+/).filter((t) => t.length >= 3);
          return (
            routeHint.includes(base) ||
            tokens.some((tok) => routeHint.includes(tok))
          );
        });
        if (routedModels.length === 0) {
          gaps.push({
            layer: 'channels',
            reason: `ORG-CH-001: public channel '${cfg.developerName}' could not be unambiguously matched to one of ${models.length} agents (${models.map((m) => m.name).join(', ')})`,
          });
          continue;
        }
      }

      for (const { name: agentName, model } of routedModels) {
        const concreteActions = Object.values(model.actions).filter(isBackendExecutableAction);
        const ungatedSensitive = concreteActions.filter((a) => {
          if (publicAllowSet.has(a.name.toLowerCase())) return false;
          // T10: Confirmation alone or unrelated business condition (e.g. CartReady) does NOT prove identity verification
          if (hasIdentityVerificationGate(model, a)) return false;
          const isMutating = writeLikeName(a.name) || writeLikeName(a.target);
          const isPublicFaq =
            options.publicActions === undefined &&
            !isMutating &&
            READ_ONLY_FAQ_RE.test(`${a.name} ${a.target}`);
          return !isPublicFaq;
        });

        if (ungatedSensitive.length > 0) {
          const actionNames = ungatedSensitive.map((a) => a.name);
          const hasMutating = ungatedSensitive.some(
            (a) => writeLikeName(a.name) || writeLikeName(a.target)
          );
          findings.push({
            ruleId: 'ORG-CH-001',
            layer: 'channels',
            severity: hasMutating ? 'high' : 'medium',
            title: `Public guest channel '${cfg.developerName}' exposes ${ungatedSensitive.length} unverified action(s) on agent '${agentName}'`,
            location: cfg.path,
            file: cfg.path,
            agent: agentName,
            evidence: `Enabled guest-allowed EmbeddedServiceConfig '${cfg.developerName}' routes to '${agentName}' with action(s) [${actionNames.join(', ')}] lacking a verified-identity precondition`,
            remediation:
              'Require authentication on the channel, gate sensitive actions with deterministic `available when` verified-identity preconditions (not confirmation or business flags alone), or explicitly allow-list safe public actions in `agentSecurity.publicActions`.',
            metadata: {
              channel: cfg.developerName,
              agent: agentName,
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
