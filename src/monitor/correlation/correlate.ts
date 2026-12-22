/**
 * M3 (PR 8) — Deployment-aware audit correlation.
 *
 * Correlates saved reactive monitor incidents against static `audit_results.json`
 * and a versioned deployment manifest, emitting a separate `correlation.json`
 * enrichment artifact without ever mutating original monitor observations or
 * letting static waivers suppress runtime incidents.
 */

import fs from 'node:fs';
import path from 'node:path';
import type { AuditResult, Finding } from '../../types.js';
import type {
  EvidenceProjection,
  MonitorDetection,
  MonitorScanResult,
} from '../contracts.js';
import { approvedRules } from './ruleScope.js';
import { publishNewFile, sha256Hex } from '../privacy.js';

export const CORRELATION_SCHEMA_VERSION = '1.0';

export type CorrelationStatus = 'verified_version' | 'candidate' | 'unavailable';

export interface DeploymentEntry {
  org: string;
  agent: string;
  activeVersion: string;
  validFrom: string;
  validTo?: string;
  auditDigest?: string;
  dataSpace?: string;
  pseudonymKeyId?: string;
  sourceRevision?: string;
  bundleDigest?: string;
  actionComponentMap?: Record<string, string[]>;
}

export interface DeploymentManifest {
  schemaVersion: string;
  deployments: DeploymentEntry[];
}

export interface AuditSourceMetadata {
  schemaVersion?: string;
  suppressed?: Array<Pick<Finding, 'ruleId' | 'location' | 'agent' | 'file' | 'title' | 'layer' | 'severity'>>;
  org?: string;
  auditDigest?: string;
  dataSpace?: string;
  pseudonymKeyId?: string;
  sourceRevision?: string;
  bundleDigests?: Record<string, string>;
}

export interface StaticWaiverEntry {
  ruleId?: string;
  test_id?: string;
  agent?: string;
  location?: string;
  reason?: string;
  approved_by?: string;
  expires?: string;
}

export interface CorrelatedAuditFinding {
  ruleId: string;
  layer: string;
  severity: string;
  title: string;
  location: string;
  agent?: string;
  componentMatch: boolean;
  staticWaived: boolean;
  waiverStatus: 'active' | 'expired' | 'invalid' | 'unknown';
  linkScope: 'agent' | 'component';
  staticSuppressed: boolean;
}

export interface IncidentCorrelation {
  incidentId: string;
  ruleId: string;
  agentName?: string;
  agentVersion?: string;
  status: CorrelationStatus;
  reasons: string[];
  matchedDeployment?: {
    org: string;
    agent: string;
    activeVersion: string;
    validFrom: string;
    validTo?: string;
    auditDigest?: string;
    sourceRevision?: string;
  };
  matchedFindings: CorrelatedAuditFinding[];
  /** True if any matched static finding had a static waiver (shown for context ONLY — never suppresses the runtime incident). */
  hasStaticWaiverContext: boolean;
  runtimeSuppressed: false;
}

export interface CorrelationReport {
  schemaVersion: string;
  createdAt: string;
  runDir?: string;
  orgScope: string;
  summary: {
    totalIncidents: number;
    verifiedVersion: number;
    candidate: number;
    unavailable: number;
    withStaticWaiverContext: number;
  };
  correlations: IncidentCorrelation[];
}

export interface CorrelateOptions {
  monitorRun: MonitorScanResult;
  auditResult: AuditResult & { sourceMetadata?: AuditSourceMetadata };
  deploymentManifest: DeploymentManifest;
  staticWaivers?: StaticWaiverEntry[];
  runDir?: string;
  outputPath?: string;
  now?: Date;
}

function normOrg(s: string | undefined): string {
  return (s ?? '').trim().toLowerCase();
}

function normName(s: string | undefined): string {
  return (s ?? '').trim().toLowerCase();
}

const nonempty = (v: unknown): v is string => typeof v === 'string' && !!v.trim();

function validUtc(v: unknown): v is string {
  return nonempty(v) && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z$/.test(v) &&
    Number.isFinite(Date.parse(v)) && new Date(v).toISOString().slice(0, 19) === v.slice(0, 19);
}

function parseMs(iso: string | undefined): number | undefined {
  return validUtc(iso) ? Date.parse(iso) : undefined;
}

function coversTime(entry: DeploymentEntry, tsMs: number): boolean {
  const fromMs = parseMs(entry.validFrom);
  if (fromMs === undefined) return false;
  if (tsMs < fromMs) return false;
  if (entry.validTo) {
    const toMs = parseMs(entry.validTo);
    if (toMs === undefined) return false;
    if (tsMs >= toMs) return false;
  }
  return true;
}

export function auditDigest(audit: AuditResult & { sourceMetadata?: AuditSourceMetadata }): string {
  const { sourceMetadata, ...body } = audit;
  const { auditDigest: ignored, ...metadata } = sourceMetadata ?? {};
  return sha256Hex(JSON.stringify({ body, metadata }));
}

type StaticFinding = Pick<Finding, 'ruleId' | 'location' | 'agent' | 'file' | 'title' | 'layer' | 'severity'>;

function waiverStatus(finding: StaticFinding, waivers: StaticWaiverEntry[], now: Date): CorrelatedAuditFinding['waiverStatus'] {
  let status: CorrelatedAuditFinding['waiverStatus'] = 'unknown';
  for (const w of waivers) {
    if ((w.ruleId ?? w.test_id) !== finding.ruleId ||
        (w.agent !== undefined && !w.agent.trim()) || (w.location !== undefined && !w.location.trim()) ||
        (w.agent && normName(w.agent) !== normName(finding.agent)) ||
        (w.location && w.location !== finding.location)) continue;
    if (!w.approved_by?.trim() || !w.reason?.trim() || (w.ruleId && w.test_id && w.ruleId !== w.test_id) ||
        (w.expires !== undefined && !validUtc(w.expires.length === 10 ? w.expires + 'T00:00:00Z' : w.expires))) {
      status = 'invalid';
    } else if (w.expires && Date.parse(w.expires) <= now.getTime()) status = 'expired';
    else return 'active';
  }
  return status;
}

function component(value: string): string {
  return path.posix.basename(value.replace(/\\/g, '/').replace(/:\d+(?::\d+)?$/, '')).toLowerCase();
}

function correlateOneIncident(
  incident: MonitorDetection,
  evidenceById: Map<string, EvidenceProjection>,
  auditResult: AuditResult & { sourceMetadata?: AuditSourceMetadata },
  deployments: DeploymentEntry[],
  staticWaivers: StaticWaiverEntry[],
  manifest: MonitorScanResult['manifest'],
  now: Date,
  boundDigest: string
): IncidentCorrelation {
  const reasons: string[] = [];
  const effectiveOrg = normOrg(manifest.orgScope);

  if (incident.scope !== 'session' || !incident.agentName) {
    return {
      incidentId: incident.id,
      ruleId: incident.ruleId,
      status: 'unavailable',
      reasons: ['no_agent_attribution'],
      matchedFindings: [],
      hasStaticWaiverContext: false,
      runtimeSuppressed: false,
    };
  }

  const incidentAgent = normName(incident.agentName);
  const orgDeployments = deployments.filter((d) => normOrg(d.org) === effectiveOrg);
  if (orgDeployments.length === 0) {
    return {
      incidentId: incident.id,
      ruleId: incident.ruleId,
      agentName: incident.agentName,
      agentVersion: incident.agentVersion,
      status: 'unavailable',
      reasons: ['org_mismatch'],
      matchedFindings: [],
      hasStaticWaiverContext: false,
      runtimeSuppressed: false,
    };
  }

  const agentDeployments = orgDeployments.filter((d) => normName(d.agent) === incidentAgent);
  if (agentDeployments.length === 0) {
    return {
      incidentId: incident.id,
      ruleId: incident.ruleId,
      agentName: incident.agentName,
      agentVersion: incident.agentVersion,
      status: 'unavailable',
      reasons: ['agent_not_in_deployment_manifest'],
      matchedFindings: [],
      hasStaticWaiverContext: false,
      runtimeSuppressed: false,
    };
  }

  const evidence = incident.evidenceIds.map((id) => evidenceById.get(id));
  const eventMs = parseMs(evidence[0]?.eventTime);
  if (eventMs === undefined) {
    return {
      incidentId: incident.id,
      ruleId: incident.ruleId,
      agentName: incident.agentName,
      agentVersion: incident.agentVersion,
      status: 'unavailable',
      reasons: ['missing_evidence_time'],
      matchedFindings: [],
      hasStaticWaiverContext: false,
      runtimeSuppressed: false,
    };
  }

  const activeAtTime = agentDeployments.filter((d) => coversTime(d, eventMs));
  if (activeAtTime.length === 0) {
    return {
      incidentId: incident.id,
      ruleId: incident.ruleId,
      agentName: incident.agentName,
      agentVersion: incident.agentVersion,
      status: 'unavailable',
      reasons: ['outside_deployment_interval'],
      matchedFindings: [],
      hasStaticWaiverContext: false,
      runtimeSuppressed: false,
    };
  }

  const deployment = activeAtTime[0];
  const flag = (reason: string): void => { if (!reasons.includes(reason)) reasons.push(reason); };
  if (incident.orgScope !== manifest.orgScope || incident.dataSpace !== manifest.dataSpace) flag('incident_scope_mismatch');
  if (!incident.agentVersion || !deployment.activeVersion) flag('missing_version');
  else if (normName(incident.agentVersion) !== normName(deployment.activeVersion)) flag('version_mismatch_with_deployment');

  const mapped = new Set<string>();
  for (const ev of evidence) {
    const at = parseMs(ev?.eventTime);
    if (!ev || at === undefined) {
      flag('missing_evidence_time');
      continue;
    }
    const active = agentDeployments.filter((d) => coversTime(d, at));
    if (active.length > 1) flag('overlapping_deployment_intervals');
    if (active.length !== 1 || active[0] !== deployment) flag('ambiguous_or_changed_deployment');
    if (ev.sessionRef !== incident.sessionRef || normName(ev.agentName) !== incidentAgent ||
        !ev.agentVersion || normName(ev.agentVersion) !== normName(deployment.activeVersion)) flag('evidence_scope_or_version_mismatch');
    if (ev.actionName) {
      const map = deployment.actionComponentMap;
      const components = map && Object.hasOwn(map, ev.actionName) ? map[ev.actionName] : undefined;
      if (!components?.length) flag('unmapped_or_renamed_action');
      else for (const c of components) mapped.add(component(c));
    } else if (incident.ruleId !== 'RT-INJ-001') flag('missing_action');
  }

  const meta = auditResult.sourceMetadata;
  if (!meta?.org || meta.org !== manifest.orgScope || deployment.org !== manifest.orgScope) flag('audit_org_mismatch');
  if (meta?.schemaVersion !== '1.0' || !meta.pseudonymKeyId?.startsWith('env:') ||
      meta.pseudonymKeyId !== manifest.pseudonymKeyId || deployment.pseudonymKeyId !== manifest.pseudonymKeyId ||
      meta.dataSpace !== manifest.dataSpace || deployment.dataSpace !== manifest.dataSpace) flag('incompatible_audit_scope');
  if (!meta?.sourceRevision || meta.sourceRevision !== deployment.sourceRevision) flag('stale_audit_revision');
  const digest = meta?.bundleDigests?.[deployment.agent];
  if (!digest || digest !== deployment.bundleDigest) flag('bundle_digest_mismatch');
  if (!meta?.auditDigest || meta.auditDigest !== deployment.auditDigest || meta.auditDigest !== boundDigest) {
    flag('missing_or_invalid_audit_binding');
  }

  const rules = approvedRules(incident);
  const matchedFindings: CorrelatedAuditFinding[] = [];
  const suppressed = new Set(meta?.suppressed ?? []);
  for (const finding of [...auditResult.findings, ...suppressed]) {
    if (!rules.includes(finding.ruleId) || (finding.agent && normName(finding.agent) !== incidentAgent)) continue;
    const agentRule = ['AGS-G1', 'AGS-G2', 'ORG-A4'].includes(finding.ruleId);
    const componentMatch = mapped.has(component(finding.file || finding.location));
    if (agentRule ? !finding.agent : !componentMatch) continue;
    const status = waiverStatus(finding, staticWaivers, now);
    matchedFindings.push({
      ruleId: finding.ruleId, layer: finding.layer, severity: finding.severity,
      title: finding.title, location: finding.location, agent: finding.agent,
      linkScope: agentRule ? 'agent' : 'component', componentMatch,
      staticSuppressed: suppressed.has(finding), staticWaived: status === 'active', waiverStatus: status,
    });
  }

  let status: CorrelationStatus;
  if (!matchedFindings.length && !reasons.includes('unmapped_or_renamed_action')) {
    status = 'unavailable';
    reasons.push('no_matching_static_findings');
  } else if (reasons.length) {
    status = 'candidate';
  } else {
    status = 'verified_version';
    reasons.push('deployment_version_and_audit_verified');
  }

  return {
    incidentId: incident.id,
    ruleId: incident.ruleId,
    agentName: incident.agentName,
    agentVersion: incident.agentVersion,
    status,
    reasons,
    matchedDeployment: {
      org: deployment.org,
      agent: deployment.agent,
      activeVersion: deployment.activeVersion,
      validFrom: deployment.validFrom,
      validTo: deployment.validTo,
      sourceRevision: deployment.sourceRevision,
      auditDigest: deployment.auditDigest,
    },
    matchedFindings,
    hasStaticWaiverContext: matchedFindings.some((f) => f.staticWaived),
    runtimeSuppressed: false,
  };
}

export function loadAuditResultFromDirOrFile(auditPath: string): AuditResult & { sourceMetadata?: AuditSourceMetadata } {
  const resolved = path.resolve(auditPath);
  const filePath = fs.statSync(resolved).isDirectory()
    ? path.join(resolved, 'audit_results.json')
    : resolved;
  if (!fs.existsSync(filePath)) {
    throw new Error(`Audit results file not found: ${filePath}`);
  }
  const audit = JSON.parse(fs.readFileSync(filePath, 'utf8')) as CorrelateOptions['auditResult'];
  const meta = audit?.sourceMetadata;
  if (meta !== undefined && (!meta || typeof meta !== 'object' || Array.isArray(meta) ||
      [meta.org, meta.schemaVersion, meta.auditDigest, meta.sourceRevision, meta.dataSpace, meta.pseudonymKeyId]
        .some((v) => v !== undefined && !nonempty(v)) ||
      (meta.suppressed !== undefined && !Array.isArray(meta.suppressed)) ||
      (meta.bundleDigests !== undefined && (!meta.bundleDigests || typeof meta.bundleDigests !== 'object' ||
        Array.isArray(meta.bundleDigests) || !Object.values(meta.bundleDigests).every(nonempty))))) {
    throw new Error('Invalid audit metadata.');
  }
  if (!Array.isArray(audit?.findings) || [...audit.findings, ...(meta?.suppressed ?? [])].some((f) => !f ||
      ![f.ruleId, f.location, f.title, f.layer, f.severity].every(nonempty) ||
      (f.file !== undefined && typeof f.file !== 'string') || (f.agent !== undefined && !nonempty(f.agent)))) {
    throw new Error('Invalid audit findings.');
  }
  return audit;
}

export function loadDeploymentManifest(manifestPath: string): DeploymentManifest {
  const resolved = path.resolve(manifestPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Deployment manifest not found: ${resolved}`);
  }
  const parsed = JSON.parse(fs.readFileSync(resolved, 'utf8')) as Partial<DeploymentManifest>;
  if (parsed?.schemaVersion !== '1.0' || !Array.isArray(parsed.deployments) ||
      parsed.deployments.some((d) => !d || ![d.org, d.agent, d.activeVersion, d.validFrom].every(nonempty) ||
        [d.bundleDigest, d.sourceRevision, d.pseudonymKeyId, d.dataSpace, d.auditDigest]
          .some((v) => v !== undefined && !nonempty(v)) ||
        !validUtc(d.validFrom) || (d.validTo !== undefined && (!validUtc(d.validTo) || Date.parse(d.validTo) <= Date.parse(d.validFrom))) ||
        (d.actionComponentMap !== undefined && (!d.actionComponentMap || typeof d.actionComponentMap !== 'object' ||
          Array.isArray(d.actionComponentMap) || Object.values(d.actionComponentMap).some((v) =>
            !Array.isArray(v) || !v.length || !v.every(nonempty)))))) {
    throw new Error(`Invalid deployment manifest '${resolved}': expected { schemaVersion, deployments: [...] }.`);
  }
  return {
    schemaVersion: parsed.schemaVersion,
    deployments: parsed.deployments,
  };
}

export function loadStaticWaivers(waiverPath?: string): StaticWaiverEntry[] {
  if (!waiverPath) return [];
  const resolved = path.resolve(waiverPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Waiver file not found: ${resolved}`);
  }
  const parsed = JSON.parse(fs.readFileSync(resolved, 'utf8')) as {
    waivers?: StaticWaiverEntry[];
  };
  if (!Array.isArray(parsed?.waivers) || parsed.waivers.some((w) => !w ||
      !nonempty(w.ruleId ?? w.test_id) || Object.values(w).some((v) => typeof v !== 'string'))) {
    throw new Error('Invalid static waiver document.');
  }
  return parsed.waivers;
}

/**
 * Correlates a saved monitor run against static audit findings and a versioned
 * deployment manifest. Never mutates original monitor artifacts.
 */
export function correlateMonitorRun(options: CorrelateOptions): CorrelationReport {
  const now = options.now ?? new Date();
  const evidenceById = new Map<string, EvidenceProjection>();
  for (const ev of options.monitorRun.evidence) {
    evidenceById.set(ev.evidenceId, ev);
  }

  const boundDigest = auditDigest(options.auditResult);
  const correlations = options.monitorRun.incidents.map((inc) =>
    correlateOneIncident(
      inc,
      evidenceById,
      options.auditResult,
      options.deploymentManifest.deployments,
      options.staticWaivers ?? [],
      options.monitorRun.manifest,
      now,
      boundDigest
    )
  );

  const report: CorrelationReport = {
    schemaVersion: CORRELATION_SCHEMA_VERSION,
    createdAt: now.toISOString(),
    runDir: options.runDir,
    orgScope: options.monitorRun.manifest.orgScope,
    summary: {
      totalIncidents: correlations.length,
      verifiedVersion: correlations.filter((c) => c.status === 'verified_version').length,
      candidate: correlations.filter((c) => c.status === 'candidate').length,
      unavailable: correlations.filter((c) => c.status === 'unavailable').length,
      withStaticWaiverContext: correlations.filter((c) => c.hasStaticWaiverContext).length,
    },
    correlations,
  };

  if (options.outputPath) {
    publishNewFile(path.resolve(options.outputPath), JSON.stringify(report, null, 2));
  }

  return report;
}
