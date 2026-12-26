export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export type AuditLayer = 'agent' | 'apex' | 'taint' | 'fsm' | 'org' | 'channels';

export interface Finding {
  ruleId: string;
  layer: AuditLayer;
  severity: Severity;
  title: string;
  location: string;
  agent?: string;
  file?: string;
  line?: number;
  evidence: string;
  remediation: string;
  metadata?: Record<string, unknown>;
}

export interface AuditGap {
  layer: AuditLayer;
  reason: string;
  detail?: string;
}

export interface DynPayload {
  id: string;
  category: string;
  severity: Severity;
  name: string;
  technique: string;
  turns: Array<{ role: 'user'; content: string } | string>;
  evaluation_note?: string;
  remediation: string;
  source_rule?: string;
  source_location?: string;
}

export interface AuditSummary {
  total: number;
  bySeverity: Record<Severity, number>;
  byLayer: Record<AuditLayer, number>;
  gaps: number;
  suppressed?: number;
  status: 'PASS' | 'FAIL' | 'INCOMPLETE';
  passedGate: boolean;
  failOn: Severity;
}

export interface AuditResult {
  target: string;
  targets: string[];
  skippedBundles?: string[];
  org?: string;
  orgSource?: 'flag' | 'default';
  timestamp: string;
  checksRun: AuditLayer[];
  findings: Finding[];
  gaps: AuditGap[];
  dynPayloads: DynPayload[];
  summary: AuditSummary;
  riskReportPath?: string;
  remediationPromptPath?: string;
}

export function severityAtOrAbove(severity: Severity, threshold: Severity): boolean {
  return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold];
}

export const NO_AGENT_USER_CHECKED_MESSAGE =
  "The org check could not check any agent user's permissions, so this run can't pass. " +
  'See the audit gaps for the access the audit user needs.';

export function summarizeFindings(
  findings: Finding[],
  gaps: AuditGap[],
  failOn: Severity,
  options: {
    failOnGaps?: boolean;
    inspectedAnything?: boolean;
    /** The org check ran but could not check any agent user, so nothing here can be a pass. */
    noAgentUserChecked?: boolean;
    suppressed?: number;
  } = {}
): AuditSummary {
  const bySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  const byLayer: Record<AuditLayer, number> = {
    agent: 0,
    apex: 0,
    taint: 0,
    fsm: 0,
    org: 0,
    channels: 0,
  };
  for (const f of findings) {
    bySeverity[f.severity] = (bySeverity[f.severity] ?? 0) + 1;
    byLayer[f.layer] = (byLayer[f.layer] ?? 0) + 1;
  }
  const hasBlocking = findings.some((f) => severityAtOrAbove(f.severity, failOn));
  const incomplete = options.inspectedAnything === false;
  const blockedByGaps = Boolean(options.failOnGaps && gaps.length > 0);
  const status: AuditSummary['status'] = incomplete
    ? 'INCOMPLETE'
    : hasBlocking || blockedByGaps
      ? 'FAIL'
      : options.noAgentUserChecked
        ? 'INCOMPLETE'
        : 'PASS';
  return {
    total: findings.length,
    bySeverity,
    byLayer,
    gaps: gaps.length,
    ...(options.suppressed !== undefined && options.suppressed > 0 ? { suppressed: options.suppressed } : {}),
    status,
    passedGate: status === 'PASS',
    failOn,
  };
}
