/**
 * Generic monitor policy resolution and digesting.
 * Inherits `agentSecurity.allowedOutputPaths` and `agentSecurity.sensitiveFieldNames`
 * from `.agentsecrc.yaml` so proactive and reactive rules share one source of truth.
 */

import type { AgentsecConfig } from '../core/config.js';
import type { Severity } from '../types.js';
import { sha256Hex } from './privacy.js';

export interface MonitorPolicy {
  sensitiveActions: string[];
  allowedOutputPaths?: Record<string, string[]>;
  sensitiveFieldNames?: string[];
  maxActionsPerSession: number;
  maxSameActionPerSession: number;
  maxApiRequestsPerActorWindow: number;
  apiWindowMinutes: number;
  alertOnSeverity: Severity;
  ignoreChannels: string[];
  failOnIncomplete: boolean;
}

export const DEFAULT_MONITOR_POLICY: MonitorPolicy = {
  sensitiveActions: [],
  maxActionsPerSession: 25,
  maxSameActionPerSession: 5,
  maxApiRequestsPerActorWindow: 500,
  apiWindowMinutes: 60,
  alertOnSeverity: 'high',
  ignoreChannels: [],
  failOnIncomplete: false,
};

export interface MonitorPolicyOverrides {
  sensitiveActions?: string[];
  allowedOutputPaths?: Record<string, string[]>;
  sensitiveFieldNames?: string[];
  maxActionsPerSession?: number;
  maxSameActionPerSession?: number;
  maxApiRequestsPerActorWindow?: number;
  apiWindowMinutes?: number;
  alertOnSeverity?: Severity;
  ignoreChannels?: string[];
  failOnIncomplete?: boolean;
}

export function resolveMonitorPolicy(
  projectCfg: AgentsecConfig = {},
  overrides: MonitorPolicyOverrides = {}
): MonitorPolicy {
  const agentSec = projectCfg.agentSecurity;
  return {
    sensitiveActions: overrides.sensitiveActions ?? DEFAULT_MONITOR_POLICY.sensitiveActions,
    allowedOutputPaths: overrides.allowedOutputPaths ?? agentSec?.allowedOutputPaths,
    sensitiveFieldNames: overrides.sensitiveFieldNames ?? agentSec?.sensitiveFieldNames,
    maxActionsPerSession:
      overrides.maxActionsPerSession ?? DEFAULT_MONITOR_POLICY.maxActionsPerSession,
    maxSameActionPerSession:
      overrides.maxSameActionPerSession ?? DEFAULT_MONITOR_POLICY.maxSameActionPerSession,
    maxApiRequestsPerActorWindow:
      overrides.maxApiRequestsPerActorWindow ?? DEFAULT_MONITOR_POLICY.maxApiRequestsPerActorWindow,
    apiWindowMinutes: overrides.apiWindowMinutes ?? DEFAULT_MONITOR_POLICY.apiWindowMinutes,
    alertOnSeverity: overrides.alertOnSeverity ?? DEFAULT_MONITOR_POLICY.alertOnSeverity,
    ignoreChannels: overrides.ignoreChannels ?? DEFAULT_MONITOR_POLICY.ignoreChannels,
    failOnIncomplete: overrides.failOnIncomplete ?? DEFAULT_MONITOR_POLICY.failOnIncomplete,
  };
}

export function computePolicyDigest(policy: MonitorPolicy): string {
  return sha256Hex(
    JSON.stringify({
      sensitiveActions: [...policy.sensitiveActions].sort(),
      allowedOutputPaths: policy.allowedOutputPaths ?? null,
      sensitiveFieldNames: policy.sensitiveFieldNames ? [...policy.sensitiveFieldNames].sort() : null,
      maxActionsPerSession: policy.maxActionsPerSession,
      maxSameActionPerSession: policy.maxSameActionPerSession,
      maxApiRequestsPerActorWindow: policy.maxApiRequestsPerActorWindow,
      apiWindowMinutes: policy.apiWindowMinutes,
      alertOnSeverity: policy.alertOnSeverity,
      ignoreChannels: [...policy.ignoreChannels].sort(),
      failOnIncomplete: policy.failOnIncomplete,
    })
  ).slice(0, 16);
}
