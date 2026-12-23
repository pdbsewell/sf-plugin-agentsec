/**
 * Generic monitor policy resolution and digesting.
 * Inherits `agentSecurity.allowedOutputPaths` and `agentSecurity.sensitiveFieldNames`
 * from `.agentsecrc.yaml` so proactive and reactive rules share one source of truth.
 */

import { usageError } from '../core/cliFlags.js';
import type { AgentsecConfig } from '../core/config.js';
import type { Severity } from '../types.js';
import { sha256Hex } from './privacy.js';

function assertPositiveInt(name: string, value: number, max: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || !Number.isInteger(value) || value < 1 || value > max) {
    throw usageError(
      `Invalid monitor policy '${name}': expected a finite positive integer between 1 and ${max}.`,
      'InvalidMonitorPolicy'
    );
  }
  return value;
}

export interface MonitorPolicy {
  sensitiveActions: string[];
  allowedOutputPaths?: Record<string, string[]>;
  sensitiveFieldNames?: string[];
  maxActionsPerSession: number;
  maxSameActionPerSession: number;
  maxApiRequestsPerActorWindow: number;
  apiWindowMinutes: number;
  maxFailedLoginsBeforeSuccess: number;
  loginWindowMinutes: number;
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
  maxFailedLoginsBeforeSuccess: 5,
  loginWindowMinutes: 15,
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
  maxFailedLoginsBeforeSuccess?: number;
  loginWindowMinutes?: number;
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
    maxActionsPerSession: assertPositiveInt(
      'maxActionsPerSession',
      overrides.maxActionsPerSession ?? DEFAULT_MONITOR_POLICY.maxActionsPerSession,
      10_000
    ),
    maxSameActionPerSession: assertPositiveInt(
      'maxSameActionPerSession',
      overrides.maxSameActionPerSession ?? DEFAULT_MONITOR_POLICY.maxSameActionPerSession,
      10_000
    ),
    maxApiRequestsPerActorWindow: assertPositiveInt(
      'maxApiRequestsPerActorWindow',
      overrides.maxApiRequestsPerActorWindow ?? DEFAULT_MONITOR_POLICY.maxApiRequestsPerActorWindow,
      1_000_000
    ),
    apiWindowMinutes: assertPositiveInt(
      'apiWindowMinutes',
      overrides.apiWindowMinutes ?? DEFAULT_MONITOR_POLICY.apiWindowMinutes,
      10_080
    ),
    maxFailedLoginsBeforeSuccess: assertPositiveInt(
      'maxFailedLoginsBeforeSuccess',
      overrides.maxFailedLoginsBeforeSuccess ?? DEFAULT_MONITOR_POLICY.maxFailedLoginsBeforeSuccess,
      10_000
    ),
    loginWindowMinutes: assertPositiveInt(
      'loginWindowMinutes',
      overrides.loginWindowMinutes ?? DEFAULT_MONITOR_POLICY.loginWindowMinutes,
      10_080
    ),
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
      maxFailedLoginsBeforeSuccess: policy.maxFailedLoginsBeforeSuccess,
      loginWindowMinutes: policy.loginWindowMinutes,
      alertOnSeverity: policy.alertOnSeverity,
      ignoreChannels: [...policy.ignoreChannels].sort(),
      failOnIncomplete: policy.failOnIncomplete,
    })
  ).slice(0, 16);
}
