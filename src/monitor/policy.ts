/**
 * Generic monitor policy resolution and digesting.
 * Inherits `agentSecurity.allowedOutputPaths` and `agentSecurity.sensitiveFieldNames`
 * plus `monitor` thresholds from `.agentsecrc.yaml` so proactive and reactive rules share one source of truth.
 */

import { usageError } from '../core/cliFlags.js';
import type { AgentsecConfig } from '../core/config.js';
import {
  isValidMonitorThreshold,
  MONITOR_THRESHOLD_KEYS,
  MONITOR_THRESHOLD_SPECS,
  MonitorThresholds,
} from '../core/monitorThresholds.js';
import type { Severity } from '../types.js';
import { sha256Hex } from './privacy.js';

function resolveThresholds(
  configured: Partial<MonitorThresholds> = {},
  overrides: Partial<MonitorThresholds> = {}
): MonitorThresholds {
  const out = {} as MonitorThresholds;
  for (const key of MONITOR_THRESHOLD_KEYS) {
    const spec = MONITOR_THRESHOLD_SPECS[key];
    const value = overrides[key] ?? configured[key] ?? spec.default;
    if (!isValidMonitorThreshold(key, value)) {
      throw usageError(
        `Invalid monitor policy '${key}': expected a finite positive integer between 1 and ${spec.max}.`,
        'InvalidMonitorPolicy'
      );
    }
    out[key] = value;
  }
  return out;
}

export interface MonitorPolicy extends MonitorThresholds {
  sensitiveActions: string[];
  allowedOutputPaths?: Record<string, string[]>;
  sensitiveFieldNames?: string[];
  alertOnSeverity: Severity;
  ignoreChannels: string[];
  failOnIncomplete: boolean;
}

export const DEFAULT_MONITOR_POLICY: MonitorPolicy = {
  sensitiveActions: [],
  ...resolveThresholds(),
  alertOnSeverity: 'high',
  ignoreChannels: [],
  failOnIncomplete: false,
};

export interface MonitorPolicyOverrides extends Partial<MonitorThresholds> {
  sensitiveActions?: string[];
  allowedOutputPaths?: Record<string, string[]>;
  sensitiveFieldNames?: string[];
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
    ...resolveThresholds(projectCfg.monitor, overrides),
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
