/**
 * Single source of truth for reactive monitor threshold names, defaults, and bounds.
 * Shared by `.agentsecrc.yaml` parsing, protected CI policy enforcement, and monitor policy resolution.
 */

export interface MonitorThresholds {
  maxActionsPerSession: number;
  maxSameActionPerSession: number;
  maxApiRequestsPerActorWindow: number;
  apiWindowMinutes: number;
  maxFailedLoginsBeforeSuccess: number;
  loginWindowMinutes: number;
}

export interface MonitorThresholdSpec {
  kebab: string;
  default: number;
  max: number;
  /** Direction that makes detection less sensitive: a higher limit, or a shorter window. */
  weakerWhen: 'higher' | 'lower';
}

export const MONITOR_THRESHOLD_SPECS: Readonly<Record<keyof MonitorThresholds, MonitorThresholdSpec>> = {
  maxActionsPerSession: { kebab: 'max-actions-per-session', default: 25, max: 10_000, weakerWhen: 'higher' },
  maxSameActionPerSession: { kebab: 'max-same-action-per-session', default: 5, max: 10_000, weakerWhen: 'higher' },
  maxApiRequestsPerActorWindow: {
    kebab: 'max-api-requests-per-actor-window',
    default: 500,
    max: 1_000_000,
    weakerWhen: 'higher',
  },
  apiWindowMinutes: { kebab: 'api-window-minutes', default: 60, max: 10_080, weakerWhen: 'lower' },
  maxFailedLoginsBeforeSuccess: {
    kebab: 'max-failed-logins-before-success',
    default: 5,
    max: 10_000,
    weakerWhen: 'higher',
  },
  loginWindowMinutes: { kebab: 'login-window-minutes', default: 15, max: 10_080, weakerWhen: 'lower' },
};

export const MONITOR_THRESHOLD_KEYS = Object.keys(MONITOR_THRESHOLD_SPECS) as Array<keyof MonitorThresholds>;

export function isValidMonitorThreshold(key: keyof MonitorThresholds, value: unknown): value is number {
  return (
    typeof value === 'number' &&
    Number.isInteger(value) &&
    value >= 1 &&
    value <= MONITOR_THRESHOLD_SPECS[key].max
  );
}
