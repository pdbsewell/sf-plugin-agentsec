/**
 * Fix 09: Shared verified Salesforce EventLogFile type registry.
 *
 * Strictly separates true API request feeds from Login/Logout and Apex/Flow execution logs
 * so non-API types (`ApexExecution`, `FlowExecution`, `InvocableAction`) NEVER trigger
 * `RT-ABUSE-001` API request burst alerts or get misreported as API evidence in discovery.
 */

import type { EvidenceClass } from '../contracts.js';

export type EventLogCategory = 'api' | 'login' | 'execution' | 'unsupported';

const API_EVENT_TYPES = new Set([
  'apitotalusage',
  'api',
  'restapi',
  'apexrestapi',
  'apexsoap',
  'bulkapi',
  'bulkapi2',
  'compositeapi',
  'graphqlqueryexecution',
]);

const LOGIN_EVENT_TYPES = new Set(['login', 'logout']);

const EXECUTION_EVENT_TYPES = new Set([
  'apexexecution',
  'flowexecution',
  'invocableaction',
  'apexcallout',
]);

export const MONITORED_EVENT_LOG_TYPES = [
  'ApiTotalUsage',
  'API',
  'RestApi',
  'Login',
  'Logout',
] as const;

export function classifyEventLogType(eventType: string): EventLogCategory {
  const norm = eventType.trim().toLowerCase();
  if (API_EVENT_TYPES.has(norm)) return 'api';
  if (LOGIN_EVENT_TYPES.has(norm)) return 'login';
  if (EXECUTION_EVENT_TYPES.has(norm)) return 'execution';
  return 'unsupported';
}

export function evidenceClassForEventLogType(eventType: string): EvidenceClass | undefined {
  const cat = classifyEventLogType(eventType);
  if (cat === 'api') return 'api_events';
  if (cat === 'login') return 'login_events';
  return undefined;
}

/**
 * Validates required CSV headers for a given EventLogFile category.
 * Returns missing required header group names (empty array = valid).
 */
export function validateEventLogHeaders(
  headers: string[],
  category: EventLogCategory,
  eventType?: string
): string[] {
  const upper = new Set(headers.map((h) => h.trim().toUpperCase()));
  const missing: string[] = [];
  if (!upper.has('TIMESTAMP_DERIVED') && !upper.has('TIMESTAMP')) {
    missing.push('TIMESTAMP|TIMESTAMP_DERIVED');
  }
  if (!upper.has('USER_ID_DERIVED') && !upper.has('USER_ID') && !upper.has('USER_NAME')) {
    missing.push('USER_ID|USER_ID_DERIVED|USER_NAME');
  }
  const isLogout = eventType?.trim().toLowerCase() === 'logout';
  if (category === 'login' && !isLogout && !upper.has('LOGIN_STATUS') && !upper.has('REQUEST_STATUS')) {
    missing.push('LOGIN_STATUS|REQUEST_STATUS');
  }
  return missing;
}
