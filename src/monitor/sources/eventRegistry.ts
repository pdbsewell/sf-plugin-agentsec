/**
 * Fix 09: Shared verified Salesforce EventLogFile type registry.
 *
 * Strictly separates true API request feeds from Login/Logout and Apex/Flow execution logs
 * so non-API types (`ApexExecution`, `FlowExecution`, `InvocableAction`) NEVER trigger
 * `RT-ABUSE-001` API request burst alerts or get misreported as API evidence in discovery.
 */

import type { EvidenceClass } from '../contracts.js';

export type EventLogCategory = 'api' | 'login' | 'execution' | 'unsupported';

export type LoginOutcome = 'success' | 'failure' | 'challenge' | 'other' | 'unknown';

export interface ClassifiedLoginStatus {
  outcome: LoginOutcome;
  /** Strictly allowlisted uppercase status code (or 'UNKNOWN'); never contains raw unrecognized text. */
  normalizedStatus: string;
}

const LOGIN_SUCCESS_CODES = new Set(['LOGIN_NO_ERROR', 'SUCCESS', 'OK']);

const LOGIN_CHALLENGE_CODES = new Set([
  'LOGIN_CHALLENGE_ISSUED',
  'LOGIN_CHALLENGE_PENDING',
  'LOGIN_PENDING_MFA',
  'LOGIN_MFA_REQUIRED',
  'LOGIN_TWOFACTOR_REQ',
  'LOGIN_PASSKEY_CHALLENGE',
  'LOGIN_VERIFICATION_REQUIRED',
  'LOGIN_OTP_REQUIRED',
]);

/**
 * Documented Salesforce non-failure / flow-requirement login statuses that must not be
 * conflated with credential failures (e.g., Lightning Login flow prompts).
 */
const LOGIN_OTHER_CODES = new Set([
  'LOGIN_LIGHTNING_LOGIN',
  'LOGIN_USER_ACTION_REQUIRED',
  'LOGIN_PASSWORD_EXPIRED_PROMPT',
  'LOGIN_SESSION_LEVEL_REQUIRED',
]);

/**
 * Explicit allowlist of documented Salesforce failure codes and prefixes.
 * Any value not matching these exact codes or prefixes is classified as `unknown`
 * and normalized to `'UNKNOWN'` so raw/untrusted text is never persisted.
 */
const LOGIN_FAILURE_EXACT_CODES = new Set([
  'LOGIN_ERROR_INVALID_PASSWORD',
  'LOGIN_ERROR_PASSWORD_LOCKOUT',
  'LOGIN_ERROR_INVALID_USER',
  'LOGIN_ERROR_USER_FROZEN',
  'LOGIN_ERROR_USER_INACTIVE',
  'LOGIN_ERROR_RESTRICTED_DOMAIN',
  'LOGIN_ERROR_RESTRICTED_TIME',
  'LOGIN_ERROR_RESTRICTED_CLIENT_IP',
  'LOGIN_ERROR_API_DISABLED',
  'LOGIN_ERROR_SSO_SVC_DOWN',
  'LOGIN_ERROR_INVALID_SESSION',
  'LOGIN_ERROR_INVALID_TOKEN',
  'LOGIN_ERROR_ORG_LOCKED',
  'LOGIN_ERROR_PORTAL_INACTIVE',
  'LOGIN_ERROR_INVALID_CERT',
  'LOGIN_ERROR_HT_USER_LOCKED',
  'LOGIN_OAUTH_INVALID_CODE_CHALLENGE',
  'LOGIN_OAUTH_INVALID_CODE_VERIFIER',
  'LOGIN_OAUTH_INVALID_GRANT',
  'LOGIN_OAUTH_INVALID_CLIENT',
  'LOGIN_OAUTH_INVALID_TOKEN',
  'LOGIN_OAUTH_INVALID_SCOPE',
  'LOGIN_OAUTH_INVALID_REQUEST',
  'LOGIN_OAUTH_INVALID_REDIRECT_URI',
  'LOGIN_OAUTH_ACCESS_DENIED',
]);

const LOGIN_FAILURE_PREFIXES = ['LOGIN_ERROR_', 'LOGIN_OAUTH_INVALID_'] as const;
const SAFE_STATUS_CODE_RE = /^[A-Z0-9_]{1,64}$/;

/**
 * Shared, privacy-safe classifier for Salesforce EventLogFile `LOGIN_STATUS` / `REQUEST_STATUS`.
 * Unknown or malformed values always return `{ outcome: 'unknown', normalizedStatus: 'UNKNOWN' }`
 * so untrusted upstream strings can never leak into persisted evidence.
 */
export function classifyLoginStatus(
  rawStatus: string | undefined,
  eventType: string
): ClassifiedLoginStatus {
  if (/^logout$/i.test(eventType.trim())) {
    return { outcome: 'other', normalizedStatus: 'LOGOUT' };
  }
  if (!rawStatus) {
    return { outcome: 'unknown', normalizedStatus: 'UNKNOWN' };
  }
  const upper = rawStatus.trim().toUpperCase();
  if (!upper || upper === 'UNKNOWN' || !SAFE_STATUS_CODE_RE.test(upper)) {
    return { outcome: 'unknown', normalizedStatus: 'UNKNOWN' };
  }
  if (LOGIN_SUCCESS_CODES.has(upper)) {
    return { outcome: 'success', normalizedStatus: upper };
  }
  if (LOGIN_CHALLENGE_CODES.has(upper)) {
    return { outcome: 'challenge', normalizedStatus: upper };
  }
  if (LOGIN_OTHER_CODES.has(upper)) {
    return { outcome: 'other', normalizedStatus: upper };
  }
  if (
    LOGIN_FAILURE_EXACT_CODES.has(upper) ||
    LOGIN_FAILURE_PREFIXES.some((prefix) => upper.startsWith(prefix) && upper.length > prefix.length)
  ) {
    return { outcome: 'failure', normalizedStatus: upper };
  }
  return { outcome: 'unknown', normalizedStatus: 'UNKNOWN' };
}

/**
 * Canonicalizes verified 18-character Salesforce User IDs (`005...`) to their authoritative
 * 15-character case-sensitive prefix so `USER_ID` (15-char) and `USER_ID_DERIVED` (18-char)
 * always hash to the exact same scoped pseudonym across overlapping feeds.
 * Non-User-ID values (e.g., usernames) are trimmed and lowercased for consistent hashing.
 */
export function canonicalizeActorIdentifier(raw: string): string {
  const trimmed = raw.trim();
  if (/^005[a-zA-Z0-9]{15}$/.test(trimmed)) {
    return trimmed.slice(0, 15);
  }
  if (/^005[a-zA-Z0-9]{12}$/.test(trimmed)) {
    return trimmed;
  }
  return trimmed.toLowerCase();
}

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
