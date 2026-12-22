/**
 * Privacy boundary, scoped HMAC pseudonymization, safe error classification,
 * and input safety bounds for `sf agentsec monitor`.
 *
 * Invariants:
 * - Raw customer messages, action payload values, record IDs, usernames, IPs,
 *   exception details, and tokens are NEVER persisted.
 * - Pseudonyms are keyed HMAC-SHA256 digests scoped to `(orgScope, dataSpace, idType, rawId)`.
 * - Persistent keys come only from `AGENTSEC_MONITOR_HMAC_KEY`, never CLI flags.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { usageError } from '../core/cliFlags.js';

export const MAX_IMPORT_FILE_BYTES = 25 * 1024 * 1024; // 25 MiB per file
export const MAX_SESSION_EVENTS = 2_000;
export const MAX_JSON_DEPTH = 20;
export const MAX_SAFE_STRING_LEN = 240;

export type SafeMonitorErrorCode =
  | 'AUTH_DENIED'
  | 'INSUFFICIENT_ACCESS'
  | 'UNSUPPORTED_OBJECT'
  | 'UNSUPPORTED_FIELD'
  | 'RATE_LIMITED'
  | 'TIMEOUT'
  | 'NETWORK_ERROR'
  | 'INCOMPLETE_PAGINATION'
  | 'BUDGET_EXCEEDED'
  | 'MALFORMED_RESPONSE'
  | 'QUERY_ERROR';

export interface SafeMonitorError {
  code: SafeMonitorErrorCode;
  guidance: string;
  fatalAuth: boolean;
}

/**
 * Fix 07: Maps raw Salesforce / network exceptions to allowlisted safe error codes
 * and generic operator guidance — NEVER echoing raw exception text, SOQL, IDs, or usernames.
 */
export function classifySafeMonitorError(err: unknown): SafeMonitorError {
  const msg = err instanceof Error ? err.message : String(err);
  const status = (err as { statusCode?: number; errorCode?: string } | null)?.statusCode;
  const errCode = String((err as { errorCode?: string } | null)?.errorCode ?? '');

  if (
    status === 401 ||
    /INVALID_SESSION_ID|Session expired|Unauthorized|AUTH_DENIED/i.test(`${errCode} ${msg}`)
  ) {
    return {
      code: 'AUTH_DENIED',
      guidance: 'Re-authenticate the Salesforce CLI org and verify API access.',
      fatalAuth: true,
    };
  }
  if (
    status === 403 ||
    /INSUFFICIENT_ACCESS|FORBIDDEN|no access|not accessible|permission/i.test(`${errCode} ${msg}`)
  ) {
    return {
      code: 'INSUFFICIENT_ACCESS',
      guidance: 'Grant read permission on the required telemetry object or Data Space.',
      fatalAuth: true,
    };
  }
  if (/INVALID_TYPE|sObject type .* is not supported|does not exist|NOT_FOUND/i.test(`${errCode} ${msg}`)) {
    return {
      code: 'UNSUPPORTED_OBJECT',
      guidance: 'Object or feature is not enabled in this org edition or Data Space.',
      fatalAuth: false,
    };
  }
  if (/INVALID_FIELD|No such column/i.test(`${errCode} ${msg}`)) {
    return {
      code: 'UNSUPPORTED_FIELD',
      guidance: 'Expected telemetry column is absent in this org schema.',
      fatalAuth: false,
    };
  }
  if (status === 429 || /REQUEST_LIMIT_EXCEEDED|RATE_LIMIT|Too Many Requests/i.test(`${errCode} ${msg}`)) {
    return {
      code: 'RATE_LIMITED',
      guidance: 'Salesforce API rate or quota limit reached; retry later or narrow the scan window.',
      fatalAuth: false,
    };
  }
  if (/ETIMEDOUT|timeout|aborted|deadline/i.test(`${errCode} ${msg}`)) {
    return {
      code: 'TIMEOUT',
      guidance: 'Request timed out; retry with a smaller window or lower --max-sessions.',
      fatalAuth: false,
    };
  }
  if (/ECONN|ENOTFOUND|EAI_AGAIN|socket hang up|network/i.test(`${errCode} ${msg}`)) {
    return {
      code: 'NETWORK_ERROR',
      guidance: 'Transient network error contacting Salesforce; retry scan.',
      fatalAuth: false,
    };
  }
  if (/pagination loop|incomplete page|invalid continuation/i.test(msg)) {
    return {
      code: 'INCOMPLETE_PAGINATION',
      guidance: 'Salesforce query pagination terminated unexpectedly; coverage is incomplete.',
      fatalAuth: false,
    };
  }
  if (/budget|exceeded|cap/i.test(msg)) {
    return {
      code: 'BUDGET_EXCEEDED',
      guidance: 'Configured scan request, byte, or time budget reached; narrow window or raise limit.',
      fatalAuth: false,
    };
  }
  if (/JSON|parse|CSV|malformed/i.test(msg)) {
    return {
      code: 'MALFORMED_RESPONSE',
      guidance: 'Telemetry response could not be parsed cleanly.',
      fatalAuth: false,
    };
  }
  return {
    code: 'QUERY_ERROR',
    guidance: 'Telemetry query failed; verify org permissions and API availability.',
    fatalAuth: false,
  };
}

export interface Pseudonymizer {
  readonly keyId: string;
  readonly ephemeral: boolean;
  pseudonymize(orgScope: string, dataSpace: string, idType: string, rawValue: string): string;
}

export function createPseudonymizer(options: { envKey?: string } = {}): Pseudonymizer {
  const rawKey = options.envKey ?? process.env.AGENTSEC_MONITOR_HMAC_KEY;
  const ephemeral = !rawKey || rawKey.trim().length === 0;
  const keyBuf = ephemeral
    ? crypto.randomBytes(32)
    : crypto.createHash('sha256').update(rawKey.trim(), 'utf8').digest();
  const keyId =
    (ephemeral ? 'ephemeral:' : 'env:') +
    crypto.createHmac('sha256', keyBuf).update('agentsec-monitor-key-id-v1').digest('hex').slice(0, 12);

  return {
    keyId,
    ephemeral,
    pseudonymize(orgScope: string, dataSpace: string, idType: string, rawValue: string): string {
      const digest = crypto
        .createHmac('sha256', keyBuf)
        .update(`${orgScope}\u0000${dataSpace}\u0000${idType}\u0000${rawValue}`)
        .digest('hex')
        .slice(0, 16);
      return `${idType}_${digest}`;
    },
  };
}

/**
 * Fix 07: Produces a scoped pseudonymous source reference so raw Salesforce IDs
 * (file IDs, step IDs, message IDs, usernames) never leak into saved evidence.
 */
export function pseudonymizeSourceRef(
  pseudonymizer: Pseudonymizer,
  orgScope: string,
  dataSpace: string,
  sourceType: string,
  rawId: string
): string {
  return pseudonymizer.pseudonymize(orgScope, dataSpace, sourceType, rawId);
}

/**
 * Strips ANSI escape codes and C0/C1 control characters before terminal or report rendering.
 */
export function sanitizeDisplayText(raw: string, maxLen = MAX_SAFE_STRING_LEN): string {
  // eslint-disable-next-line no-control-regex
  const clean = raw.replace(/\x1b\[[0-9;]*[A-Za-z]/g, '').replace(/[\x00-\x1f\x7f-\x9f]+/g, ' ').trim();
  return clean.length > maxLen ? `${clean.slice(0, maxLen)}…` : clean;
}

export function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function assertSafeImportFile(
  filePath: string,
  rootDir: string,
  maxBytes = MAX_IMPORT_FILE_BYTES
): number {
  const resolvedRoot = fs.realpathSync(path.resolve(rootDir));
  const resolvedPath = path.resolve(filePath);
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(resolvedPath);
  } catch (err) {
    throw usageError(
      `Cannot read monitor input file '${path.basename(resolvedPath)}': ${classifySafeMonitorError(err).code}`,
      'InvalidMonitorInput'
    );
  }
  if (stat.isSymbolicLink()) {
    throw usageError(`Refusing to read symlinked monitor input file: ${path.basename(resolvedPath)}`, 'UnsafeInputPath');
  }
  if (!stat.isFile()) {
    throw usageError(`Monitor input path is not a regular file: ${path.basename(resolvedPath)}`, 'UnsafeInputPath');
  }
  const realPath = fs.realpathSync(resolvedPath);
  const rel = path.relative(resolvedRoot, realPath);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw usageError(`Monitor input file escapes input root: ${path.basename(resolvedPath)}`, 'UnsafeInputPath');
  }
  if (stat.size > maxBytes) {
    throw usageError(
      `Monitor input file '${path.basename(resolvedPath)}' exceeds maximum allowed size (${maxBytes} bytes)`,
      'OversizedMonitorInput'
    );
  }
  return stat.size;
}

export function assertBoundedJsonDepth(value: unknown, maxDepth = MAX_JSON_DEPTH, depth = 0): void {
  if (depth > maxDepth) {
    throw usageError(`Monitor input JSON exceeds maximum nesting depth (${maxDepth})`, 'InvalidMonitorInput');
  }
  if (Array.isArray(value)) {
    for (const item of value) assertBoundedJsonDepth(item, maxDepth, depth + 1);
  } else if (value && typeof value === 'object') {
    for (const v of Object.values(value as Record<string, unknown>)) {
      assertBoundedJsonDepth(v, maxDepth, depth + 1);
    }
  }
}

export function sha256Hex(content: string | Buffer): string {
  return crypto.createHash('sha256').update(content).digest('hex');
}

export function writePrivateFile(filePath: string, content: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  fs.writeFileSync(filePath, content, { encoding: 'utf8', mode: 0o600 });
}

/** Publish only a complete, private file. A hard link fails atomically for any existing target. */
export function publishNewFile(destination: string, content: string): void {
  const dir = path.dirname(destination);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const staging = fs.mkdtempSync(path.join(dir, '.agentsec-'));
  const file = path.join(staging, 'output');
  try {
    writePrivateFile(file, content);
    fs.linkSync(file, destination);
  } finally {
    fs.rmSync(staging, { recursive: true, force: true });
  }
}
