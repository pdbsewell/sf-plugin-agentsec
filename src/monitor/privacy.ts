/**
 * Privacy boundary, scoped HMAC pseudonymization, and input safety bounds for `sf agentsec monitor`.
 *
 * Invariants:
 * - Raw customer messages, action payload values, record IDs, IPs, and tokens are NEVER persisted.
 * - Pseudonyms are keyed HMAC-SHA256 digests scoped to `(orgScope, dataSpace, idType, rawId)`.
 * - Persistent keys come only from an approved environment variable (`AGENTSEC_MONITOR_HMAC_KEY`),
 *   never from CLI flags; disposable scans use a fresh 32-byte cryptographically random key.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { usageError } from '../core/cliFlags.js';

export const MAX_IMPORT_FILE_BYTES = 25 * 1024 * 1024; // 25 MiB per file
export const MAX_SESSION_EVENTS = 2_000;
export const MAX_JSON_DEPTH = 20;
export const MAX_SAFE_STRING_LEN = 240;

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
  // Safe public key identifier (hash of key material with fixed domain tag — never reveals key)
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

/**
 * Validates that a candidate input file stays strictly inside `rootDir`, is a regular file
 * (refusing symlinks and special files), and does not exceed `MAX_IMPORT_FILE_BYTES`.
 */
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
      `Cannot read monitor input file '${resolvedPath}': ${err instanceof Error ? err.message : String(err)}`,
      'InvalidMonitorInput'
    );
  }
  if (stat.isSymbolicLink()) {
    throw usageError(`Refusing to read symlinked monitor input file: ${resolvedPath}`, 'UnsafeInputPath');
  }
  if (!stat.isFile()) {
    throw usageError(`Monitor input path is not a regular file: ${resolvedPath}`, 'UnsafeInputPath');
  }
  const realPath = fs.realpathSync(resolvedPath);
  const rel = path.relative(resolvedRoot, realPath);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw usageError(`Monitor input file escapes input root: ${resolvedPath}`, 'UnsafeInputPath');
  }
  if (stat.size > maxBytes) {
    throw usageError(
      `Monitor input file '${path.basename(resolvedPath)}' exceeds maximum allowed size (${maxBytes} bytes)`,
      'OversizedMonitorInput'
    );
  }
  return stat.size;
}

/**
 * Checks JSON nesting depth to prevent stack-exhaustion DoS on untrusted telemetry payloads.
 */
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

/**
 * Computes a deterministic SHA-256 hex digest for manifests and policy locking.
 */
export function sha256Hex(content: string | Buffer): string {
  return crypto.createHash('sha256').update(content).digest('hex');
}

/**
 * Writes a file with owner-only permissions (`0o600`) so local investigator reports
 * are not world-readable on shared workstations.
 */
export function writePrivateFile(filePath: string, content: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  fs.writeFileSync(filePath, content, { encoding: 'utf8', mode: 0o600 });
}
