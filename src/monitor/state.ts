/**
 * Fix 02, 10, 11: Resumable per-source cursor state, bounded incident revision index,
 * crash-recoverable locking, and atomic artifact publishing for `sf agentsec monitor`.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { assertSafeOutputPath, usageError } from '../core/cliFlags.js';
import type { MonitorSourceKind } from './contracts.js';
import { sha256Hex, writePrivateFile } from './privacy.js';

export const MONITOR_STATE_VERSION = 2;
export const MAX_INDEXED_INCIDENTS = 2_000;

export interface SourceCursorState {
  /** Monotonic verified watermark (exclusive UTC end of last completely collected interval). */
  completedThrough?: string;
  /** Original pending start retained when a source failed or truncated on an earlier run. */
  pendingStart?: string;
  /** Latest successful collection wall-clock time. */
  lastCollectedAt?: string;
  /**
   * True when `completedThrough` was held back for late-published telemetry. Cursors written by v0.2.7 and
   * earlier lack it: they advanced to the end of each scan, so late data behind them may have been skipped.
   */
  lateDataSafe?: boolean;
}

export interface IncidentRevisionEntry {
  revision: number;
  evidenceHash: string;
  lastAlertedAt: string;
}

export interface MonitorStateFile {
  version: number;
  fingerprint: string;
  mappingVersion: string;
  orgScope: string;
  dataSpace: string;
  pseudonymKeyId: string;
  policyDigest: string;
  initialStart: string;
  updatedAt: string;
  sources: Partial<Record<MonitorSourceKind, SourceCursorState>>;
  incidentRevisions: Record<string, IncidentRevisionEntry>;
}

export interface MonitorStateScope {
  principalRef?: string;
  orgScope: string;
  dataSpace: string;
  sources: MonitorSourceKind[];
  agent?: string;
  policyDigest: string;
  pseudonymKeyId: string;
  mappingVersion?: string;
}

export const MONITOR_MAPPING_VERSION = '2.0';

export function computeMonitorStateFingerprint(scope: MonitorStateScope): string {
  return sha256Hex(
    JSON.stringify({
      mappingVersion: scope.mappingVersion ?? MONITOR_MAPPING_VERSION,
      orgScope: scope.orgScope,
      principalRef: scope.principalRef,
      dataSpace: scope.dataSpace,
      sources: [...scope.sources].sort(),
      agent: scope.agent ?? '',
      policyDigest: scope.policyDigest,
      pseudonymKeyId: scope.pseudonymKeyId,
    })
  );
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code === 'EPERM';
  }
}

/**
 * Fix 11: Crash-recoverable lock that cannot displace a live writer on the same host
 * and automatically reclaims a stale lock left behind by a crashed process.
 */
export function acquireStateLock(stateDir: string): () => void {
  const resolved = path.resolve(stateDir);
  fs.mkdirSync(resolved, { recursive: true, mode: 0o700 });
  const lockPath = path.join(resolved, '.monitor.lock');
  assertSafeOutputPath(lockPath);
  const myHost = os.hostname();

  const tryCreate = (): boolean => {
    try {
      const fd = fs.openSync(lockPath, 'wx', 0o600);
      fs.writeSync(
        fd,
        JSON.stringify({ pid: process.pid, host: myHost, createdAt: new Date().toISOString() })
      );
      fs.closeSync(fd);
      return true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'EEXIST') return false;
      throw err;
    }
  };

  if (!tryCreate()) {
    // Inspect existing lock to see if its owner PID is dead on this host
    let stale = false;
    try {
      const raw = JSON.parse(fs.readFileSync(lockPath, 'utf8')) as {
        pid?: number;
        host?: string;
      };
      if (raw.host === myHost && typeof raw.pid === 'number' && !isPidAlive(raw.pid)) {
        stale = true;
      }
    } catch {
      // Corrupt/empty lock file from abrupt crash -> treat as stale if older than 5s
      try {
        const st = fs.lstatSync(lockPath);
        if (Date.now() - st.mtimeMs > 5_000) stale = true;
      } catch {
        stale = false;
      }
    }
    if (stale) {
      try {
        fs.unlinkSync(lockPath);
      } catch {
        // another process may have raced us
      }
      if (!tryCreate()) {
        throw usageError(
          `Monitor state directory '${resolved}' is locked by another running scan.`,
          'MonitorStateLocked'
        );
      }
    } else {
      throw usageError(
        `Monitor state directory '${resolved}' is locked by another running scan.`,
        'MonitorStateLocked'
      );
    }
  }

  return () => {
    try {
      fs.unlinkSync(lockPath);
    } catch {
      // ignore cleanup error
    }
  };
}

function isValidIso(v: unknown): v is string {
  return typeof v === 'string' && !Number.isNaN(Date.parse(v));
}

export function loadMonitorState(
  stateDir: string,
  expectedScope: MonitorStateScope,
  requireExisting: boolean
): MonitorStateFile | undefined {
  const statePath = path.join(path.resolve(stateDir), 'state.json');
  assertSafeOutputPath(statePath);
  if (!fs.existsSync(statePath)) {
    if (requireExisting) {
      throw usageError(
        `Cannot --resume: no monitor state.json found in '${path.resolve(stateDir)}'. Run an initial bounded scan with --since first.`,
        'InvalidMonitorState'
      );
    }
    return undefined;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(statePath, 'utf8'));
  } catch {
    throw usageError(
      `Corrupt monitor state.json in '${path.resolve(stateDir)}'. Start a fresh bounded scan in a new --state-dir.`,
      'InvalidMonitorState'
    );
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw usageError(`Invalid monitor state.json in '${path.resolve(stateDir)}'.`, 'InvalidMonitorState');
  }
  const st = parsed as MonitorStateFile;
  if (st.version !== MONITOR_STATE_VERSION) {
    throw usageError(
      `Unsupported monitor state version (${String(st.version)}; expected ${MONITOR_STATE_VERSION}). Start a fresh bounded scan in a new --state-dir.`,
      'InvalidMonitorState'
    );
  }
  const expectedFp = computeMonitorStateFingerprint(expectedScope);
  if (st.fingerprint !== expectedFp) {
    throw usageError(
      `Monitor state.json in '${path.resolve(stateDir)}' does not match current org, dataspace, sources, policy, or HMAC key. Start a fresh bounded scan in a new --state-dir.`,
      'InvalidMonitorState'
    );
  }
  if (!isValidIso(st.initialStart) || !st.sources || typeof st.sources !== 'object') {
    throw usageError(
      `Monitor state.json has invalid cursor structure. Start a fresh bounded scan in a new --state-dir.`,
      'InvalidMonitorState'
    );
  }
  for (const sc of Object.values(st.sources)) {
    if (!sc || typeof sc !== 'object') {
      throw usageError('Monitor state.json contains malformed source cursor entry.', 'InvalidMonitorState');
    }
    if (sc.completedThrough !== undefined && !isValidIso(sc.completedThrough)) {
      throw usageError('Monitor state.json contains invalid completedThrough timestamp.', 'InvalidMonitorState');
    }
    if (sc.pendingStart !== undefined && !isValidIso(sc.pendingStart)) {
      throw usageError('Monitor state.json contains invalid pendingStart timestamp.', 'InvalidMonitorState');
    }
    if (sc.lastCollectedAt !== undefined && !isValidIso(sc.lastCollectedAt)) {
      throw usageError('Monitor state.json contains invalid lastCollectedAt timestamp.', 'InvalidMonitorState');
    }
    if (sc.lateDataSafe !== undefined && typeof sc.lateDataSafe !== 'boolean') {
      throw usageError('Monitor state.json contains invalid lateDataSafe marker.', 'InvalidMonitorState');
    }
  }
  return st;
}

export function saveMonitorState(
  stateDir: string,
  scope: MonitorStateScope,
  initialStart: string,
  sources: Partial<Record<MonitorSourceKind, SourceCursorState>>,
  incidentRevisions: Record<string, IncidentRevisionEntry>,
  now: Date
): void {
  const statePath = path.join(path.resolve(stateDir), 'state.json');
  assertSafeOutputPath(statePath);
  const tmpPath = `${statePath}.tmp.${process.pid}`;
  assertSafeOutputPath(tmpPath);

  // Bound incident revision index deterministically
  const entries = Object.entries(incidentRevisions);
  const boundedRevisions: Record<string, IncidentRevisionEntry> = {};
  const kept = entries
    .sort((a, b) => b[1].lastAlertedAt.localeCompare(a[1].lastAlertedAt))
    .slice(0, MAX_INDEXED_INCIDENTS);
  for (const [k, v] of kept) boundedRevisions[k] = v;

  const payload: MonitorStateFile = {
    version: MONITOR_STATE_VERSION,
    fingerprint: computeMonitorStateFingerprint(scope),
    mappingVersion: scope.mappingVersion ?? MONITOR_MAPPING_VERSION,
    orgScope: scope.orgScope,
    dataSpace: scope.dataSpace,
    pseudonymKeyId: scope.pseudonymKeyId,
    policyDigest: scope.policyDigest,
    initialStart,
    updatedAt: now.toISOString(),
    sources,
    incidentRevisions: boundedRevisions,
  };
  writePrivateFile(tmpPath, JSON.stringify(payload, null, 2));
  fs.renameSync(tmpPath, statePath);
}

/**
 * Fix 11: Stages all run artifacts into a private sibling staging directory,
 * validates them, and atomically renames into the final destination directory
 * so a crash can never leave half-written output in the target `--output-dir`.
 */
export function publishRunArtifactsAtomically(
  finalDir: string,
  files: Record<string, string>
): void {
  const resolvedFinal = path.resolve(finalDir);
  if (fs.existsSync(path.join(resolvedFinal, 'manifest.json'))) {
    throw usageError(
      `Refusing to overwrite existing monitor run directory '${resolvedFinal}'. Choose a new --output-dir.`,
      'ExistingMonitorRun'
    );
  }
  for (const name of Object.keys(files)) {
    assertSafeOutputPath(path.join(resolvedFinal, name));
  }

  const parentDir = path.dirname(resolvedFinal);
  fs.mkdirSync(parentDir, { recursive: true, mode: 0o700 });
  const stageDir = path.join(parentDir, `.monitor-stage-${process.pid}-${Date.now()}`);
  fs.mkdirSync(stageDir, { recursive: true, mode: 0o700 });

  try {
    for (const [name, content] of Object.entries(files)) {
      writePrivateFile(path.join(stageDir, name), content);
    }
    if (!fs.existsSync(resolvedFinal)) {
      fs.renameSync(stageDir, resolvedFinal);
    } else {
      // Destination dir already exists (empty): move each staged file atomically
      for (const name of Object.keys(files)) {
        fs.renameSync(path.join(stageDir, name), path.join(resolvedFinal, name));
      }
      fs.rmSync(stageDir, { recursive: true, force: true });
    }
  } catch (err) {
    fs.rmSync(stageDir, { recursive: true, force: true });
    throw err;
  }
}
