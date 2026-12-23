/**
 * End-to-end offline, live historical, and single-session monitor pipelines (M2 hardened).
 *
 * Addresses review findings 01, 02, 04, 07, 10, 11, 12, 15:
 * - Resolves one exclusive `until` bound at run start (defaulting to `now`), advancing per-source
 *   cursors monotonically ONLY across verified, non-truncated, error-free, malformed-free coverage
 *   that is also old enough for Salesforce to have published all of its telemetry.
 * - Tracks independent per-source `completedThrough` and `pendingStart` so a failing source
 *   never loses its retry window when another source succeeds.
 * - Uses overlap sized to `max(policy.apiWindowMinutes, 60)` minutes and suppresses repeat
 *   alerts for unchanged incidents via `state.incidentRevisions`.
 * - Shares one `evaluateCoverage()` helper across offline, live, and single-session paths.
 * - Atomically stages and publishes durable run artifacts before committing state cursors.
 */

import fs from 'node:fs';
import path from 'node:path';
import { usageError, writeMarkdownOutput } from '../core/cliFlags.js';
import type { AgentsecConfig } from '../core/config.js';
import { SEVERITY_RANK } from '../types.js';
import {
  EvidenceProjection,
  MONITOR_SCHEMA_VERSION,
  MonitorCoverage,
  MonitorDetection,
  MonitorRunManifest,
  MonitorScanResult,
  MonitorSourceKind,
  SourceCapability,
  SourceCoverage,
} from './contracts.js';
import { computePolicyDigest, MonitorPolicy, MonitorPolicyOverrides, resolveMonitorPolicy } from './policy.js';
import { createPseudonymizer, sha256Hex } from './privacy.js';
import { toMonitorHtmlReport, toMonitorRiskReport } from './reports.js';
import { evaluateMonitorRules } from './rules/index.js';
import { evidenceClassForEventLogType } from './sources/eventRegistry.js';
import { readMonitorExports } from './sources/exportReader.js';
import {
  readLiveSingleSession,
  readLiveTelemetry,
  type MonitorConnection,
} from './sources/liveReader.js';
import {
  acquireStateLock,
  IncidentRevisionEntry,
  loadMonitorState,
  publishRunArtifactsAtomically,
  saveMonitorState,
  SourceCursorState,
} from './state.js';
import { ReconstructedTelemetry, reconstructTimelines } from './timeline.js';

export interface OfflineMonitorScanOptions {
  inputPath: string;
  outputDir?: string;
  since?: string;
  until?: string;
  agent?: string;
  sources?: MonitorSourceKind[];
  projectConfig?: AgentsecConfig;
  policyOverrides?: MonitorPolicyOverrides;
  hmacKeyOverride?: string;
  riskReportPath?: string;
  writeHtml?: boolean;
  pluginVersion?: string;
  now?: () => Date;
}

/**
 * Fix 04: Shared coverage evaluator used across offline, live historical, and single-session paths.
 */
function buildSharedCoverage(params: {
  requestedWindow?: { start?: string; end?: string };
  reconstructed: ReconstructedTelemetry;
  capabilities: SourceCapability[];
  sourceCoverage: SourceCoverage[];
  ruleCoverage: MonitorCoverage['rules'];
  baseIncompleteReasons: string[];
  selectedSessionRefs?: Set<string>;
}): MonitorCoverage {
  const reasons = new Set<string>(params.baseIncompleteReasons);

  if (params.selectedSessionRefs && params.selectedSessionRefs.size > 0) {
    const reconstructedRefs = new Set(params.reconstructed.timelines.map((t) => t.sessionRef));
    let emptyCount = 0;
    for (const ref of params.selectedSessionRefs) {
      if (!reconstructedRefs.has(ref)) emptyCount += 1;
    }
    if (emptyCount > 0) {
      reasons.add(
        `${emptyCount} selected session(s) had no hydrated child interactions, messages, or steps`
      );
    }
  }

  if (params.reconstructed.truncatedSessions > 0) {
    reasons.add(
      `${params.reconstructed.truncatedSessions} session(s) exceeded the per-session event budget and were truncated`
    );
  }
  const missingStepSessions = params.reconstructed.timelines.filter((t) => t.missingStepTurns > 0).length;
  if (missingStepSessions > 0) {
    reasons.add(
      `${missingStepSessions} session(s) contained in-window turn interactions with zero recorded execution steps`
    );
  }
  for (const src of params.sourceCoverage) {
    if (src.malformedRows > 0) {
      reasons.add(`Source '${src.source}' had ${src.malformedRows} malformed row(s)`);
    }
    if (src.truncated) {
      reasons.add(`Source '${src.source}' reached a row, page, byte, or request budget cap`);
    }
    if (src.unrecognizedSteps) {
      reasons.add(
        `Source '${src.source}' had ${src.unrecognizedSteps} execution step(s) of an unrecognized type that no rule evaluated`
      );
    }
    for (const err of src.errors) {
      reasons.add(`Source '${src.source}' error: ${err}`);
    }
  }

  const incompleteReasons = [...reasons];
  return {
    ...(params.requestedWindow ? { requestedWindow: params.requestedWindow } : {}),
    ...(params.reconstructed.observedWindow ? { observedWindow: params.reconstructed.observedWindow } : {}),
    complete: incompleteReasons.length === 0,
    incompleteReasons,
    capabilities: params.capabilities,
    sources: params.sourceCoverage,
    rules: params.ruleCoverage,
    totalSessions: params.reconstructed.timelines.length,
    totalOrgEvents:
      params.reconstructed.orgApiEvents.length + params.reconstructed.orgLoginEvents.length,
  };
}

/**
 * A rolling-window rule cannot see a full window of history when the scanned event range is shorter than
 * that window, so a quiet result is not clean. Records a skip reason per affected rule and returns
 * coverage gaps. An absent start means the range is unbounded, so no gap can be established.
 */
function recordShortEventWindowGaps(
  ruleCoverage: MonitorCoverage['rules'],
  policy: MonitorPolicy,
  since: string | undefined,
  until: string
): string[] {
  if (!since) return [];
  const scannedMs = Date.parse(until) - Date.parse(since);
  const reasons: string[] = [];
  for (const [ruleId, key] of [
    ['RT-ABUSE-001', 'apiWindowMinutes'],
    ['RT-LOGIN-001', 'loginWindowMinutes'],
  ] as const) {
    if (scannedMs >= policy[key] * 60_000) continue;
    const cov = ruleCoverage.find((r) => r.ruleId === ruleId);
    if (cov) {
      cov.skipReasons['scan_window_shorter_than_rule_window'] =
        (cov.skipReasons['scan_window_shorter_than_rule_window'] ?? 0) + 1;
    }
    reasons.push(
      `${ruleId} needs ${policy[key]} minute(s) of events (${key}) but the scanned event window is shorter; widen --since`
    );
  }
  return reasons;
}

/** Marks the rules whose event logs were left unread at a scan limit, so a quiet result is not read as clean. */
function recordUnreadEventFiles(ruleCoverage: MonitorCoverage['rules'], sources: SourceCoverage[]): void {
  for (const src of sources) {
    for (const [eventType, count] of Object.entries(src.unreadEventFiles ?? {})) {
      const evidence = evidenceClassForEventLogType(eventType);
      const ruleId =
        evidence === 'api_events' ? 'RT-ABUSE-001' : evidence === 'login_events' ? 'RT-LOGIN-001' : undefined;
      const cov = ruleCoverage.find((r) => r.ruleId === ruleId);
      if (cov) {
        cov.skipReasons['event_log_files_not_read'] = (cov.skipReasons['event_log_files_not_read'] ?? 0) + count;
      }
    }
  }
}

let cachedPluginVersion: string | undefined;
function getDefaultPluginVersion(): string {
  if (cachedPluginVersion) return cachedPluginVersion;
  try {
    const pkgPath = new URL('../../package.json', import.meta.url);
    const parsed = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { version?: string };
    cachedPluginVersion = typeof parsed.version === 'string' && parsed.version.trim()
      ? parsed.version.trim()
      : '0.2.5';
  } catch {
    cachedPluginVersion = '0.2.5';
  }
  return cachedPluginVersion;
}

/**
 * How long after an event Salesforce may still publish it. Hourly event logs are documented to take 3-6 hours
 * "or longer"; daily logs are generated the day after, so an event early in the day can take well over 24 hours.
 * Session traces have no documented figure. Anything newer than this is re-read by the next `--resume`.
 */
const HOUR_MS = 3_600_000;
const DAILY_EVENT_LAG_MS = 48 * HOUR_MS;
const HOURLY_EVENT_LAG_MS = 24 * HOUR_MS;
const TRACE_LAG_MS = 24 * HOUR_MS;

const SOURCE_LABEL: Partial<Record<MonitorSourceKind, string>> = {
  events: 'Event logs',
  traces: 'Session traces',
};

/**
 * Where a resumed scan starts reading a source. A cursor from v0.2.7 or earlier may have passed late data, so
 * it is rewound by the publication lag; `gap` describes anything older that is not re-read.
 */
function resolveResumeStart(
  src: MonitorSourceKind,
  cursor: SourceCursorState | undefined,
  initialStart: string,
  overlapMs: number
): { start: string; gap?: string } {
  const initialMs = Date.parse(initialStart);
  if (!cursor?.completedThrough) return { start: cursor?.pendingStart ?? initialStart };
  const throughMs = Date.parse(cursor.completedThrough);

  if (cursor.lateDataSafe) {
    // Prior failure or truncation: retry from the original pending lower bound!
    if (cursor.pendingStart) return { start: cursor.pendingStart };
    return { start: new Date(Math.max(initialMs, throughMs - overlapMs)).toISOString() };
  }

  const collectedMs = cursor.lastCollectedAt ? Date.parse(cursor.lastCollectedAt) : throughMs;
  const lagMs = src === 'events' ? DAILY_EVENT_LAG_MS : TRACE_LAG_MS;
  const rewoundMs = Math.min(
    Math.min(throughMs, collectedMs) - lagMs - overlapMs,
    cursor.pendingStart ? Date.parse(cursor.pendingStart) : Infinity
  );
  const start = new Date(Math.max(initialMs, rewoundMs)).toISOString();
  return {
    start,
    ...(Date.parse(start) > initialMs
      ? {
          gap: `${SOURCE_LABEL[src] ?? src} from ${initialStart} to ${start} were scanned by an earlier plugin version that could skip late-published data, and are not re-read; run a separate --since/--until scan to check them`,
        }
      : {}),
  };
}

function isSourceCleanForCursor(src: SourceCoverage): boolean {
  if (src.errors.length > 0 || src.truncated || src.malformedRows > 0) return false;
  // Do not advance the EventLogFile cursor across a 0-file window (delayed publication gap)
  if (src.source === 'events' && src.filesRead === 0) return false;
  return true;
}

function computeIncidentEvidenceHash(inc: MonitorDetection): string {
  return sha256Hex(
    JSON.stringify({
      ruleId: inc.ruleId,
      severity: inc.severity,
      controlResponse: inc.controlResponse,
      execution: inc.execution,
      evidenceCount: inc.evidenceIds.length,
      observed: inc.observed,
    })
  ).slice(0, 16);
}

function buildRunArtifactFiles(
  result: MonitorScanResult,
  writeHtml: boolean
): Record<string, string> {
  const coverageJson = JSON.stringify(result.coverage, null, 2);
  const incidentsNdjson =
    result.incidents.map((i) => JSON.stringify(i)).join('\n') +
    (result.incidents.length > 0 ? '\n' : '');
  const evidenceNdjson =
    result.evidence.map((e) => JSON.stringify(e)).join('\n') +
    (result.evidence.length > 0 ? '\n' : '');

  const files: Record<string, string> = {
    'coverage.json': coverageJson,
    'incidents.ndjson': incidentsNdjson,
    'evidence.ndjson': evidenceNdjson,
  };
  result.manifest.artifactChecksums = {
    'coverage.json': sha256Hex(coverageJson),
    'incidents.ndjson': sha256Hex(incidentsNdjson),
    'evidence.ndjson': sha256Hex(evidenceNdjson),
  };

  if (writeHtml) {
    const html = toMonitorHtmlReport(result);
    files['report.html'] = html;
    result.manifest.artifactChecksums['report.html'] = sha256Hex(html);
  }

  files['manifest.json'] = JSON.stringify(result.manifest, null, 2);
  return files;
}

export function runOfflineMonitorScan(options: OfflineMonitorScanOptions): MonitorScanResult {
  const now = options.now ? options.now() : new Date();
  const policy = resolveMonitorPolicy(options.projectConfig, options.policyOverrides);
  const pseudonymizer = createPseudonymizer({ envKey: options.hmacKeyOverride });
  const requestedSources: MonitorSourceKind[] =
    options.sources && options.sources.length > 0 ? options.sources : ['traces', 'otel', 'events'];
  const allowedSources = new Set<MonitorSourceKind>(requestedSources);

  if (options.since && options.until) {
    const s = Date.parse(options.since);
    const u = Date.parse(options.until);
    if (Number.isNaN(s) || Number.isNaN(u) || s >= u) {
      throw usageError(
        `Invalid monitor time window: --since (${options.since}) must be strictly earlier than --until (${options.until}).`,
        'InvalidTimeWindow'
      );
    }
  }

  const imported = readMonitorExports(options.inputPath, pseudonymizer, { allowedSources });
  const reconstructed = reconstructTimelines(
    imported.observations,
    imported.turnInteractionsBySession,
    {
      since: options.since,
      until: options.until,
      agent: options.agent,
      ignoreChannels: policy.ignoreChannels,
    }
  );

  const evalOut = evaluateMonitorRules(
    reconstructed.timelines,
    reconstructed.orgApiEvents,
    policy,
    reconstructed.orgLoginEvents
  );

  for (const obs of imported.observations) {
    if (obs.kind === 'message') delete obs._transientText;
    if (obs.kind === 'action_invocation') {
      delete obs._transientInput;
      delete obs._transientOutput;
    }
  }

  const hasEventFiles = imported.sourceCoverage.some((c) => c.source === 'events' && c.filesRead > 0);
  const windowGaps = hasEventFiles
    ? recordShortEventWindowGaps(evalOut.ruleCoverage, policy, options.since, options.until ?? now.toISOString())
    : [];
  const coverage = buildSharedCoverage({
    ...(options.since || options.until
      ? { requestedWindow: { start: options.since, end: options.until } }
      : {}),
    reconstructed,
    capabilities: imported.capabilities,
    sourceCoverage: imported.sourceCoverage,
    ruleCoverage: evalOut.ruleCoverage,
    baseIncompleteReasons: [...imported.incompleteReasons, ...windowGaps],
  });

  const alertThresholdReached = evalOut.incidents.some(
    (inc) => SEVERITY_RANK[inc.severity] >= SEVERITY_RANK[policy.alertOnSeverity]
  );

  const manifest: MonitorRunManifest = {
    schemaVersion: MONITOR_SCHEMA_VERSION,
    pluginVersion: options.pluginVersion ?? getDefaultPluginVersion(),
    createdAt: now.toISOString(),
    mode: 'offline_export',
    orgScope: imported.orgScope,
    dataSpace: imported.dataSpace,
    pseudonymKeyId: pseudonymizer.keyId,
    policyDigest: computePolicyDigest(policy),
    ...(options.since || options.until
      ? { window: { start: options.since, end: options.until } }
      : {}),
    activeRules: evalOut.activeRules,
    complete: coverage.complete,
    alertThresholdReached,
    artifactChecksums: {},
  };

  const result: MonitorScanResult = {
    manifest,
    coverage,
    incidents: evalOut.incidents,
    evidence: evalOut.evidence,
  };

  if (options.outputDir) {
    const outDir = path.resolve(options.outputDir);
    const files = buildRunArtifactFiles(result, Boolean(options.writeHtml));
    publishRunArtifactsAtomically(outDir, files);
    result.outputDir = outDir;
    if (options.writeHtml) result.htmlReportPath = path.join(outDir, 'report.html');
  }

  if (options.riskReportPath) {
    result.riskReportPath = writeMarkdownOutput(options.riskReportPath, toMonitorRiskReport(result));
  }

  return result;
}

export interface LiveMonitorScanOptions {
  principal?: string;
  connection: MonitorConnection;
  orgScope: string;
  dataSpace?: string;
  outputDir?: string;
  stateDir?: string;
  resume?: boolean;
  since?: string;
  until?: string;
  agent?: string;
  sources?: MonitorSourceKind[];
  maxSessions?: number;
  maxEventBytes?: number;
  maxRequests?: number;
  deadlineMs?: number;
  projectConfig?: AgentsecConfig;
  policyOverrides?: MonitorPolicyOverrides;
  hmacKeyOverride?: string;
  riskReportPath?: string;
  writeHtml?: boolean;
  pluginVersion?: string;
  now?: () => Date;
}

export async function runLiveMonitorScan(
  options: LiveMonitorScanOptions
): Promise<MonitorScanResult> {
  const now = options.now ? options.now() : new Date();
  const policy = resolveMonitorPolicy(options.projectConfig, options.policyOverrides);
  const policyDigest = computePolicyDigest(policy);
  const pseudonymizer = createPseudonymizer({ envKey: options.hmacKeyOverride });
  const requestedSources: MonitorSourceKind[] =
    options.sources && options.sources.length > 0 ? options.sources : ['traces', 'events'];

  // Fix 12: Reject empty or unsupported live sources BEFORE any read
  if (requestedSources.length === 0) {
    throw usageError('At least one monitor source (traces, events) must be specified.', 'InvalidMonitorSource');
  }
  for (const s of requestedSources) {
    if (s !== 'traces' && s !== 'events') {
      throw usageError(
        `Source '${s}' is not supported for bulk live scans. Supported live sources: traces, events.`,
        'UnsupportedLiveSource'
      );
    }
  }
  const allowedSources = new Set<MonitorSourceKind>(requestedSources);

  // Fix 02: Validate flag combinations & persistent HMAC key BEFORE opening state or reading org
  if (options.resume && !options.stateDir) {
    throw usageError('Cannot --resume without --state-dir.', 'InvalidMonitorState');
  }
  if (options.resume && options.since) {
    throw usageError(
      'Cannot combine --resume with an explicit --since window. Use --resume alone or start a fresh scan in a new --state-dir.',
      'ConflictingMonitorFlags'
    );
  }
  if (options.stateDir && pseudonymizer.ephemeral) {
    throw usageError(
      'Stateful monitor scans (--state-dir / --resume) require a persistent HMAC key in AGENTSEC_MONITOR_HMAC_KEY so pseudonyms stay consistent across runs.',
      'InvalidMonitorState'
    );
  }
  if (!options.resume && !options.since) {
    throw usageError(
      'Live monitor scans require an explicit initial time window (--since <24h|ISO-UTC>) or --resume --state-dir.',
      'InvalidTimeWindow'
    );
  }

  // Fix 01: Resolve ONE exclusive `until` timestamp at run start (defaulting to injected clock)
  const resolvedUntil = options.until ? new Date(options.until).toISOString() : now.toISOString();
  if (Number.isNaN(Date.parse(resolvedUntil))) {
    throw usageError(`Invalid --until timestamp '${options.until}'.`, 'InvalidTimeWindow');
  }
  if (options.since) {
    const sMs = Date.parse(options.since);
    if (Number.isNaN(sMs) || sMs >= Date.parse(resolvedUntil)) {
      throw usageError(
        `Invalid monitor time window: --since (${options.since}) must be strictly earlier than --until (${resolvedUntil}).`,
        'InvalidTimeWindow'
      );
    }
  }

  // Compute scoped pseudonymous org identity for state fingerprinting
  const initialDataSpace = options.dataSpace ?? 'default';
  const pseudonymousOrgScope = pseudonymizer.pseudonymize('org', initialDataSpace, 'org', options.orgScope);
  const stateScope = {
    orgScope: pseudonymousOrgScope,
    principalRef: options.principal
      ? pseudonymizer.pseudonymize(pseudonymousOrgScope, initialDataSpace, 'principal', options.principal)
      : undefined,
    dataSpace: initialDataSpace,
    sources: requestedSources,
    agent: options.agent,
    policyDigest,
    pseudonymKeyId: pseudonymizer.keyId,
  };

  let releaseLock: (() => void) | undefined;
  if (options.stateDir) {
    releaseLock = acquireStateLock(options.stateDir);
  }

  try {
    // Fix 02 & 10: Independent per-source start times & overlap sized to longest rule lookback (>= 60m)
    const overlapMs = Math.max(policy.apiWindowMinutes, policy.loginWindowMinutes, 60) * 60_000;
    let initialStart = options.since ?? resolvedUntil;
    let priorSources: Partial<Record<MonitorSourceKind, SourceCursorState>> = {};
    let priorRevisions: Record<string, IncidentRevisionEntry> = {};
    const sinceBySource: Partial<Record<MonitorSourceKind, string>> = {};
    const lateDataGaps: string[] = [];

    if (options.stateDir) {
      const saved = loadMonitorState(options.stateDir, stateScope, Boolean(options.resume));
      if (saved) {
        initialStart = saved.initialStart;
        priorSources = saved.sources;
        priorRevisions = { ...saved.incidentRevisions };
        for (const src of requestedSources) {
          const { start, gap } = resolveResumeStart(src, saved.sources[src], saved.initialStart, overlapMs);
          sinceBySource[src] = start;
          if (gap) lateDataGaps.push(gap);
        }
      } else {
        for (const src of requestedSources) {
          sinceBySource[src] = options.since!;
        }
      }
    } else {
      for (const src of requestedSources) {
        sinceBySource[src] = options.since!;
      }
    }

    // Validate every per-source window is strictly < resolvedUntil
    for (const src of requestedSources) {
      const s = sinceBySource[src];
      if (s && Date.parse(s) >= Date.parse(resolvedUntil)) {
        sinceBySource[src] = new Date(Date.parse(resolvedUntil) - 60_000).toISOString();
      }
    }

    const live = await readLiveTelemetry(options.connection, pseudonymizer, {
      rawOrgIdentity: options.orgScope,
      dataSpace: options.dataSpace,
      sinceBySource,
      until: resolvedUntil,
      agent: options.agent,
      sources: allowedSources,
      maxSessions: options.maxSessions,
      maxEventBytes: options.maxEventBytes,
      maxRequests: options.maxRequests,
      deadlineMs: options.deadlineMs,
    });

    // Data newer than this may still be unpublished, so it is neither complete nor safe for a cursor to pass.
    const settledMs = (src: MonitorSourceKind): number =>
      now.getTime() -
      (src === 'traces' ? TRACE_LAG_MS : live.eventsHourlyOnly ? HOURLY_EVENT_LAG_MS : DAILY_EVENT_LAG_MS);
    for (const src of requestedSources) {
      if (Date.parse(resolvedUntil) <= settledMs(src)) continue;
      const from = new Date(Math.max(settledMs(src), Date.parse(sinceBySource[src]!))).toISOString();
      lateDataGaps.push(
        `${SOURCE_LABEL[src] ?? src} from ${from} onward may not be fully published yet; ${
          options.stateDir ? 'the next --resume re-reads them' : 'scan this period again later to confirm it'
        }`
      );
    }

    // Use earliest active source start for timeline filtering, and strict exclusive resolvedUntil!
    const earliestSince = requestedSources
      .map((s) => sinceBySource[s])
      .filter((v): v is string => Boolean(v))
      .sort()[0];

    const reconstructed = reconstructTimelines(
      live.observations,
      live.turnInteractionsBySession,
      {
        since: earliestSince,
        until: resolvedUntil,
        agent: options.agent,
        ignoreChannels: policy.ignoreChannels,
        keepSessionHistory: Boolean(options.resume),
      }
    );

    const evalOut = evaluateMonitorRules(
      reconstructed.timelines,
      reconstructed.orgApiEvents,
      policy,
      reconstructed.orgLoginEvents
    );

    // Scrub transient raw text/payloads immediately after rule evaluation
    for (const obs of live.observations) {
      if (obs.kind === 'message') delete obs._transientText;
      if (obs.kind === 'action_invocation') {
        delete obs._transientInput;
        delete obs._transientOutput;
      }
    }

    const windowGaps = allowedSources.has('events')
      ? recordShortEventWindowGaps(evalOut.ruleCoverage, policy, sinceBySource.events, resolvedUntil)
      : [];
    recordUnreadEventFiles(evalOut.ruleCoverage, live.sourceCoverage);
    const coverage = buildSharedCoverage({
      requestedWindow: { start: earliestSince, end: resolvedUntil },
      reconstructed,
      capabilities: live.capabilities,
      sourceCoverage: live.sourceCoverage,
      ruleCoverage: evalOut.ruleCoverage,
      baseIncompleteReasons: [...live.incompleteReasons, ...windowGaps, ...lateDataGaps],
      selectedSessionRefs: live.selectedSessionRefs,
    });

    // Fix 10: Suppress repeat alerts for unchanged overlap incidents when resuming
    const nextRevisions: Record<string, IncidentRevisionEntry> = { ...priorRevisions };
    let hasNewOrUpdatedAlert = false;
    for (const inc of evalOut.incidents) {
      const hash = computeIncidentEvidenceHash(inc);
      const prev = priorRevisions[inc.id];
      const qualifies = SEVERITY_RANK[inc.severity] >= SEVERITY_RANK[policy.alertOnSeverity];
      if (!prev || prev.evidenceHash !== hash) {
        if (qualifies) hasNewOrUpdatedAlert = true;
        nextRevisions[inc.id] = {
          revision: (prev?.revision ?? 0) + 1,
          evidenceHash: hash,
          lastAlertedAt: now.toISOString(),
        };
      }
    }
    const alertThresholdReached = options.stateDir
      ? hasNewOrUpdatedAlert
      : evalOut.incidents.some(
          (inc) => SEVERITY_RANK[inc.severity] >= SEVERITY_RANK[policy.alertOnSeverity]
        );

    const manifest: MonitorRunManifest = {
      schemaVersion: MONITOR_SCHEMA_VERSION,
      pluginVersion: options.pluginVersion ?? getDefaultPluginVersion(),
      createdAt: now.toISOString(),
      mode: 'live_historical',
      orgScope: live.orgScope,
      dataSpace: live.dataSpace,
      pseudonymKeyId: pseudonymizer.keyId,
      policyDigest,
      window: { start: earliestSince, end: resolvedUntil },
      activeRules: evalOut.activeRules,
      complete: coverage.complete,
      alertThresholdReached,
      artifactChecksums: {},
    };

    const result: MonitorScanResult = {
      manifest,
      coverage,
      incidents: evalOut.incidents,
      evidence: evalOut.evidence,
    };

    // Fix 11: Stateful scans ALWAYS publish durable artifacts atomically BEFORE committing state!
    const effectiveOutputDir =
      options.outputDir ??
      (options.stateDir
        ? path.join(
            path.resolve(options.stateDir),
            'runs',
            `run-${now.toISOString().replace(/[:.]/g, '-')}`
          )
        : undefined);

    if (effectiveOutputDir) {
      const outDir = path.resolve(effectiveOutputDir);
      const files = buildRunArtifactFiles(result, Boolean(options.writeHtml));
      publishRunArtifactsAtomically(outDir, files);
      result.outputDir = outDir;
      if (options.writeHtml) result.htmlReportPath = path.join(outDir, 'report.html');
    }

    if (options.riskReportPath) {
      result.riskReportPath = writeMarkdownOutput(options.riskReportPath, toMonitorRiskReport(result));
    }

    // Fix 01 & 02: Advance per-source cursors monotonically ONLY up to `resolvedUntil`, never into the
    // period whose telemetry may still be unpublished,
    // and ONLY for sources with clean (error-free, non-truncated, malformed-free) coverage.
    if (options.stateDir) {
      const nextSources: Partial<Record<MonitorSourceKind, SourceCursorState>> = { ...priorSources };
      const covBySource = new Map(live.sourceCoverage.map((c) => [c.source, c]));
      for (const src of requestedSources) {
        // A cursor from an earlier version is not trusted; this scan already restarted behind it.
        const saved = priorSources[src];
        const prev: SourceCursorState = saved?.lateDataSafe ? saved : {};
        const cov = covBySource.get(src);
        if (cov && isSourceCleanForCursor(cov)) {
          const prevThrough = prev.completedThrough;
          const coveredMs = Math.max(
            Date.parse(sinceBySource[src]!),
            Math.min(Date.parse(resolvedUntil), settledMs(src))
          );
          nextSources[src] = {
            completedThrough:
              prevThrough && Date.parse(prevThrough) > coveredMs
                ? prevThrough
                : new Date(coveredMs).toISOString(),
            lastCollectedAt: now.toISOString(),
            lateDataSafe: true,
          };
        } else {
          // Preserve original pendingStart so failed/truncated source is retried on next resume!
          nextSources[src] = {
            ...(prev.completedThrough ? { completedThrough: prev.completedThrough } : {}),
            pendingStart: prev.pendingStart ?? sinceBySource[src] ?? initialStart,
            ...(prev.lastCollectedAt ? { lastCollectedAt: prev.lastCollectedAt } : {}),
            lateDataSafe: true,
          };
        }
      }
      saveMonitorState(
        options.stateDir,
        { ...stateScope, orgScope: live.orgScope, dataSpace: live.dataSpace },
        initialStart,
        nextSources,
        nextRevisions,
        now
      );
    }

    return result;
  } finally {
    releaseLock?.();
  }
}

export async function runSingleSessionMonitor(options: {
  connection: MonitorConnection;
  orgScope: string;
  sessionId: string;
  dataSpace?: string;
  since?: string;
  until?: string;
  projectConfig?: AgentsecConfig;
  policyOverrides?: MonitorPolicyOverrides;
  hmacKeyOverride?: string;
  riskReportPath?: string;
  pluginVersion?: string;
  now?: () => Date;
}): Promise<MonitorScanResult> {
  const now = options.now ? options.now() : new Date();
  const policy = resolveMonitorPolicy(options.projectConfig, options.policyOverrides);
  const pseudonymizer = createPseudonymizer({ envKey: options.hmacKeyOverride });
  const live = await readLiveSingleSession(options.connection, pseudonymizer, {
    rawOrgIdentity: options.orgScope,
    dataSpace: options.dataSpace,
    sessionId: options.sessionId,
    since: options.since,
    until: options.until,
  });

  const reconstructed = reconstructTimelines(live.observations, live.turnInteractionsBySession);
  const evalOut = evaluateMonitorRules(reconstructed.timelines, [], policy);

  for (const obs of live.observations) {
    if (obs.kind === 'message') delete obs._transientText;
    if (obs.kind === 'action_invocation') {
      delete obs._transientInput;
      delete obs._transientOutput;
    }
  }

  // Fix 04: Use shared coverage evaluator (catches header-only sessions, truncation, child errors, missing turns!)
  const coverage = buildSharedCoverage({
    reconstructed,
    capabilities: live.capabilities,
    sourceCoverage: live.sourceCoverage,
    ruleCoverage: evalOut.ruleCoverage,
    baseIncompleteReasons: live.incompleteReasons,
    selectedSessionRefs: live.selectedSessionRefs,
  });

  const alertThresholdReached = evalOut.incidents.some(
    (inc) => SEVERITY_RANK[inc.severity] >= SEVERITY_RANK[policy.alertOnSeverity]
  );

  const manifest: MonitorRunManifest = {
    schemaVersion: MONITOR_SCHEMA_VERSION,
    pluginVersion: options.pluginVersion ?? getDefaultPluginVersion(),
    createdAt: now.toISOString(),
    mode: 'single_session',
    orgScope: live.orgScope,
    dataSpace: live.dataSpace,
    pseudonymKeyId: pseudonymizer.keyId,
    policyDigest: computePolicyDigest(policy),
    activeRules: evalOut.activeRules,
    complete: coverage.complete,
    alertThresholdReached,
    artifactChecksums: {},
  };

  const result: MonitorScanResult = {
    manifest,
    coverage,
    incidents: evalOut.incidents,
    evidence: evalOut.evidence,
  };

  if (options.riskReportPath) {
    result.riskReportPath = writeMarkdownOutput(options.riskReportPath, toMonitorRiskReport(result));
  }
  return result;
}

export function loadSavedMonitorRun(runDir: string): MonitorScanResult {
  const resolved = path.resolve(runDir);
  const manifestPath = path.join(resolved, 'manifest.json');
  const coveragePath = path.join(resolved, 'coverage.json');
  const incidentsPath = path.join(resolved, 'incidents.ndjson');
  const evidencePath = path.join(resolved, 'evidence.ndjson');

  for (const p of [manifestPath, coveragePath, incidentsPath, evidencePath]) {
    if (!fs.existsSync(p)) {
      throw usageError(
        `Missing required monitor run artifact '${path.basename(p)}' in ${resolved}`,
        'InvalidMonitorRunDir'
      );
    }
    if (fs.lstatSync(p).isSymbolicLink()) {
      throw usageError(`Refusing to read symlinked monitor artifact: ${p}`, 'UnsafeInputPath');
    }
  }

  const invalid = (): never => {
    throw usageError('Invalid or inconsistent monitor artifacts. Regenerate the original run.', 'InvalidMonitorRunDir');
  };
  const parse = <T>(raw: string): T => {
    try {
      return JSON.parse(raw) as T;
    } catch {
      return invalid(); // JSON.parse errors may quote private input.
    }
  };
  const text = (value: unknown): boolean => typeof value === 'string' && !!value.trim();
  const optionalText = (value: unknown): boolean => value === undefined || text(value);
  const manifest = parse<MonitorRunManifest>(fs.readFileSync(manifestPath, 'utf8'));
  if (manifest?.schemaVersion !== MONITOR_SCHEMA_VERSION ||
      ![manifest.orgScope, manifest.dataSpace, manifest.pseudonymKeyId, manifest.createdAt].every(text) ||
      !['live_historical', 'offline_export', 'single_session'].includes(manifest.mode) ||
      !manifest.artifactChecksums) invalid();
  const verified = (file: string): string => {
    const bytes = fs.readFileSync(file);
    if (manifest.artifactChecksums[path.basename(file)] !== sha256Hex(bytes)) invalid();
    return bytes.toString('utf8');
  };
  const coverage = parse<MonitorCoverage>(verified(coveragePath));
  if (typeof coverage?.complete !== 'boolean' || coverage.complete !== manifest.complete ||
      !Array.isArray(coverage.rules) || !Array.isArray(coverage.sources)) invalid();
  const parseNdjson = <T>(raw: string): T[] =>
    raw
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean)
      .map((l) => parse<T>(l));

  const incidents = parseNdjson<MonitorDetection>(verified(incidentsPath));
  const evidence = parseNdjson<EvidenceProjection>(verified(evidencePath));
  const byId = new Map<string, EvidenceProjection>();
  for (const row of evidence) {
    if (!row?.evidenceId || typeof row.evidenceId !== 'string' || byId.has(row.evidenceId) ||
        !text(row.sourceId) || !['events', 'otel', 'traces'].includes(row.sourceKind) ||
        ![row.sessionRef, row.agentName, row.agentVersion, row.actionName, row.actorRef, row.operationRef,
          row.eventTime].every(optionalText) || !row.details || typeof row.details !== 'object' ||
        Array.isArray(row.details)) invalid();
    byId.set(row.evidenceId, row);
  }
  const ids = new Set<string>();
  for (const inc of incidents) {
    if (!inc?.id || typeof inc.id !== 'string' || ids.has(inc.id) || typeof inc.ruleId !== 'string' ||
        ![inc.sessionRef, inc.agentName, inc.agentVersion, inc.actorRef].every(optionalText) ||
        !['critical', 'high', 'medium', 'low', 'info'].includes(inc.severity) ||
        inc.orgScope !== manifest.orgScope || inc.dataSpace !== manifest.dataSpace ||
        !Array.isArray(inc.relatedAuditRules) || !inc.relatedAuditRules.every((r) => typeof r === 'string') ||
        !['org', 'session'].includes(inc.scope) || (inc.scope === 'session' ? !inc.sessionRef : !!inc.sessionRef) ||
        !Array.isArray(inc.evidenceIds) || !inc.evidenceIds.length ||
        new Set(inc.evidenceIds).size !== inc.evidenceIds.length) invalid();
    ids.add(inc.id);
    for (const id of inc.evidenceIds) {
      const ev = byId.get(id);
      if (!ev || ev.sessionRef !== inc.sessionRef || (inc.scope === 'org' && ev.actorRef !== inc.actorRef) ||
          (ev.agentName && inc.agentName && ev.agentName !== inc.agentName)) invalid();
    }
  }

  return {
    manifest,
    coverage,
    incidents,
    evidence,
    outputDir: resolved,
  };
}
