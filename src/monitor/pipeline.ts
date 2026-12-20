/**
 * End-to-end offline monitor scan pipeline and saved-run loader (M1).
 */

import fs from 'node:fs';
import path from 'node:path';
import { assertSafeOutputPath, usageError, writeMarkdownOutput } from '../core/cliFlags.js';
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
} from './contracts.js';
import { computePolicyDigest, MonitorPolicyOverrides, resolveMonitorPolicy } from './policy.js';
import { createPseudonymizer, sha256Hex, writePrivateFile } from './privacy.js';
import { toMonitorHtmlReport, toMonitorRiskReport } from './reports.js';
import { evaluateMonitorRules } from './rules/index.js';
import { readMonitorExports } from './sources/exportReader.js';
import { reconstructTimelines } from './timeline.js';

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

const OWNED_MONITOR_ARTIFACTS = [
  'manifest.json',
  'coverage.json',
  'incidents.ndjson',
  'evidence.ndjson',
  'report.html',
] as const;

export function runOfflineMonitorScan(options: OfflineMonitorScanOptions): MonitorScanResult {
  const now = options.now ? options.now() : new Date();
  const policy = resolveMonitorPolicy(options.projectConfig, options.policyOverrides);
  const pseudonymizer = createPseudonymizer({ envKey: options.hmacKeyOverride });
  const allowedSources =
    options.sources && options.sources.length > 0
      ? new Set<MonitorSourceKind>(options.sources)
      : new Set<MonitorSourceKind>(['traces', 'otel', 'events']);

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

  // 1. Read and normalize exports
  const imported = readMonitorExports(options.inputPath, pseudonymizer, {
    allowedSources,
  });

  // 2. Reconstruct bounded session timelines & separate org-level events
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

  // 3. Evaluate deterministic evidence-gated rules
  const evalOut = evaluateMonitorRules(
    reconstructed.timelines,
    reconstructed.orgApiEvents,
    policy
  );

  // 4. Explicitly drop all transient in-memory raw content immediately after rule evaluation
  for (const obs of imported.observations) {
    if (obs.kind === 'message') delete obs._transientText;
    if (obs.kind === 'action_invocation') {
      delete obs._transientInput;
      delete obs._transientOutput;
    }
  }

  // 5. Build honest coverage summary
  const incompleteReasons = [...imported.incompleteReasons];
  if (reconstructed.truncatedSessions > 0) {
    incompleteReasons.push(
      `${reconstructed.truncatedSessions} session(s) exceeded the per-session event budget and were truncated`
    );
  }
  const missingStepSessions = reconstructed.timelines.filter((t) => t.missingStepTurns > 0).length;
  if (missingStepSessions > 0) {
    incompleteReasons.push(
      `${missingStepSessions} session(s) contained turn interactions with zero recorded execution steps`
    );
  }
  for (const src of imported.sourceCoverage) {
    if (src.malformedRows > 0) {
      incompleteReasons.push(`Source '${src.source}' had ${src.malformedRows} malformed row(s)`);
    }
    if (src.errors.length > 0) {
      incompleteReasons.push(...src.errors);
    }
  }

  const complete = incompleteReasons.length === 0;
  const coverage: MonitorCoverage = {
    ...(options.since || options.until
      ? { requestedWindow: { start: options.since, end: options.until } }
      : {}),
    ...(reconstructed.observedWindow ? { observedWindow: reconstructed.observedWindow } : {}),
    complete,
    incompleteReasons,
    capabilities: imported.capabilities,
    sources: imported.sourceCoverage,
    rules: evalOut.ruleCoverage,
    totalSessions: reconstructed.timelines.length,
    totalOrgEvents: reconstructed.orgApiEvents.length + reconstructed.orgLoginEvents.length,
  };

  const alertThresholdReached = evalOut.incidents.some(
    (inc) => SEVERITY_RANK[inc.severity] >= SEVERITY_RANK[policy.alertOnSeverity]
  );

  const manifest: MonitorRunManifest = {
    schemaVersion: MONITOR_SCHEMA_VERSION,
    pluginVersion: options.pluginVersion ?? '0.1.2',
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
    complete,
    alertThresholdReached,
    artifactChecksums: {},
  };

  const result: MonitorScanResult = {
    manifest,
    coverage,
    incidents: evalOut.incidents,
    evidence: evalOut.evidence,
  };

  // 6. Persist minimized artifacts privately (refusing symlinks & refusing to overwrite an existing run)
  if (options.outputDir) {
    const outDir = path.resolve(options.outputDir);
    if (fs.existsSync(path.join(outDir, 'manifest.json'))) {
      throw usageError(
        `Refusing to overwrite existing monitor run directory '${outDir}'. Choose a new --output-dir.`,
        'ExistingMonitorRun'
      );
    }
    for (const file of OWNED_MONITOR_ARTIFACTS) {
      assertSafeOutputPath(path.join(outDir, file));
    }

    const coverageJson = JSON.stringify(coverage, null, 2);
    const incidentsNdjson =
      evalOut.incidents.map((i) => JSON.stringify(i)).join('\n') +
      (evalOut.incidents.length > 0 ? '\n' : '');
    const evidenceNdjson =
      evalOut.evidence.map((e) => JSON.stringify(e)).join('\n') +
      (evalOut.evidence.length > 0 ? '\n' : '');

    manifest.artifactChecksums = {
      'coverage.json': sha256Hex(coverageJson),
      'incidents.ndjson': sha256Hex(incidentsNdjson),
      'evidence.ndjson': sha256Hex(evidenceNdjson),
    };

    writePrivateFile(path.join(outDir, 'coverage.json'), coverageJson);
    writePrivateFile(path.join(outDir, 'incidents.ndjson'), incidentsNdjson);
    writePrivateFile(path.join(outDir, 'evidence.ndjson'), evidenceNdjson);

    if (options.writeHtml) {
      const html = toMonitorHtmlReport(result);
      manifest.artifactChecksums['report.html'] = sha256Hex(html);
      const htmlPath = path.join(outDir, 'report.html');
      writePrivateFile(htmlPath, html);
      result.htmlReportPath = htmlPath;
    }

    writePrivateFile(path.join(outDir, 'manifest.json'), JSON.stringify(manifest, null, 2));
    result.outputDir = outDir;
  }

  if (options.riskReportPath) {
    result.riskReportPath = writeMarkdownOutput(options.riskReportPath, toMonitorRiskReport(result));
  }

  return result;
}

/**
 * Loads a previously saved monitor run directory (`manifest.json`, `coverage.json`,
 * `incidents.ndjson`, `evidence.ndjson`) so reports can be re-rendered completely offline.
 */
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

  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as MonitorRunManifest;
  const coverage = JSON.parse(fs.readFileSync(coveragePath, 'utf8')) as MonitorCoverage;
  const parseNdjson = <T>(raw: string): T[] =>
    raw
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean)
      .map((l) => JSON.parse(l) as T);

  const incidents = parseNdjson<MonitorDetection>(fs.readFileSync(incidentsPath, 'utf8'));
  const evidence = parseNdjson<EvidenceProjection>(fs.readFileSync(evidencePath, 'utf8'));

  return {
    manifest,
    coverage,
    incidents,
    evidence,
    outputDir: resolved,
  };
}
