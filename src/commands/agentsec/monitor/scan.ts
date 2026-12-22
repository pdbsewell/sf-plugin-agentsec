import path from 'node:path';
import { Messages } from '@salesforce/core';
import { Flags, SfCommand } from '@salesforce/sf-plugins-core';
import {
  projectDirFlag,
  riskReportFlag,
  usageError,
} from '../../../core/cliFlags.js';
import { emitConfigWarnings, loadProjectConfig } from '../../../core/config.js';
import type { MonitorScanResult, MonitorSourceKind } from '../../../monitor/contracts.js';
import { runLiveMonitorScan, runOfflineMonitorScan } from '../../../monitor/pipeline.js';
import { toMonitorHtmlReport } from '../../../monitor/reports.js';
import {
  asMonitorConnection,
  DEFAULT_MAX_EVENT_BYTES,
  DEFAULT_MAX_SESSIONS,
} from '../../../monitor/sources/liveReader.js';
import type { Severity } from '../../../types.js';

Messages.importMessagesDirectoryFromMetaUrl(import.meta.url);
const messages = Messages.loadMessages('sf-plugin-agentsec', 'agentsec.monitor.scan');

function parseTimeFlag(raw: string | undefined, now: Date): string | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  const rel = /^(\d+)([mhd])$/i.exec(trimmed);
  if (rel) {
    const amount = Number(rel[1]);
    const unit = rel[2].toLowerCase();
    const mult = unit === 'm' ? 60_000 : unit === 'h' ? 3_600_000 : 86_400_000;
    return new Date(now.getTime() - amount * mult).toISOString();
  }
  const d = new Date(trimmed);
  if (Number.isNaN(d.getTime())) {
    throw usageError(
      `Invalid timestamp/duration '${raw}'. Use ISO-8601 UTC (e.g. 2026-12-18T00:00:00Z) or relative duration (e.g. 24h, 7d).`,
      'InvalidTimeWindow'
    );
  }
  return d.toISOString();
}

export default class AgentsecMonitorScan extends SfCommand<MonitorScanResult> {
  public static readonly summary = messages.getMessage('summary');
  public static readonly description = messages.getMessage('description');
  public static readonly examples = messages.getMessages('examples');

  public static readonly flags = {
    input: Flags.string({
      summary: messages.getMessage('flags.input.summary'),
    }),
    'target-org': Flags.optionalOrg(),
    dataspace: Flags.string({
      summary: messages.getMessage('flags.dataspace.summary'),
    }),
    'output-dir': Flags.string({
      summary: messages.getMessage('flags.output-dir.summary'),
    }),
    'state-dir': Flags.string({
      summary: messages.getMessage('flags.state-dir.summary'),
    }),
    resume: Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.resume.summary'),
    }),
    'project-dir': projectDirFlag(messages.getMessage('flags.project-dir.summary')),
    config: Flags.file({
      exists: true,
      summary: messages.getMessage('flags.config.summary'),
    }),
    since: Flags.string({
      summary: messages.getMessage('flags.since.summary'),
    }),
    until: Flags.string({
      summary: messages.getMessage('flags.until.summary'),
    }),
    agent: Flags.string({
      summary: messages.getMessage('flags.agent.summary'),
    }),
    sources: Flags.string({
      summary: messages.getMessage('flags.sources.summary'),
    }),
    'max-sessions': Flags.integer({
      default: DEFAULT_MAX_SESSIONS,
      min: 1,
      summary: messages.getMessage('flags.max-sessions.summary'),
    }),
    'max-event-bytes': Flags.integer({
      default: DEFAULT_MAX_EVENT_BYTES,
      min: 1024,
      summary: messages.getMessage('flags.max-event-bytes.summary'),
    }),
    'alert-on': Flags.option({
      options: ['critical', 'high', 'medium', 'low', 'info'] as const,
      default: 'high',
      summary: messages.getMessage('flags.alert-on.summary'),
    })(),
    'fail-on-incomplete': Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.fail-on-incomplete.summary'),
    }),
    'risk-report': riskReportFlag(messages.getMessage('flags.risk-report.summary')),
    format: Flags.option({
      options: ['table', 'json', 'html'] as const,
      default: 'table',
      summary: messages.getMessage('flags.format.summary'),
    })(),
  };

  public async run(): Promise<MonitorScanResult> {
    const { flags } = await this.parse(AgentsecMonitorScan);
    const explicitOrg = this.argv.some(
      (a) => a === '-o' || a === '--target-org' || a.startsWith('--target-org=')
    );

    // Require EXACTLY ONE of --input (offline) OR explicit -o/--target-org (live).
    // Never silently switch to the default Salesforce org.
    if (flags.input && explicitOrg) {
      throw usageError(
        'Specify either --input (offline export) OR -o / --target-org (live org), not both.',
        'ConflictingMonitorSource'
      );
    }
    if (!flags.input && !explicitOrg) {
      throw usageError(
        'Specify either --input <path> for offline export analysis or an explicit -o / --target-org <org> for live historical scanning.',
        'MissingMonitorSource'
      );
    }

    const projectDir = path.resolve(flags['project-dir']);
    const { config: projectCfg, warnings: configWarnings } = loadProjectConfig(
      projectDir,
      flags.config
    );
    emitConfigWarnings(configWarnings, this.jsonEnabled());

    // Fix 12: Offline defaults to traces,otel,events; live defaults to traces,events; reject empty/unsupported!
    const validSources = new Set<MonitorSourceKind>(['traces', 'otel', 'events']);
    const rawSourcesStr = flags.sources ?? (flags.input ? 'traces,otel,events' : 'traces,events');
    const requestedSources = rawSourcesStr
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean) as MonitorSourceKind[];
    if (requestedSources.length === 0) {
      throw usageError(
        'Specify at least one monitor source (traces, events, or otel for offline exports).',
        'InvalidMonitorSource'
      );
    }
    for (const src of requestedSources) {
      if (!validSources.has(src)) {
        throw usageError(
          `Unknown monitor source '${src}'. Valid sources: traces, otel, events.`,
          'InvalidMonitorSource'
        );
      }
      if (!flags.input && src === 'otel') {
        throw usageError(
          "Source 'otel' is not supported for bulk live scans. Use 'traces,events' for live scans or export OTLP JSON for --input.",
          'UnsupportedLiveSource'
        );
      }
    }

    const now = new Date();
    const sinceIso = parseTimeFlag(flags.since, now);
    const untilIso = parseTimeFlag(flags.until, now);

    let result: MonitorScanResult;
    if (flags.input) {
      if (flags.resume || flags['state-dir']) {
        throw usageError(
          '--resume and --state-dir are only supported for live org scans (-o / --target-org).',
          'ConflictingMonitorFlags'
        );
      }
      result = runOfflineMonitorScan({
        inputPath: flags.input,
        outputDir: flags['output-dir'],
        since: sinceIso,
        until: untilIso,
        agent: flags.agent,
        sources: requestedSources,
        projectConfig: projectCfg,
        policyOverrides: {
          alertOnSeverity: flags['alert-on'] as Severity,
          failOnIncomplete: flags['fail-on-incomplete'],
        },
        riskReportPath: flags['risk-report'],
        writeHtml: Boolean(flags['output-dir']),
      });
    } else {
      const org = flags['target-org'];
      if (!org) {
        throw usageError('Authenticated target org could not be resolved.', 'MissingMonitorSource');
      }
      const username = org.getUsername() ?? 'unknown';
      result = await runLiveMonitorScan({
        connection: asMonitorConnection(org.getConnection()),
        orgScope: username,
        dataSpace: flags.dataspace,
        outputDir: flags['output-dir'],
        stateDir: flags['state-dir'],
        resume: flags.resume,
        since: sinceIso,
        until: untilIso,
        agent: flags.agent,
        sources: requestedSources,
        maxSessions: flags['max-sessions'],
        maxEventBytes: flags['max-event-bytes'],
        projectConfig: projectCfg,
        policyOverrides: {
          alertOnSeverity: flags['alert-on'] as Severity,
          failOnIncomplete: flags['fail-on-incomplete'],
        },
        riskReportPath: flags['risk-report'],
        writeHtml: Boolean(flags['output-dir']),
      });
    }

    if (!this.jsonEnabled()) {
      if (flags.format === 'json') {
        this.log(JSON.stringify(result, null, 2));
      } else if (flags.format === 'html') {
        this.log(toMonitorHtmlReport(result));
      } else {
        this.styledHeader(`Agentforce Reactive Monitor: ${result.manifest.orgScope}`);
        this.log(
          `Mode: ${result.manifest.mode} | Coverage: ${result.coverage.complete ? 'COMPLETE' : 'INCOMPLETE'} | ` +
            `Sessions: ${result.coverage.totalSessions} | ` +
            `Org Events: ${result.coverage.totalOrgEvents} | ` +
            `Incidents: ${result.incidents.length}`
        );
        if (result.coverage.incompleteReasons.length > 0) {
          this.log('Coverage gaps:');
          for (const r of result.coverage.incompleteReasons) {
            this.log(`  - ${r}`);
          }
        }
        if (result.incidents.length === 0) {
          this.log('No reactive incidents detected for evaluated rules.');
        } else {
          this.table({
            data: result.incidents.map((inc) => ({
              Rule: inc.ruleId,
              Severity: inc.severity.toUpperCase(),
              Scope: inc.scope,
              Agent: inc.agentName ?? '-',
              Control: inc.controlResponse,
              Impact: inc.impact,
              Title: inc.title,
            })),
            columns: ['Rule', 'Severity', 'Scope', 'Agent', 'Control', 'Impact', 'Title'],
          });
        }
        if (result.outputDir) {
          this.log(`Monitor artifacts written to: ${result.outputDir}`);
        }
        if (result.riskReportPath) {
          this.log(`Plain-English risk report written to: ${result.riskReportPath}`);
        }
      }
    }

    // Monitor exit code precedence: 2 (errors) > 3 (incomplete) > 1 (alert) > 0 (ok)
    if (flags['fail-on-incomplete'] && !result.coverage.complete) {
      process.exitCode = 3;
    } else if (result.manifest.alertThresholdReached) {
      process.exitCode = 1;
    }

    return result;
  }
}
