import path from 'node:path';
import { Messages } from '@salesforce/core';
import { Flags, SfCommand } from '@salesforce/sf-plugins-core';
import {
  projectDirFlag,
  riskReportFlag,
  usageError,
} from '../../../core/cliFlags.js';
import { emitConfigWarnings, loadProjectConfig } from '../../../core/config.js';
import type { MonitorScanResult } from '../../../monitor/contracts.js';
import { runSingleSessionMonitor } from '../../../monitor/pipeline.js';
import { toMonitorHtmlReport } from '../../../monitor/reports.js';
import { asMonitorConnection } from '../../../monitor/sources/liveReader.js';

Messages.importMessagesDirectoryFromMetaUrl(import.meta.url);
const messages = Messages.loadMessages('sf-plugin-agentsec', 'agentsec.monitor.session');

export default class AgentsecMonitorSession extends SfCommand<MonitorScanResult> {
  public static readonly summary = messages.getMessage('summary');
  public static readonly description = messages.getMessage('description');
  public static readonly examples = messages.getMessages('examples');

  public static readonly flags = {
    'target-org': Flags.requiredOrg(),
    'session-id': Flags.string({
      required: true,
      summary: messages.getMessage('flags.session-id.summary'),
    }),
    dataspace: Flags.string({
      summary: messages.getMessage('flags.dataspace.summary'),
    }),
    since: Flags.string({
      summary: messages.getMessage('flags.since.summary'),
    }),
    until: Flags.string({
      summary: messages.getMessage('flags.until.summary'),
    }),
    'project-dir': projectDirFlag(messages.getMessage('flags.project-dir.summary')),
    config: Flags.file({
      exists: true,
      summary: messages.getMessage('flags.config.summary'),
    }),
    'risk-report': riskReportFlag(messages.getMessage('flags.risk-report.summary')),
    format: Flags.option({
      options: ['table', 'json', 'html'] as const,
      default: 'table',
      summary: messages.getMessage('flags.format.summary'),
    })(),
  };

  public async run(): Promise<MonitorScanResult> {
    const { flags } = await this.parse(AgentsecMonitorSession);
    const explicitOrg = this.argv.some(
      (a) => a === '-o' || a === '--target-org' || a.startsWith('--target-org=')
    );
    if (!explicitOrg) {
      throw usageError(
        'Pass an explicit -o / --target-org for `sf agentsec monitor session` (never silently defaults to the default org).',
        'ExplicitOrgRequired'
      );
    }

    const projectDir = path.resolve(flags['project-dir']);
    const { config: projectCfg, warnings } = loadProjectConfig(projectDir, flags.config);
    emitConfigWarnings(warnings, this.jsonEnabled());

    const org = flags['target-org'];
    const username = org.getUsername() ?? 'unknown';

    const result = await runSingleSessionMonitor({
      connection: asMonitorConnection(org.getConnection()),
      orgScope: org.getOrgId(),
      sessionId: flags['session-id'],
      dataSpace: flags.dataspace,
      since: flags.since,
      until: flags.until,
      projectConfig: projectCfg,
      riskReportPath: flags['risk-report'],
    });

    if (!this.jsonEnabled()) {
      if (flags.format === 'json') {
        this.log(JSON.stringify(result, null, 2));
      } else if (flags.format === 'html') {
        this.log(toMonitorHtmlReport(result));
      } else {
        this.styledHeader(`Agentforce Session Drill-Down: ${username}`);
        this.log(
          `Coverage: ${result.coverage.complete ? 'COMPLETE' : 'INCOMPLETE'} | ` +
            `Sessions Found: ${result.coverage.totalSessions} | Incidents: ${result.incidents.length}`
        );
        if (result.coverage.incompleteReasons.length > 0) {
          for (const r of result.coverage.incompleteReasons) this.log(`  - ${r}`);
        }
        if (result.incidents.length > 0) {
          this.table({
            data: result.incidents.map((inc) => ({
              Rule: inc.ruleId,
              Severity: inc.severity.toUpperCase(),
              Agent: inc.agentName ?? '-',
              Control: inc.controlResponse,
              Impact: inc.impact,
              Title: inc.title,
            })),
            columns: ['Rule', 'Severity', 'Agent', 'Control', 'Impact', 'Title'],
          });
        } else if (!result.coverage.complete) {
          this.log(
            'Session investigation is INCOMPLETE (see coverage gaps above); cannot conclude the session is clean.'
          );
        } else {
          this.log('No reactive incidents detected in this session.');
        }
        if (result.riskReportPath) {
          this.log(`Plain-English risk report written to: ${result.riskReportPath}`);
        }
      }
    }

    if (!result.coverage.complete) {
      process.exitCode = 3;
    } else if (result.manifest.alertThresholdReached) {
      process.exitCode = 1;
    }

    return result;
  }
}
