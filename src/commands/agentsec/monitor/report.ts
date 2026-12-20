import path from 'node:path';
import { Messages } from '@salesforce/core';
import { Flags, SfCommand } from '@salesforce/sf-plugins-core';
import { assertSafeOutputPath, riskReportFlag, writeMarkdownOutput } from '../../../core/cliFlags.js';
import type { MonitorScanResult } from '../../../monitor/contracts.js';
import { loadSavedMonitorRun } from '../../../monitor/pipeline.js';
import { writePrivateFile } from '../../../monitor/privacy.js';
import { toMonitorHtmlReport, toMonitorRiskReport } from '../../../monitor/reports.js';

Messages.importMessagesDirectoryFromMetaUrl(import.meta.url);
const messages = Messages.loadMessages('sf-plugin-agentsec', 'agentsec.monitor.report');

export default class AgentsecMonitorReport extends SfCommand<MonitorScanResult> {
  public static readonly summary = messages.getMessage('summary');
  public static readonly description = messages.getMessage('description');
  public static readonly examples = messages.getMessages('examples');

  public static readonly flags = {
    'run-dir': Flags.directory({
      exists: true,
      required: true,
      summary: messages.getMessage('flags.run-dir.summary'),
    }),
    format: Flags.option({
      options: ['table', 'json', 'html'] as const,
      default: 'table',
      summary: messages.getMessage('flags.format.summary'),
    })(),
    output: Flags.string({
      char: 'f',
      summary: messages.getMessage('flags.output.summary'),
    }),
    'risk-report': riskReportFlag(messages.getMessage('flags.risk-report.summary')),
  };

  public async run(): Promise<MonitorScanResult> {
    const { flags } = await this.parse(AgentsecMonitorReport);
    const result = loadSavedMonitorRun(flags['run-dir']);

    if (flags['risk-report']) {
      result.riskReportPath = writeMarkdownOutput(flags['risk-report'], toMonitorRiskReport(result));
    }

    if (flags.format === 'html') {
      const html = toMonitorHtmlReport(result);
      if (flags.output) {
        const outPath = path.resolve(flags.output);
        assertSafeOutputPath(outPath);
        writePrivateFile(outPath, html);
        result.htmlReportPath = outPath;
        if (!this.jsonEnabled()) {
          this.log(`HTML monitor report written to: ${outPath}`);
        }
      } else if (!this.jsonEnabled()) {
        this.log(html);
      }
      return result;
    }

    if (!this.jsonEnabled()) {
      if (flags.format === 'json') {
        this.log(JSON.stringify(result, null, 2));
      } else {
        this.styledHeader(`Saved Monitor Report: ${result.manifest.orgScope}`);
        this.log(
          `Coverage: ${result.coverage.complete ? 'COMPLETE' : 'INCOMPLETE'} | ` +
            `Sessions: ${result.coverage.totalSessions} | ` +
            `Org Events: ${result.coverage.totalOrgEvents} | ` +
            `Incidents: ${result.incidents.length}`
        );
        if (result.incidents.length > 0) {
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
        if (result.riskReportPath) {
          this.log(`Plain-English risk report written to: ${result.riskReportPath}`);
        }
      }
    }

    return result;
  }
}
