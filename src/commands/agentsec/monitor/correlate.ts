import path from 'node:path';
import { Messages } from '@salesforce/core';
import { Flags, SfCommand } from '@salesforce/sf-plugins-core';
import { assertSafeOutputPath, usageError } from '../../../core/cliFlags.js';
import {
  correlateMonitorRun,
  type CorrelationReport,
  loadAuditResultFromDirOrFile,
  loadDeploymentManifest,
  loadStaticWaivers,
} from '../../../monitor/correlation/correlate.js';
import { loadSavedMonitorRun } from '../../../monitor/pipeline.js';

Messages.importMessagesDirectoryFromMetaUrl(import.meta.url);
const messages = Messages.loadMessages('sf-plugin-agentsec', 'agentsec.monitor.correlate');

export default class AgentsecMonitorCorrelate extends SfCommand<CorrelationReport> {
  public static readonly summary = messages.getMessage('summary');
  public static readonly description = messages.getMessage('description');
  public static readonly examples = messages.getMessages('examples');

  public static readonly flags = {
    'run-dir': Flags.directory({
      exists: true,
      required: true,
      summary: messages.getMessage('flags.run-dir.summary'),
    }),
    'audit-dir': Flags.string({
      required: true,
      summary: messages.getMessage('flags.audit-dir.summary'),
    }),
    deployment: Flags.file({
      exists: true,
      required: true,
      summary: messages.getMessage('flags.deployment.summary'),
    }),
    waivers: Flags.file({
      exists: true,
      summary: messages.getMessage('flags.waivers.summary'),
    }),
    output: Flags.string({
      char: 'f',
      summary: messages.getMessage('flags.output.summary'),
    }),
  };

  public async run(): Promise<CorrelationReport> {
    const { flags } = await this.parse(AgentsecMonitorCorrelate);

    const outPath = flags.output
      ? path.resolve(flags.output)
      : path.join(path.resolve(flags['run-dir']), 'correlation.json');
    assertSafeOutputPath(outPath);

    let monitorRun;
    let auditResult;
    let deploymentManifest;
    let staticWaivers;
    try {
      monitorRun = loadSavedMonitorRun(flags['run-dir']);
      auditResult = loadAuditResultFromDirOrFile(flags['audit-dir']);
      deploymentManifest = loadDeploymentManifest(flags.deployment);
      staticWaivers = loadStaticWaivers(flags.waivers);
    } catch (err) {
      throw usageError((err as Error).message, 'CorrelationInputError');
    }

    const report = correlateMonitorRun({
      monitorRun,
      auditResult,
      deploymentManifest,
      staticWaivers,
      runDir: path.resolve(flags['run-dir']),
      outputPath: outPath,
    });

    if (!this.jsonEnabled()) {
      this.styledHeader(`Monitor Audit Correlation: ${report.orgScope}`);
      this.log(
        `Incidents: ${report.summary.totalIncidents} | ` +
          `verified_version=${report.summary.verifiedVersion} | ` +
          `candidate=${report.summary.candidate} | ` +
          `unavailable=${report.summary.unavailable}`
      );
      if (report.correlations.length > 0) {
        this.table({
          data: report.correlations.map((c) => ({
            Incident: c.incidentId,
            Rule: c.ruleId,
            Agent: c.agentName ?? '-',
            Status: c.status,
            Matches: String(c.matchedFindings.length),
            StaticWaiver: c.hasStaticWaiverContext ? 'yes (not inherited)' : 'no',
            Reasons: c.reasons.join(', '),
          })),
          columns: ['Incident', 'Rule', 'Agent', 'Status', 'Matches', 'StaticWaiver', 'Reasons'],
        });
      }
      this.log(`Correlation enrichment written to: ${outPath}`);
    }

    return report;
  }
}
