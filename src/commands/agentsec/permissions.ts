import { Messages } from '@salesforce/core';
import { Flags, SfCommand } from '@salesforce/sf-plugins-core';
import {
  auditCrossAgentPermissions,
  CrossAgentPermissionReport,
} from '../../auditors/crossAgentPermissions.js';
import { SfOrgClient } from '../../salesforce/orgClient.js';
import { Severity, summarizeFindings } from '../../types.js';

Messages.importMessagesDirectoryFromMetaUrl(import.meta.url);
const messages = Messages.loadMessages('sf-plugin-agentsec', 'agentsec.permissions');

export interface PermissionsAuditResult extends CrossAgentPermissionReport {
  org: string;
  passedGate: boolean;
}

export default class AgentsecPermissions extends SfCommand<PermissionsAuditResult> {
  public static readonly summary = messages.getMessage('summary');
  public static readonly description = messages.getMessage('description');
  public static readonly examples = messages.getMessages('examples');

  public static readonly flags = {
    'target-org': Flags.requiredOrg(),
    'fail-on': Flags.option({
      options: ['critical', 'high', 'medium', 'low', 'info'] as const,
      default: 'critical',
      summary: messages.getMessage('flags.fail-on.summary'),
    })(),
  };

  public async run(): Promise<PermissionsAuditResult> {
    const { flags } = await this.parse(AgentsecPermissions);
    const org = flags['target-org'];
    const username = org.getUsername() ?? 'unknown';
    const failOn = flags['fail-on'] as Severity;

    const showProgress = !this.jsonEnabled() && Boolean(process.stderr.isTTY) && !process.env.CI;
    if (showProgress) {
      this.spinner.start('Cross-Agent & Guest Permissions Audit', `Querying ${username}...`);
    }

    let report: CrossAgentPermissionReport;
    try {
      const client = new SfOrgClient(org.getConnection(), username);
      report = await auditCrossAgentPermissions(client);
    } finally {
      if (showProgress) this.spinner.stop('done');
    }

    const summary = summarizeFindings(report.findings, report.gaps, failOn);

    if (!this.jsonEnabled()) {
      this.styledHeader(`Agentforce Permission Overlap Audit: ${username}`);
      this.log(
        `Principals inspected: ${report.principals.length} ` +
          `(agents=${report.principals.filter((p) => p.kind === 'agent_user').length}, ` +
          `guests=${report.principals.filter((p) => p.kind === 'guest_user').length})`
      );
      if (report.overlaps.length === 0) {
        this.log('No Guest-to-Agent or Cross-Agent write->read object overlaps detected.');
      } else {
        this.table({
          data: report.overlaps.map((o) => ({
            Severity: o.severity.toUpperCase(),
            SObject: o.sobject,
            Writer: `${o.writer} (${o.writerKind})`,
            Reader: o.reader,
          })),
          columns: ['Severity', 'SObject', 'Writer', 'Reader'],
        });
      }
      this.log('');
      this.log(
        `Summary: ${report.overlaps.length} overlap(s) ` +
          `(critical=${summary.bySeverity.critical}, high=${summary.bySeverity.high}) | ` +
          `gaps=${report.gaps.length} | gate=${summary.passedGate ? 'PASS' : 'FAIL'} (fail-on=${failOn})`
      );
    }

    if (!summary.passedGate) {
      process.exitCode = 1;
    }

    return {
      org: username,
      ...report,
      passedGate: summary.passedGate,
    };
  }
}
