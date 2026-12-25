import { Messages } from '@salesforce/core';
import { Flags, SfCommand } from '@salesforce/sf-plugins-core';
import {
  auditCrossAgentPermissions,
  CrossAgentPermissionReport,
} from '../../auditors/crossAgentPermissions.js';
import {
  remediationPromptFlag,
  riskReportFlag,
  writeMarkdownOutput,
} from '../../core/cliFlags.js';
import {
  formatSafeOrgFlag,
  isSafeOrgIdentifier,
  toAuditRemediationPrompt,
} from '../../formatters/remediationPrompt.js';
import { toPlainEnglishRiskReport } from '../../formatters/riskExplanation.js';
import { SfOrgClient } from '../../salesforce/orgClient.js';
import { AuditResult, Severity, summarizeFindings } from '../../types.js';

Messages.importMessagesDirectoryFromMetaUrl(import.meta.url);
const messages = Messages.loadMessages('sf-plugin-agentsec', 'agentsec.permissions');

export interface PermissionsAuditResult extends CrossAgentPermissionReport {
  org: string;
  passedGate: boolean;
  riskReportPath?: string;
  remediationPromptPath?: string;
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
    'risk-report': riskReportFlag(messages.getMessage('flags.risk-report.summary')),
    'remediation-prompt': remediationPromptFlag(
      messages.getMessage('flags.remediation-prompt.summary')
    ),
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

    const summary = summarizeFindings(report.findings, report.gaps, failOn, {
      inspectedAnything: report.inspectedAnything,
    });
    const auditView: AuditResult = {
      target: `permissions (${username})`,
      targets: [username],
      org: username,
      orgSource: 'flag',
      timestamp: new Date().toISOString(),
      checksRun: ['org'],
      findings: report.findings,
      gaps: report.gaps,
      dynPayloads: [],
      summary,
    };

    const riskReportPath = flags['risk-report']
      ? writeMarkdownOutput(flags['risk-report'], toPlainEnglishRiskReport(auditView))
      : undefined;
    const remediationPromptPath = flags['remediation-prompt']
      ? writeMarkdownOutput(
          flags['remediation-prompt'],
          toAuditRemediationPrompt(auditView, {
            ...(isSafeOrgIdentifier(username)
              ? { verifyCommand: `sf agentsec permissions${formatSafeOrgFlag(username)} --fail-on ${failOn}` }
              : {}),
          })
        )
      : undefined;

    if (!this.jsonEnabled()) {
      this.styledHeader(`Agentforce Permission Overlap Audit: ${username}`);
      this.log(
        `Principals inspected: ${report.principals.length} ` +
          `(agents=${report.principals.filter((p) => p.kind === 'agent_user').length}, ` +
          `guests=${report.principals.filter((p) => p.kind === 'guest_user').length})`
      );
      if (report.overlaps.length === 0) {
        this.log(
          report.inspectedAnything
            ? 'No Guest-to-Agent or Cross-Agent write->read object overlaps detected.'
            : 'No overlaps found, but this audit is incomplete: agent users could not be fully checked.'
        );
      } else {
        this.table({
          data: report.findings.map((f) => ({
            Severity: f.severity.toUpperCase(),
            SObject: String(f.metadata?.sobject ?? ''),
            Writers: (f.metadata?.writers as string[]).join(', '),
            'Agent readers': (f.metadata?.readers as string[]).join(', '),
          })),
          columns: ['Severity', 'SObject', 'Writers', 'Agent readers'],
        });
      }
      this.log('');
      this.log(
        `Summary: ${report.findings.length} finding(s) covering ${report.overlaps.length} writer/reader pair(s) ` +
          `(critical=${summary.bySeverity.critical}, high=${summary.bySeverity.high}) | ` +
          `gaps=${report.gaps.length} | gate=${summary.status} (fail-on=${failOn})`
      );
      if (report.gaps.length > 0) {
        this.log('Audit gaps:');
        for (const g of report.gaps) {
          this.log(`  - ${g.reason}${g.detail ? `: ${g.detail}` : ''}`);
        }
      }
      if (riskReportPath) {
        this.log(`Plain-English risk report written to: ${riskReportPath}`);
      }
      if (remediationPromptPath) {
        this.log(`Coding-agent remediation prompt written to: ${remediationPromptPath}`);
      }
    }

    if (!summary.passedGate) {
      process.exitCode = 1;
    }

    return {
      org: username,
      ...report,
      passedGate: summary.passedGate,
      ...(riskReportPath ? { riskReportPath } : {}),
      ...(remediationPromptPath ? { remediationPromptPath } : {}),
    };
  }
}
