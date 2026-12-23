import { createPseudonymizer } from '../../../monitor/privacy.js';
import { Messages } from '@salesforce/core';
import { Flags, SfCommand } from '@salesforce/sf-plugins-core';
import { usageError } from '../../../core/cliFlags.js';
import {
  asMonitorConnection,
  discoverOrgMonitorCapabilities,
  type DiscoveryReport,
} from '../../../monitor/sources/liveReader.js';

Messages.importMessagesDirectoryFromMetaUrl(import.meta.url);
const messages = Messages.loadMessages('sf-plugin-agentsec', 'agentsec.monitor.discover');

export default class AgentsecMonitorDiscover extends SfCommand<DiscoveryReport> {
  public static readonly summary = messages.getMessage('summary');
  public static readonly description = messages.getMessage('description');
  public static readonly examples = messages.getMessages('examples');

  public static readonly flags = {
    'target-org': Flags.requiredOrg(),
    dataspace: Flags.string({
      summary: messages.getMessage('flags.dataspace.summary'),
    }),
  };

  public async run(): Promise<DiscoveryReport> {
    const { flags } = await this.parse(AgentsecMonitorDiscover);
    const explicitOrg = this.argv.some(
      (a) => a === '-o' || a === '--target-org' || a.startsWith('--target-org=')
    );
    if (!explicitOrg) {
      throw usageError(
        'Pass an explicit -o / --target-org for `sf agentsec monitor discover` (never silently defaults to the default org).',
        'ExplicitOrgRequired'
      );
    }

    const org = flags['target-org'];
    const username = org.getUsername() ?? 'unknown';
    const report = await discoverOrgMonitorCapabilities(
      asMonitorConnection(org.getConnection()),
      org.getOrgId(),
      { dataSpace: flags.dataspace, pseudonymizer: createPseudonymizer() }
    );

    if (!this.jsonEnabled()) {
      this.styledHeader(`Agentforce Monitor Telemetry Discovery: ${username}`);
      this.log(
        `API Version: v${report.apiVersion} | Probed Data Space: ${report.activeDataSpace} | All Data Spaces: ${report.dataSpaces.join(', ')} | EventLogFile Tier: ${report.eventLogTier} | Intervals Seen: ${report.eventLogIntervals.join(', ') || 'none'}`
      );
      this.table({
        data: report.capabilities.map((c) => ({
          Source: c.source,
          Status: c.status.toUpperCase(),
          Evidence: c.availableEvidence.join(', ') || '-',
          EventTypes: (c.supportedEventTypes ?? []).slice(0, 6).join(', ') || '-',
          Notes: c.reasonCode ?? '-',
        })),
        columns: ['Source', 'Status', 'Evidence', 'EventTypes', 'Notes'],
      });
      this.log('');
      this.log(`Unlocked rules (${report.unlockedRules.length}): ${report.unlockedRules.join(', ') || 'none'}`);
      if (report.unavailableRules.length > 0) {
        this.log('Unavailable rules:');
        for (const u of report.unavailableRules) {
          this.log(`  - ${u.ruleId}: ${u.reason}`);
        }
      }
      if (report.permissionHints.length > 0) {
        this.log('');
        this.log('Permission & Setup Guidance:');
        for (const hint of report.permissionHints) {
          this.log(`  - ${hint}`);
        }
      }
    }

    return report;
  }
}
