import path from 'node:path';
import { Flags, SfCommand } from '@salesforce/sf-plugins-core';
import { usageError } from '../../../core/cliFlags.js';
import { bindDeployment } from '../../../monitor/correlation/binding.js';
import { loadAuditResultFromDirOrFile, loadDeploymentManifest, type DeploymentManifest } from '../../../monitor/correlation/correlate.js';
import { publishNewFile } from '../../../monitor/privacy.js';

export default class AgentsecMonitorBind extends SfCommand<DeploymentManifest> {
  public static readonly summary = 'Bind deployment facts to a matching release audit offline.';
  public static readonly flags = {
    'audit-dir': Flags.string({ required: true, summary: 'Audit directory or audit_results.json file.' }),
    deployment: Flags.file({ required: true, exists: true, summary: 'Versioned release facts JSON file.' }),
    output: Flags.string({ required: true, summary: 'New deployment manifest file.' }),
  };

  public async run(): Promise<DeploymentManifest> {
    const { flags } = await this.parse(AgentsecMonitorBind);
    let bound: DeploymentManifest;
    try {
      bound = bindDeployment(loadAuditResultFromDirOrFile(flags['audit-dir']), loadDeploymentManifest(flags.deployment));
      publishNewFile(path.resolve(flags.output), JSON.stringify(bound, null, 2));
    } catch (err) {
      throw usageError((err as Error).message, 'BindDeploymentError');
    }
    if (!this.jsonEnabled()) this.log(`Bound ${bound.deployments.length} deployment(s) to the release audit.`);
    return bound;
  }
}
