import path from 'node:path';
import { Flags, SfCommand } from '@salesforce/sf-plugins-core';
import { usageError } from '../../../core/cliFlags.js';
import { verifySavedRefund, type ImpactVerificationResult } from '../../../monitor/correlation/impactVerifier.js';
import { loadSavedMonitorRun } from '../../../monitor/pipeline.js';
import { publishNewFile } from '../../../monitor/privacy.js';
import { asMonitorConnection } from '../../../monitor/sources/liveReader.js';

export default class AgentsecMonitorVerify extends SfCommand<ImpactVerificationResult> {
  public static readonly summary = 'Verify one live refund retry incident with an independent operation reference from stdin.';
  public static readonly flags = {
    'target-org': Flags.requiredOrg(),
    'run-dir': Flags.directory({ required: true, exists: true, summary: 'Saved live monitor run.' }),
    incident: Flags.string({ required: true, summary: 'Refund retry incident ID.' }),
    output: Flags.string({ required: true, summary: 'New private impact enrichment JSON file.' }),
  };

  public async run(): Promise<ImpactVerificationResult> {
    const { flags } = await this.parse(AgentsecMonitorVerify);
    if (process.stdin.isTTY || !this.argv.some((a) => a === '-o' || a === '--target-org' || a.startsWith('--target-org='))) {
      throw usageError('Specify an explicit org and pipe one operation reference via stdin.', 'MissingVerificationInput');
    }
    let run;
    try {
      run = loadSavedMonitorRun(flags['run-dir']);
    } catch (err) {
      throw usageError((err as Error).message, 'InvalidMonitorRunDir');
    }
    const org = flags['target-org'];
    let reference = '';
    for await (const chunk of process.stdin.setEncoding('utf8')) {
      reference += chunk;
      if (reference.length > 257) throw usageError('Invalid reference length.', 'InvalidVerificationInput');
    }
    let result: ImpactVerificationResult;
    try {
      result = await verifySavedRefund(asMonitorConnection(org.getConnection()), run, flags.incident,
        org.getOrgId(), reference.trim());
    } catch (err) {
      throw usageError((err as Error).message, 'InvalidVerificationInput');
    }
    try {
      publishNewFile(path.resolve(flags.output), JSON.stringify({ ...result, orgScope: run.manifest.orgScope,
        runCreatedAt: run.manifest.createdAt, evidenceDigest: run.manifest.artifactChecksums['evidence.ndjson'] }, null, 2));
    } catch (err) {
      throw usageError((err as Error).message, 'UnsafeOutputPath');
    }
    if (!this.jsonEnabled()) this.log([result.impact, result.reasonCode, result.uncertainty].filter(Boolean).join(' | '));
    if (result.incomplete) {
      process.exitCode = 3;
    }
    return result;
  }
}
