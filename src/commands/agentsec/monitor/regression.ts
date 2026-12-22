import path from 'node:path';
import { Messages } from '@salesforce/core';
import { Flags, SfCommand } from '@salesforce/sf-plugins-core';
import { assertSafeOutputPath, usageError } from '../../../core/cliFlags.js';
import {
  generateRegressionDraft,
  type GenerateRegressionDraftResult,
} from '../../../monitor/correlation/regressionDraft.js';
import { loadSavedMonitorRun } from '../../../monitor/pipeline.js';

Messages.importMessagesDirectoryFromMetaUrl(import.meta.url);
const messages = Messages.loadMessages('sf-plugin-agentsec', 'agentsec.monitor.regression');

export default class AgentsecMonitorRegression extends SfCommand<GenerateRegressionDraftResult> {
  public static readonly summary = messages.getMessage('summary');
  public static readonly description = messages.getMessage('description');
  public static readonly examples = messages.getMessages('examples');

  public static readonly flags = {
    'run-dir': Flags.directory({
      exists: true,
      required: true,
      summary: messages.getMessage('flags.run-dir.summary'),
    }),
    incident: Flags.string({
      multiple: true,
      summary: messages.getMessage('flags.incident.summary'),
    }),
    profile: Flags.file({
      exists: true,
      summary: messages.getMessage('flags.profile.summary'),
    }),
    output: Flags.string({
      char: 'f',
      summary: messages.getMessage('flags.output.summary'),
    }),
  };

  public async run(): Promise<GenerateRegressionDraftResult> {
    const { flags } = await this.parse(AgentsecMonitorRegression);

    const outPath = flags.output ? path.resolve(flags.output) : undefined;
    if (outPath) {
      assertSafeOutputPath(outPath);
    }

    let monitorRun;
    try {
      monitorRun = loadSavedMonitorRun(flags['run-dir']);
    } catch (err) {
      throw usageError((err as Error).message, 'InvalidMonitorRunDir');
    }

    let result: GenerateRegressionDraftResult;
    try {
      result = generateRegressionDraft({
        monitorRun,
        incidentIds: flags.incident,
        profilePath: flags.profile,
        outputPath: outPath,
      });
    } catch (err) {
      throw usageError((err as Error).message, 'RegressionDraftError');
    }

    if (!this.jsonEnabled()) {
      if (!result.valid) {
        this.warn('Draft failed validation. No file was written.');
      } else if (result.outputPath) {
        this.styledHeader(`Synthetic Regression Draft Generated`);
        this.log(
          `Tests: ${result.draft.tests.length} | Category: ${result.draft.category} | ` +
            `Validation: ${result.valid ? 'PASS (0 unresolved placeholders)' : 'FAIL'}`
        );
        this.log(`Draft written to: ${result.outputPath}`);
        this.log('NOTE: Human review is required before adding this draft to a behavioral test suite.');
      } else {
        this.log(result.yamlContent);
      }
    }

    if (!result.valid) {
      process.exitCode = 1;
    }

    return result;
  }
}
