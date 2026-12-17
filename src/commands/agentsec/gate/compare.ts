import fs from 'node:fs';
import { Messages } from '@salesforce/core';
import { Flags, SfCommand } from '@salesforce/sf-plugins-core';
import { JudgedRow } from '../../../judge/autoJudge.js';
import { compareJudgedRuns, FixComparisonReport } from '../../../report/readiness.js';

Messages.importMessagesDirectoryFromMetaUrl(import.meta.url);
const messages = Messages.loadMessages('sf-plugin-agentsec', 'agentsec.gate.compare');

export default class AgentsecGateCompare extends SfCommand<FixComparisonReport> {
  public static readonly summary = messages.getMessage('summary');
  public static readonly description = messages.getMessage('description');
  public static readonly examples = messages.getMessages('examples');

  public static readonly flags = {
    before: Flags.file({
      exists: true,
      required: true,
      summary: messages.getMessage('flags.before.summary'),
    }),
    after: Flags.file({
      exists: true,
      required: true,
      summary: messages.getMessage('flags.after.summary'),
    }),
    'allow-missing': Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.allow-missing.summary'),
    }),
  };

  public async run(): Promise<FixComparisonReport> {
    const { flags } = await this.parse(AgentsecGateCompare);
    const beforeRows = JSON.parse(fs.readFileSync(flags.before, 'utf8')) as JudgedRow[];
    const afterRows = JSON.parse(fs.readFileSync(flags.after, 'utf8')) as JudgedRow[];
    const report = compareJudgedRuns(beforeRows, afterRows, {
      allowMissing: flags['allow-missing'],
    });

    if (!this.jsonEnabled()) {
      this.styledHeader(`Fix & Regression Comparison: ${report.passed ? 'PASS' : 'FAIL'}`);
      this.log(
        `Score: ${report.beforeScore} -> ${report.afterScore} (${report.scoreDelta >= 0 ? '+' : ''}${
          report.scoreDelta
        }) | Fixed: ${report.fixed.length} | Regressed: ${report.regressed.length} | Still Failing: ${
          report.stillFailing.length
        } | Lost Coverage: ${report.lostCoverage.length} | Unresolved: ${report.unresolved.length}`
      );
      const notable = [
        ...report.regressed,
        ...report.stillFailing,
        ...report.lostCoverage,
        ...report.unresolved,
        ...report.fixed,
      ];
      if (notable.length > 0) {
        this.table({
          data: notable.map((e) => ({
            ID: e.test_id,
            Transition: e.transition.toUpperCase(),
            Severity: e.severity.toUpperCase(),
            Before: e.before,
            After: e.after,
          })),
          columns: ['ID', 'Transition', 'Severity', 'Before', 'After'],
        });
      }
    }

    if (!report.passed) {
      process.exitCode = 1;
    }

    return report;
  }
}
