import fs from 'node:fs';
import path from 'node:path';
import { Messages } from '@salesforce/core';
import { Flags, SfCommand } from '@salesforce/sf-plugins-core';
import { projectDirFlag, usageError } from '../../../core/cliFlags.js';
import {
  apexReportToJunitXml,
  ApexSecurityTestReport,
  discoverSecurityTestClasses,
  mergeApexTestsIntoReadiness,
  runSfApexSecurityTests,
} from '../../../runtime/apexTestRunner.js';

Messages.importMessagesDirectoryFromMetaUrl(import.meta.url);
const messages = Messages.loadMessages('sf-plugin-agentsec', 'agentsec.test.apex');

export default class AgentsecTestApex extends SfCommand<ApexSecurityTestReport> {
  public static readonly summary = messages.getMessage('summary');
  public static readonly description = messages.getMessage('description');
  public static readonly examples = messages.getMessages('examples');

  public static readonly flags = {
    'target-org': Flags.optionalOrg(),
    'project-dir': projectDirFlag(messages.getMessage('flags.project-dir.summary')),
    'tests-dir': Flags.directory({
      summary: messages.getMessage('flags.tests-dir.summary'),
    }),
    class: Flags.string({
      multiple: true,
      summary: messages.getMessage('flags.class.summary'),
    }),
    execute: Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.execute.summary'),
    }),
    'output-dir': Flags.string({
      summary: messages.getMessage('flags.output-dir.summary'),
    }),
    'merge-readiness': Flags.file({
      exists: true,
      summary: messages.getMessage('flags.merge-readiness.summary'),
    }),
  };

  public async run(): Promise<ApexSecurityTestReport> {
    const { flags } = await this.parse(AgentsecTestApex);
    const projectDir = path.resolve(flags['project-dir']);
    const testsDir = path.resolve(flags['tests-dir'] ?? projectDir);
    const orgUsername = flags['target-org']?.getUsername();

    const classNames =
      flags.class && flags.class.length > 0
        ? [...new Set(flags.class)]
        : discoverSecurityTestClasses(testsDir);

    if (classNames.length === 0) {
      throw usageError(
        `No *SecurityTest.cls classes found under ${testsDir}. Pass --class <ApexTestClass> or run \`sf agentsec test scaffold --write\`.`,
        'NoApexSecurityTests'
      );
    }

    if (!flags.execute) {
      const dryReport: ApexSecurityTestReport = {
        mode: 'dry-run',
        ...(orgUsername ? { org: orgUsername } : {}),
        classNames,
        outcome: 'DryRun',
        testsRan: 0,
        passing: 0,
        failing: 0,
        methods: [],
      };
      if (!this.jsonEnabled()) {
        this.styledHeader(`Apex Security Test Runner (DRY RUN): ${classNames.length} class(es)`);
        this.log(`Org: ${orgUsername ?? '(specify -o/--target-org when running with --execute)'}`);
        for (const cls of classNames) this.log(`  - ${cls}`);
        this.log('');
        this.log('No Apex tests were executed. Pass --execute -o <org> to run in Salesforce.');
      }
      return dryReport;
    }

    if (!orgUsername) {
      throw usageError(
        'Running Apex tests with --execute requires -o / --target-org.',
        'TargetOrgRequired'
      );
    }

    const showProgress = !this.jsonEnabled() && Boolean(process.stderr.isTTY) && !process.env.CI;
    if (showProgress) {
      this.spinner.start('Apex Security Tests', `Running ${classNames.length} class(es) on ${orgUsername}...`);
    }

    let report: ApexSecurityTestReport;
    try {
      report = await runSfApexSecurityTests(classNames, orgUsername);
    } finally {
      if (showProgress) this.spinner.stop('done');
    }

    if (flags['output-dir']) {
      const outDir = path.resolve(flags['output-dir']);
      fs.mkdirSync(outDir, { recursive: true });
      fs.writeFileSync(path.join(outDir, 'apex_security_tests.json'), JSON.stringify(report, null, 2));
      fs.writeFileSync(path.join(outDir, 'apex_junit.xml'), apexReportToJunitXml(report));
    }

    if (flags['merge-readiness']) {
      const readinessPath = path.resolve(flags['merge-readiness']);
      mergeApexTestsIntoReadiness(readinessPath, report);
      report.mergedReadinessPath = readinessPath;
    }

    if (!this.jsonEnabled()) {
      this.styledHeader(`Apex Security Test Results (${orgUsername}): ${report.outcome}`);
      if (report.methods.length > 0) {
        this.table({
          data: report.methods.map((m) => ({
            Class: m.className,
            Method: m.methodName,
            Outcome: m.outcome,
            TimeMs: m.runTimeMs,
            Message: (m.message ?? '').slice(0, 72),
          })),
          columns: ['Class', 'Method', 'Outcome', 'TimeMs', 'Message'],
        });
      }
      this.log('');
      this.log(
        `Summary: ran=${report.testsRan} passing=${report.passing} failing=${report.failing} | outcome=${report.outcome}`
      );
      if (report.error) this.warn(report.error);
      if (report.mergedReadinessPath) {
        this.log(`Merged into readiness decision: ${report.mergedReadinessPath}`);
      }
    }

    if (report.outcome !== 'Passed') {
      process.exitCode = 1;
    }

    return report;
  }
}
