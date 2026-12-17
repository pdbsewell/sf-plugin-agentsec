import fs from 'node:fs';
import path from 'node:path';
import { Messages } from '@salesforce/core';
import { Flags, SfCommand } from '@salesforce/sf-plugins-core';
import { projectDirFlag } from '../../../core/cliFlags.js';
import {
  generateApexSecurityScaffolds,
  GeneratedTestScaffold,
} from '../../../generators/apexSecurityTestGen.js';

Messages.importMessagesDirectoryFromMetaUrl(import.meta.url);
const messages = Messages.loadMessages('sf-plugin-agentsec', 'agentsec.test.scaffold');

export interface TestScaffoldResult {
  mode: 'dry-run' | 'written';
  outputDir: string;
  classes: Array<{
    sourceClass: string;
    testClassName: string;
    methodName: string;
    hasDml: boolean;
    findingsCount: number;
    writtenFiles?: string[];
  }>;
}

export default class AgentsecTestScaffold extends SfCommand<TestScaffoldResult> {
  public static readonly summary = messages.getMessage('summary');
  public static readonly description = messages.getMessage('description');
  public static readonly examples = messages.getMessages('examples');

  public static readonly flags = {
    'project-dir': projectDirFlag(messages.getMessage('flags.project-dir.summary')),
    'apex-dir': Flags.directory({
      summary: messages.getMessage('flags.apex-dir.summary'),
    }),
    class: Flags.string({
      multiple: true,
      summary: messages.getMessage('flags.class.summary'),
    }),
    'output-dir': Flags.string({
      summary: messages.getMessage('flags.output-dir.summary'),
    }),
    write: Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.write.summary'),
    }),
    overwrite: Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.overwrite.summary'),
    }),
  };

  public async run(): Promise<TestScaffoldResult> {
    const { flags } = await this.parse(AgentsecTestScaffold);
    const projectDir = path.resolve(flags['project-dir']);
    const apexDir = path.resolve(flags['apex-dir'] ?? projectDir);
    const outDir = path.resolve(
      flags['output-dir'] ?? path.join(projectDir, '.agentsec', 'apex-security-tests')
    );

    const scaffolds: GeneratedTestScaffold[] = generateApexSecurityScaffolds(apexDir, {
      classNames: flags.class,
    });

    const summaryRows: TestScaffoldResult['classes'] = [];
    if (flags.write && scaffolds.length > 0) {
      fs.mkdirSync(outDir, { recursive: true });
    }

    for (const sc of scaffolds) {
      const writtenFiles: string[] = [];
      if (flags.write) {
        const clsPath = path.join(outDir, sc.clsFileName);
        const metaPath = path.join(outDir, sc.metaFileName);
        if (flags.overwrite || !fs.existsSync(clsPath)) {
          fs.writeFileSync(clsPath, sc.clsContent);
          writtenFiles.push(clsPath);
        }
        if (flags.overwrite || !fs.existsSync(metaPath)) {
          fs.writeFileSync(metaPath, sc.metaContent);
          writtenFiles.push(metaPath);
        }
      }
      summaryRows.push({
        sourceClass: sc.sourceClass,
        testClassName: sc.testClassName,
        methodName: sc.spec.methodName,
        hasDml: sc.spec.hasDml,
        findingsCount: sc.spec.findings.length,
        ...(writtenFiles.length > 0 ? { writtenFiles } : {}),
      });
    }

    if (!this.jsonEnabled()) {
      this.styledHeader(
        `Defensive Apex Security Test Scaffolds (${flags.write ? 'WRITTEN' : 'DRY RUN'})`
      );
      if (summaryRows.length === 0) {
        this.log(`No @InvocableMethod or @AuraEnabled classes found under ${apexDir}.`);
      } else {
        this.table({
          data: summaryRows.map((r) => ({
            SourceClass: r.sourceClass,
            EntryMethod: r.methodName,
            TestClass: r.testClassName,
            DML: r.hasDml ? 'yes (idempotency test)' : 'read-only',
            StaticFindings: r.findingsCount,
          })),
          columns: ['SourceClass', 'EntryMethod', 'TestClass', 'DML', 'StaticFindings'],
        });
        this.log('');
        if (flags.write) {
          this.log(`Generated ${summaryRows.length} Apex security test scaffold(s) in ${outDir}`);
        } else {
          this.log(`Dry run: ${summaryRows.length} scaffold(s) planned for ${outDir}. Pass --write to generate files.`);
        }
      }
    }

    return {
      mode: flags.write ? 'written' : 'dry-run',
      outputDir: outDir,
      classes: summaryRows,
    };
  }
}
