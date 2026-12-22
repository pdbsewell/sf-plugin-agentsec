import path from 'node:path';
import { Messages, Org } from '@salesforce/core';
import { Flags, SfCommand } from '@salesforce/sf-plugins-core';
import { projectDirFlag, usageError, writeMarkdownOutput } from '../../../core/cliFlags.js';
import {
  buildTestOrchestrationPrompt,
  collectLocalProjectContext,
  collectOrgContext,
  type TestOrchestrationContext,
} from '../../../formatters/testOrchestrationPrompt.js';
import { asMonitorConnection } from '../../../monitor/sources/liveReader.js';

Messages.importMessagesDirectoryFromMetaUrl(import.meta.url);
const messages = Messages.loadMessages('sf-plugin-agentsec', 'agentsec.test.prompt');

export interface TestPromptResult {
  mode: TestOrchestrationContext['mode'];
  bundlesDiscovered: number;
  orgAgentsDiscovered: number;
  orgEnvironment?: string;
  outputPath?: string;
  prompt: string;
  context: TestOrchestrationContext;
}

export default class AgentsecTestPrompt extends SfCommand<TestPromptResult> {
  public static readonly summary = messages.getMessage('summary');
  public static readonly description = messages.getMessage('description');
  public static readonly examples = messages.getMessages('examples');

  public static readonly flags = {
    'project-dir': projectDirFlag(messages.getMessage('flags.project-dir.summary')),
    'authoring-bundle': Flags.string({
      summary: messages.getMessage('flags.authoring-bundle.summary'),
    }),
    'all-versions': Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.all-versions.summary'),
    }),
    // TP-03: Plain string flag — never triggers Salesforce Core default-org resolution (`maybeGetOrg`)!
    'target-org': Flags.string({
      char: 'o',
      summary: messages.getMessage('flags.target-org.summary'),
    }),
    'api-name': Flags.string({
      summary: messages.getMessage('flags.api-name.summary'),
    }),
    dataspace: Flags.string({
      summary: messages.getMessage('flags.dataspace.summary'),
    }),
    output: Flags.string({
      char: 'f',
      summary: messages.getMessage('flags.output.summary'),
    }),
  };

  public async run(): Promise<TestPromptResult> {
    const { flags } = await this.parse(AgentsecTestPrompt);
    const rawOrg = flags['target-org']?.trim();

    if (flags['target-org'] !== undefined && !rawOrg) {
      throw usageError('Specify a non-empty -o / --target-org alias or username.', 'ExplicitOrgRequired');
    }
    if (flags['api-name'] && !rawOrg) {
      throw usageError(
        'Pass an explicit -o / --target-org when using --api-name to discover org agents.',
        'ExplicitOrgRequired'
      );
    }
    if (flags.dataspace && !rawOrg) {
      throw usageError(
        'Pass an explicit -o / --target-org when using --dataspace.',
        'ExplicitOrgRequired'
      );
    }

    const projectDir = path.resolve(flags['project-dir']);
    const local = collectLocalProjectContext({
      projectDir,
      authoringBundle: flags['authoring-bundle'],
      allVersions: flags['all-versions'],
    });

    // TP-03: Lazily resolve Org ONLY when -o was explicitly supplied and validated.
    let orgContext;
    if (rawOrg) {
      const org = await Org.create({ aliasOrUsername: rawOrg });
      orgContext = await collectOrgContext(
        asMonitorConnection(org.getConnection()),
        rawOrg,
        org.getOrgId(),
        { apiName: flags['api-name'], dataSpace: flags.dataspace }
      );
    }

    const mode: TestOrchestrationContext['mode'] =
      local.bundles.length > 0 && orgContext
        ? 'combined'
        : orgContext
          ? 'org_only'
          : 'local_only';

    const now = new Date();
    const stamp = now.toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
    const context: TestOrchestrationContext = {
      mode,
      generatedAt: now.toISOString(),
      assessmentDir: `.agentsec/assessment-${stamp}`,
      projectDir: local.bundles.length > 0 ? projectDir : undefined,
      orgFlag: rawOrg,
      requestedBundle: flags['authoring-bundle'],
      requestedApiName: flags['api-name'],
      allVersions: flags['all-versions'],
      bundles: local.bundles,
      skippedOlderBundles: local.skippedOlderBundles,
      localApexCount: local.localApexCount,
      localApexTruncated: local.localApexTruncated,
      localFlowCount: local.localFlowCount,
      localFlowTruncated: local.localFlowTruncated,
      hasAgentsecConfig: local.hasAgentsecConfig,
      orgContext,
    };

    const prompt = buildTestOrchestrationPrompt(context);
    let outputPath: string | undefined;
    if (flags.output) {
      outputPath = writeMarkdownOutput(flags.output, prompt);
    }

    if (!this.jsonEnabled()) {
      if (outputPath) {
        this.styledHeader('Agentforce Assessment Orchestration Prompt Generated');
        this.log(
          `Mode: ${mode} | Local Bundles: ${local.bundles.length} | Org Agents: ${orgContext?.agents.length ?? 0}` +
            (orgContext ? ` | Org Env: ${orgContext.orgEnvironment}` : '')
        );
        this.log(`Prompt written to: ${outputPath}`);
      } else {
        this.log(prompt);
      }
    }

    return {
      mode,
      bundlesDiscovered: local.bundles.length,
      orgAgentsDiscovered: orgContext?.agents.length ?? 0,
      orgEnvironment: orgContext?.orgEnvironment,
      outputPath,
      prompt,
      context,
    };
  }
}
