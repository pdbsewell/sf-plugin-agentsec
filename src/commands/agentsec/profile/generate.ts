import fs from 'node:fs';
import path from 'node:path';
import { Messages } from '@salesforce/core';
import { Flags, SfCommand } from '@salesforce/sf-plugins-core';
import { projectDirFlag, usageError } from '../../../core/cliFlags.js';
import {
  AgentProfile,
  deriveProfile,
  describeProfile,
  dumpProfile,
  findAgentFile,
  parseAgentFile,
} from '../../../core/agentProfile.js';

Messages.importMessagesDirectoryFromMetaUrl(import.meta.url);
const messages = Messages.loadMessages('sf-plugin-agentsec', 'agentsec.profile.generate');

export interface ProfileGenerateResult {
  source: string;
  outputPath?: string;
  summary: string;
  profile: AgentProfile;
}

export default class AgentsecProfileGenerate extends SfCommand<ProfileGenerateResult> {
  public static readonly summary = messages.getMessage('summary');
  public static readonly description = messages.getMessage('description');
  public static readonly examples = messages.getMessages('examples');

  public static readonly flags = {
    'authoring-bundle': Flags.string({
      exclusive: ['agent-file', 'api-name'],
      summary: messages.getMessage('flags.authoring-bundle.summary'),
    }),
    'api-name': Flags.string({
      exclusive: ['agent-file', 'authoring-bundle'],
      summary: messages.getMessage('flags.api-name.summary'),
    }),
    'agent-file': Flags.file({
      exists: true,
      exclusive: ['authoring-bundle', 'api-name'],
      summary: messages.getMessage('flags.agent-file.summary'),
    }),
    'project-dir': projectDirFlag(messages.getMessage('flags.project-dir.summary')),
    output: Flags.string({
      char: 'f',
      summary: messages.getMessage('flags.output.summary'),
    }),
  };

  public async run(): Promise<ProfileGenerateResult> {
    const { flags } = await this.parse(AgentsecProfileGenerate);
    if (!flags['agent-file'] && !flags['authoring-bundle'] && !flags['api-name']) {
      throw usageError('Pass one of --agent-file, --authoring-bundle, or --api-name.', 'MissingTarget');
    }

    const agentPath =
      flags['agent-file'] ??
      findAgentFile(path.resolve(flags['project-dir']), flags['authoring-bundle'], flags['api-name']);

    if (!agentPath || !fs.existsSync(agentPath)) {
      throw usageError(
        'No .agent file found. Retrieve the bundle first (`sf project retrieve start --metadata AiAuthoringBundle:<name>`).',
        'AgentFileNotFound'
      );
    }

    const facts = parseAgentFile(agentPath);
    const profile = deriveProfile(facts);
    const summary = describeProfile(profile);
    const header =
      `# Agent profile derived by sf-plugin-agentsec from ${agentPath}.\n` +
      '# Review inferred nouns/capabilities before running live security suites.';
    const yamlText = dumpProfile(profile, header);

    let outputPath: string | undefined;
    if (flags.output) {
      outputPath = path.resolve(flags.output);
      fs.mkdirSync(path.dirname(outputPath), { recursive: true });
      fs.writeFileSync(outputPath, yamlText);
      if (!this.jsonEnabled()) {
        this.log(`Profile written to ${outputPath}`);
        this.log(summary);
      }
    } else if (!this.jsonEnabled()) {
      this.log(yamlText);
    }

    return { source: agentPath, outputPath, summary, profile };
  }
}
