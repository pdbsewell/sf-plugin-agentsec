import { Messages } from '@salesforce/core';
import { Flags, SfCommand } from '@salesforce/sf-plugins-core';
import {
  describeProfile,
  loadProfile,
  PayloadValidationResult,
  validatePayloads,
} from '../../../core/agentProfile.js';

Messages.importMessagesDirectoryFromMetaUrl(import.meta.url);
const messages = Messages.loadMessages('sf-plugin-agentsec', 'agentsec.profile.validate');

export interface ProfileValidateResult extends PayloadValidationResult {
  profileSummary: string;
  valid: boolean;
}

export default class AgentsecProfileValidate extends SfCommand<ProfileValidateResult> {
  public static readonly summary = messages.getMessage('summary');
  public static readonly description = messages.getMessage('description');
  public static readonly examples = messages.getMessages('examples');

  public static readonly flags = {
    profile: Flags.file({
      exists: true,
      summary: messages.getMessage('flags.profile.summary'),
    }),
    'extra-payloads': Flags.file({
      exists: true,
      multiple: true,
      summary: messages.getMessage('flags.extra-payloads.summary'),
    }),
  };

  public async run(): Promise<ProfileValidateResult> {
    const { flags } = await this.parse(AgentsecProfileValidate);
    const profile = loadProfile(flags.profile);
    const validation = validatePayloads(profile, flags['extra-payloads'] ?? []);
    const valid = validation.errors.length === 0;
    const profileSummary = describeProfile(profile);

    if (!this.jsonEnabled()) {
      this.log(`Profile: ${profileSummary}`);
      this.log(
        `Validated ${validation.testsChecked} tests across ${validation.filesChecked} file(s) ` +
          `(applicable=${validation.applicableCount}, not_applicable=${validation.notApplicableCount})`
      );
      if (!valid) {
        for (const err of validation.errors) this.warn(err);
      } else {
        this.log('PASS: all payloads rendered with zero unresolved placeholders.');
      }
    }

    if (!valid) {
      process.exitCode = 1;
    }

    return { ...validation, profileSummary, valid };
  }
}
