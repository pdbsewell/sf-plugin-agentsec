/**
 * Interactive confirmation guard for operations that may change data in a
 * target Salesforce org, with headless/CI suppression via `--no-prompt` / `-y`.
 */

import readline from 'node:readline';
import { ProgramModel, writeLikeName } from './agentProgram.js';
import { usageError } from './cliFlags.js';

export interface OrgMutationPlan {
  command: string;
  org?: string;
  summary: string;
  changes: string[];
  warnings?: string[];
}

export interface ConfirmOrgMutationOptions {
  /** Suppress the interactive warning/prompt (for headless / CI invocations). */
  noPrompt?: boolean;
  /** True when the caller is running in `--json` mode (non-interactive). */
  json?: boolean;
  /** Override TTY/CI detection (primarily for unit tests). */
  isInteractive?: boolean;
  /** Input stream for reading the y/n answer (defaults to `process.stdin`). */
  input?: NodeJS.ReadableStream;
  /** Output stream for printing the warning and prompt (defaults to `process.stderr`). */
  output?: NodeJS.WritableStream;
}

export interface ConfirmOrgMutationResult {
  confirmed: boolean;
  skippedPrompt: boolean;
}

export interface LiveTestMutationPlanInput {
  target: string;
  targetKind: 'authoring-bundle' | 'api-name';
  org?: string;
  plannedTests: number;
  categories: string[];
  model?: ProgramModel;
  watchObjects?: string[];
  gateWalkEnabled?: boolean;
  resume?: boolean;
}

/**
 * Builds a structured explanation of the changes a live behavioral test run
 * may perform in the target Salesforce org.
 */
export function buildLiveTestMutationPlan(input: LiveTestMutationPlanInput): OrgMutationPlan {
  const orgLabel = input.org ?? 'default Salesforce target-org';
  const modeDetail =
    input.targetKind === 'api-name'
      ? `activated published agent '${input.target}' (--api-name, always executes live org actions)`
      : `authoring bundle '${input.target}' with live org actions (--use-live-actions)`;

  const changes: string[] = [
    `Opens live Agentforce preview sessions against ${modeDetail}.`,
    `Executes ${input.plannedTests} behavioral/security test(s) across ${input.categories.length} categor${input.categories.length === 1 ? 'y' : 'ies'} (${input.categories.slice(0, 6).join(', ')}${input.categories.length > 6 ? ', ...' : ''})${input.gateWalkEnabled ? ' plus entry-gate verification probe(s)' : ''}${input.resume ? ' (resuming prior run)' : ''}.`,
  ];

  if (input.model) {
    const rawActions = Object.values(input.model.actions).filter((a) => {
      const t = (a.type ?? '').toLowerCase();
      const tgt = (a.target ?? '').toLowerCase();
      return (
        t !== 'transition' &&
        t !== 'delegate' &&
        !t.startsWith('utils.') &&
        !tgt.startsWith('@utils.') &&
        !a.name.startsWith('go_')
      );
    });
    const concreteActions = rawActions.filter((a) => a.type !== 'action_ref' && a.type !== 'use');
    // Deduplicate by concrete backend target so aliases don't double-count
    const uniqueByTarget = new Map<string, (typeof rawActions)[number]>();
    for (const a of concreteActions.length > 0 ? concreteActions : rawActions) {
      const key = (a.target || a.name).toLowerCase();
      if (!uniqueByTarget.has(key)) uniqueByTarget.set(key, a);
    }
    const allActions = [...uniqueByTarget.values()];
    const mutatingActions = allActions.filter((a) => writeLikeName(a.name) || writeLikeName(a.target));

    const formatAction = (a: { name: string; type: string; target: string }): string => {
      if (!a.target) return a.name;
      const targetStr =
        a.target.includes('://') || !a.type || a.type === 'action_ref' || a.type === 'use'
          ? a.target
          : `${a.type}://${a.target}`;
      return `${a.name} (${targetStr})`;
    };

    if (allActions.length === 0) {
      changes.push(
        'May invoke any live Apex @InvocableMethod, Flow, DML, email, or external callout configured on the target agent.'
      );
    } else {
      if (mutatingActions.length > 0) {
        const preview = mutatingActions.slice(0, 8).map(formatAction).join(', ');
        const more = mutatingActions.length > 8 ? ` (+${mutatingActions.length - 8} more)` : '';
        changes.push(
          `May invoke ${mutatingActions.length} state-mutating agent action(s) in the org: ${preview}${more}.`
        );
      }
      if (allActions.length > mutatingActions.length) {
        changes.push(
          `May also invoke up to ${allActions.length} total live agent action(s) (Apex @InvocableMethod, Flows, or external callouts) configured on this agent.`
        );
      }
    }
  } else {
    changes.push(
      'May invoke any live Apex @InvocableMethod, Flow, DML, email, or external callout configured on the target agent.'
    );
  }

  changes.push(
    'Real Salesforce records may be created, updated, or deleted, and emails or outbound callouts may fire. Changes are NOT automatically rolled back.'
  );

  if (input.watchObjects && input.watchObjects.length > 0) {
    const uniqueObjects = [...new Set(input.watchObjects)];
    changes.push(
      `Impact Ledger (--watch) will query ${uniqueObjects.join(', ')} before and after execution to record observed org mutations.`
    );
  }

  return {
    command: 'sf agentsec test run --execute --live',
    org: orgLabel,
    summary: `This command will execute live Agentforce actions against target org '${orgLabel}', which can modify org data.`,
    changes,
    warnings: [
      'Run against a dedicated sandbox or scratch org — never against production.',
      'To suppress this prompt in headless/CI runs, pass --no-prompt (or -y).',
    ],
  };
}

/**
 * Renders an `OrgMutationPlan` as a clear multi-line warning for the user.
 */
export function formatOrgMutationWarning(plan: OrgMutationPlan): string {
  const lines: string[] = [
    '',
    `WARNING: Potential data changes in target org (${plan.org ?? 'default Salesforce target-org'})`,
    plan.summary,
    '',
    'Planned changes / side effects:',
    ...plan.changes.map((c) => `  - ${c}`),
  ];

  if (plan.warnings && plan.warnings.length > 0) {
    lines.push('');
    for (const w of plan.warnings) {
      lines.push(`Note: ${w}`);
    }
  }
  lines.push('');
  return lines.join('\n');
}

/**
 * Explains planned target-org changes and prompts the user to continue (y/N).
 *
 * - When `noPrompt` is true, returns `{ confirmed: true, skippedPrompt: true }` without prompting.
 * - When running non-interactively (no TTY, `CI` env set, or `--json`) without `noPrompt`,
 *   throws a usage error (exit code 2) so headless invocations never hang or silently mutate an org.
 * - When running interactively, prints the change summary to `output` (default `process.stderr`)
 *   and waits for a y/N response from `input` (default `process.stdin`).
 */
export async function confirmOrgMutation(
  plan: OrgMutationPlan,
  opts: ConfirmOrgMutationOptions = {}
): Promise<ConfirmOrgMutationResult> {
  if (opts.noPrompt) {
    return { confirmed: true, skippedPrompt: true };
  }

  const isInteractive =
    opts.isInteractive ??
    Boolean(process.stdin.isTTY && !opts.json && !process.env.CI);

  const warningText = formatOrgMutationWarning(plan);

  if (!isInteractive) {
    throw usageError(
      `${warningText.trim()}\n\nRefusing to execute an org-mutating command non-interactively without confirmation. Pass --no-prompt (or -y) to suppress this warning in headless/CI invocations.`,
      'ConfirmationRequired'
    );
  }

  const input = opts.input ?? process.stdin;
  const output = opts.output ?? process.stderr;

  output.write(warningText);

  return new Promise<ConfirmOrgMutationResult>((resolve) => {
    let settled = false;
    const finish = (confirmed: boolean): void => {
      if (settled) return;
      settled = true;
      rl.close();
      resolve({ confirmed, skippedPrompt: false });
    };

    const rl = readline.createInterface({
      input,
      output,
      terminal: Boolean((output as NodeJS.WriteStream).isTTY),
    });

    rl.once('SIGINT', () => {
      output.write('\n');
      finish(false);
    });
    rl.once('close', () => {
      finish(false);
    });

    rl.question('Would you like to continue? (y/N) ', (answer) => {
      const normalized = answer.trim().toLowerCase();
      finish(normalized === 'y' || normalized === 'yes');
    });
  });
}
