/**
 * Shared CLI flag definitions and usage-error helper (exit code 2).
 */

import fs from 'node:fs';
import path from 'node:path';
import { SfError } from '@salesforce/core';
import { Flags } from '@salesforce/sf-plugins-core';

/**
 * Dynamic `project-dir` flag that never caches the developer's local cwd into `oclif.manifest.json`.
 */
export function projectDirFlag(summary: string) {
  return Flags.directory({
    default: async () => process.cwd(),
    noCacheDefault: true,
    summary,
  });
}

/**
 * Shared `--no-prompt` / `-y` / `--yes` flag for suppressing interactive
 * confirmation prompts in headless/CI invocations.
 */
export function noPromptFlag(summary: string) {
  return Flags.boolean({
    char: 'y',
    aliases: ['yes'],
    default: false,
    summary,
  });
}

/**
 * Opt-in `--risk-report <path>` flag to emit a plain-English Markdown risk report.
 */
export function riskReportFlag(summary: string) {
  return Flags.string({
    summary,
  });
}

/**
 * Opt-in `--remediation-prompt <path>` flag to emit a coding-agent remediation prompt (.md).
 */
export function remediationPromptFlag(summary: string) {
  return Flags.string({
    summary,
  });
}

/**
 * Writes a Markdown file to `targetPath`, creating parent directories automatically,
 * and returns the resolved absolute path.
 */
export function writeMarkdownOutput(targetPath: string, content: string): string {
  const resolved = path.resolve(targetPath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, content, 'utf8');
  return resolved;
}

/**
 * Creates a usage/configuration SfError with exitCode = 2 so CI pipelines can
 * distinguish broken CLI invocations/config from failed security gates (exit 1).
 */
export function usageError(message: string, name = 'UsageError'): SfError {
  const err = new SfError(message, name);
  err.exitCode = 2;
  return err;
}
