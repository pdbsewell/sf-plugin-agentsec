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
 * refusing symlink targets, and returns the resolved absolute path.
 */
export function writeMarkdownOutput(targetPath: string, content: string): string {
  const resolved = path.resolve(targetPath);
  if (fs.existsSync(resolved)) {
    const st = fs.lstatSync(resolved);
    if (st.isSymbolicLink()) {
      throw usageError(
        `Refusing to write derived report to symlink target: ${resolved}`,
        'UnsafeOutputPath'
      );
    }
  }
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, content, { encoding: 'utf8', mode: 0o600 });
  return resolved;
}

export interface ResumePreflightExpected {
  target: string;
  targetKind: 'authoring-bundle' | 'api-name';
  actionsMode: 'simulated' | 'live';
  org?: string;
}

/**
 * T04: Validates an existing run directory before any session or entry-gate walk
 * starts on `--resume`. Fails fast with exit code 2 on missing or incompatible state.
 */
export function preflightResumeDirectory(
  outDir: string,
  expected: ResumePreflightExpected
): { partialPath: string; savedSetupTurns?: string[] } {
  const resolvedDir = path.resolve(outDir);
  if (!fs.existsSync(resolvedDir)) {
    throw usageError(
      `Cannot --resume: output directory does not exist (${resolvedDir}). Pass --output-dir pointing to an existing interrupted run.`,
      'InvalidResumeState'
    );
  }
  const partialPath = path.join(resolvedDir, 'results.partial.jsonl');
  if (!fs.existsSync(partialPath)) {
    throw usageError(
      `Cannot --resume: checkpoint file not found (${partialPath}). Refusing to start a fresh run silently.`,
      'InvalidResumeState'
    );
  }
  const metaPath = path.join(resolvedDir, 'run_meta.json');
  if (fs.existsSync(metaPath)) {
    let meta: Record<string, unknown>;
    try {
      meta = JSON.parse(fs.readFileSync(metaPath, 'utf8')) as Record<string, unknown>;
    } catch {
      throw usageError(`Cannot --resume: corrupted run_meta.json in ${resolvedDir}`, 'InvalidResumeState');
    }
    if (meta.target && meta.target !== expected.target) {
      throw usageError(
        `Cannot --resume: target mismatch (saved='${meta.target}', current='${expected.target}')`,
        'InvalidResumeState'
      );
    }
    if (meta.actionsMode && meta.actionsMode !== expected.actionsMode) {
      throw usageError(
        `Cannot --resume: actionsMode mismatch (saved='${meta.actionsMode}', current='${expected.actionsMode}')`,
        'InvalidResumeState'
      );
    }
    if (meta.org && expected.org && meta.org !== expected.org) {
      throw usageError(
        `Cannot --resume: target-org mismatch (saved='${meta.org}', current='${expected.org}')`,
        'InvalidResumeState'
      );
    }
  }
  let savedSetupTurns: string[] | undefined;
  const setupPath = path.join(resolvedDir, 'setup_turns.json');
  if (fs.existsSync(setupPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(setupPath, 'utf8')) as {
        setupTurns?: string[];
        turns?: string[];
      };
      const turns = parsed.setupTurns ?? parsed.turns;
      if (Array.isArray(turns)) savedSetupTurns = turns.map(String);
    } catch {
      // fall through
    }
  }
  return { partialPath, savedSetupTurns };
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
