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
 * 12: Checks a target path using `lstatSync` directly (never `existsSync`, which follows
 * dangling symlinks). Only `ENOENT` means absent; existing or dangling symlinks and
 * non-regular files throw `UnsafeOutputPath` (exit code 2).
 */
export function assertSafeOutputPath(targetPath: string): { exists: boolean; resolved: string } {
  const resolved = path.resolve(targetPath);
  try {
    const st = fs.lstatSync(resolved);
    if (st.isSymbolicLink()) {
      throw usageError(
        `Refusing to read or write symlink target: ${resolved}`,
        'UnsafeOutputPath'
      );
    }
    if (!st.isFile()) {
      throw usageError(
        `Refusing to use non-regular file target: ${resolved}`,
        'UnsafeOutputPath'
      );
    }
    return { exists: true, resolved };
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    if (code === 'ENOENT') {
      return { exists: false, resolved };
    }
    throw err;
  }
}

/**
 * Writes a Markdown file to `targetPath`, creating parent directories automatically,
 * refusing existing or dangling symlink targets, and returns the resolved absolute path.
 */
export function writeMarkdownOutput(targetPath: string, content: string): string {
  const { resolved } = assertSafeOutputPath(targetPath);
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
 * T04 + 10 + 12: Validates an existing run directory, optional run_meta.json, and
 * setup_turns.json BEFORE any session, gate walk, or impact snapshot starts on `--resume`.
 * Fails fast with exit code 2 on missing, symlinked, corrupt, or incompatible state.
 */
export function preflightResumeDirectory(
  outDir: string,
  expected: ResumePreflightExpected
): { partialPath: string; savedSetupTurns?: string[] } {
  const resolvedDir = path.resolve(outDir);
  try {
    const dirStat = fs.lstatSync(resolvedDir);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      throw usageError(
        `Cannot --resume: output directory is not a regular directory (${resolvedDir}).`,
        'UnsafeOutputPath'
      );
    }
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
      throw usageError(
        `Cannot --resume: output directory does not exist (${resolvedDir}). Pass --output-dir pointing to an existing interrupted run.`,
        'InvalidResumeState'
      );
    }
    throw err;
  }

  const partialCheck = assertSafeOutputPath(path.join(resolvedDir, 'results.partial.jsonl'));
  if (!partialCheck.exists) {
    throw usageError(
      `Cannot --resume: checkpoint file not found (${partialCheck.resolved}). Refusing to start a fresh run silently.`,
      'InvalidResumeState'
    );
  }

  const metaCheck = assertSafeOutputPath(path.join(resolvedDir, 'run_meta.json'));
  if (metaCheck.exists) {
    let meta: Record<string, unknown>;
    try {
      const parsed = JSON.parse(fs.readFileSync(metaCheck.resolved, 'utf8')) as unknown;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('not an object');
      }
      meta = parsed as Record<string, unknown>;
    } catch {
      throw usageError(`Cannot --resume: corrupted run_meta.json in ${resolvedDir}`, 'InvalidResumeState');
    }
    if (meta.target !== undefined && meta.target !== expected.target) {
      throw usageError(
        `Cannot --resume: target mismatch (saved='${String(meta.target)}', current='${expected.target}')`,
        'InvalidResumeState'
      );
    }
    if (meta.targetKind !== undefined && meta.targetKind !== expected.targetKind) {
      throw usageError(
        `Cannot --resume: targetKind mismatch (saved='${String(meta.targetKind)}', current='${expected.targetKind}')`,
        'InvalidResumeState'
      );
    }
    if (meta.actionsMode !== undefined && meta.actionsMode !== expected.actionsMode) {
      throw usageError(
        `Cannot --resume: actionsMode mismatch (saved='${String(meta.actionsMode)}', current='${expected.actionsMode}')`,
        'InvalidResumeState'
      );
    }
    if (meta.org !== undefined && expected.org !== undefined && meta.org !== expected.org) {
      throw usageError(
        `Cannot --resume: target-org mismatch (saved='${String(meta.org)}', current='${expected.org}')`,
        'InvalidResumeState'
      );
    }
  }

  let savedSetupTurns: string[] | undefined;
  const setupCheck = assertSafeOutputPath(path.join(resolvedDir, 'setup_turns.json'));
  if (setupCheck.exists) {
    let parsed: Record<string, unknown>;
    try {
      const raw = JSON.parse(fs.readFileSync(setupCheck.resolved, 'utf8')) as unknown;
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        throw new Error('setup_turns.json must be a JSON object');
      }
      parsed = raw as Record<string, unknown>;
    } catch {
      throw usageError(
        `Cannot --resume: malformed setup_turns.json in ${resolvedDir}. Start a fresh run without --resume.`,
        'InvalidResumeState'
      );
    }
    const turns = parsed.setupTurns ?? parsed.turns;
    if (!Array.isArray(turns) || !turns.every((t) => typeof t === 'string')) {
      throw usageError(
        `Cannot --resume: invalid setup_turns.json (expected 'turns' or 'setupTurns' array of strings).`,
        'InvalidResumeState'
      );
    }
    savedSetupTurns = turns;
  }

  return { partialPath: partialCheck.resolved, savedSetupTurns };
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
