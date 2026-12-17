/**
 * Shared CLI flag definitions and usage-error helper (exit code 2).
 */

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
 * Creates a usage/configuration SfError with exitCode = 2 so CI pipelines can
 * distinguish broken CLI invocations/config from failed security gates (exit 1).
 */
export function usageError(message: string, name = 'UsageError'): SfError {
  const err = new SfError(message, name);
  err.exitCode = 2;
  return err;
}
