/**
 * Cross-platform Salesforce CLI (`sf`) executable resolver for `execFile` / `spawn`.
 *
 * Security design:
 *  - Always returns `{ command, prefixArgs }` suitable for `shell: false` execution so
 *    arbitrary conversational utterances or test arguments can NEVER be interpreted by
 *    `sh` or Windows `cmd.exe`.
 *  - On POSIX (`darwin`, `linux`), invokes `'sf'` directly.
 *  - On Windows (`win32`), locates native `sf.exe` on PATH first; if `sf` was installed
 *    via npm (`sf.cmd`), resolves `@salesforce/cli/bin/run.js` next to `sf.cmd` and invokes
 *    it directly via `process.execPath` (`node.exe`) with `shell: false`.
 */

import fs from 'node:fs';
import path from 'node:path';

export interface SfInvocation {
  command: string;
  args: string[];
}

let cachedWinResolution: { command: string; prefixArgs: string[] } | null = null;

export function resolveSfInvocation(
  sfArgs: string[],
  platform: NodeJS.Platform = process.platform,
  envPath: string = process.env.PATH ?? ''
): SfInvocation {
  if (platform !== 'win32') {
    return { command: 'sf', args: sfArgs };
  }

  if (cachedWinResolution && platform === process.platform && envPath === (process.env.PATH ?? '')) {
    return {
      command: cachedWinResolution.command,
      args: [...cachedWinResolution.prefixArgs, ...sfArgs],
    };
  }

  const pathMod = process.platform === 'win32' ? path.win32 : path;
  const delim = envPath.includes(';') ? ';' : pathMod.delimiter;
  const dirs = envPath.split(delim).filter(Boolean);

  // 1. Prefer native sf.exe installer binary (runs directly with shell: false)
  for (const dir of dirs) {
    const exeCandidate = pathMod.join(dir, 'sf.exe');
    if (fs.existsSync(exeCandidate)) {
      const resolved = { command: exeCandidate, prefixArgs: [] as string[] };
      if (platform === process.platform) cachedWinResolution = resolved;
      return { command: resolved.command, args: sfArgs };
    }
  }

  // 2. npm global install (`sf.cmd` next to `node_modules/@salesforce/cli/bin/run.js`)
  for (const dir of dirs) {
    const cmdCandidate = pathMod.join(dir, 'sf.cmd');
    if (!fs.existsSync(cmdCandidate)) continue;
    const runJsCandidates = [
      pathMod.join(dir, 'node_modules', '@salesforce', 'cli', 'bin', 'run.js'),
      pathMod.join(dir, '..', 'node_modules', '@salesforce', 'cli', 'bin', 'run.js'),
    ];
    for (const runJs of runJsCandidates) {
      if (fs.existsSync(runJs)) {
        const resolved = { command: process.execPath, prefixArgs: [runJs] };
        if (platform === process.platform) cachedWinResolution = resolved;
        return { command: resolved.command, args: [...resolved.prefixArgs, ...sfArgs] };
      }
    }
  }

  // Fallback to sf.exe on PATH
  return { command: 'sf.exe', args: sfArgs };
}
