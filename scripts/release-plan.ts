/**
 * Decides what the release workflow does for the current commit on `main`.
 *
 *   release  tag vX.Y.Z does not exist: tag this commit and publish it
 *   publish  the tag is already on this commit but npm lacks the version: finish an interrupted release
 *   none     the version was already released (a merge without a version bump)
 *
 * Anything inconsistent throws, so the workflow fails instead of guessing.
 */
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';

export type ReleaseAction = 'release' | 'publish' | 'none';

export interface ReleaseState {
  version: string;
  headSha: string;
  /** Tag name to the commit it points at. */
  tags: ReadonlyMap<string, string>;
  npmVersions: readonly string[];
}

const VERSION_PATTERN = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

function parseVersion(version: string): number[] | undefined {
  return VERSION_PATTERN.exec(version)?.slice(1).map(Number);
}

function isNewer(a: number[], b: number[]): boolean {
  const i = a.findIndex((part, index) => part !== b[index]);
  return i !== -1 && a[i] > b[i];
}

export function planRelease({ version, headSha, tags, npmVersions }: ReleaseState): { action: ReleaseAction; reason: string } {
  const parsed = parseVersion(version);
  if (!parsed) throw new Error('package.json version must be plain X.Y.Z.');

  const tag = `v${version}`;
  const onNpm = npmVersions.includes(version);
  const taggedSha = tags.get(tag);

  if (taggedSha !== undefined) {
    if (onNpm) return { action: 'none', reason: `${tag} is already released.` };
    if (taggedSha === headSha) return { action: 'publish', reason: `${tag} is tagged here but not on npm.` };
    throw new Error(
      `${tag} is tagged on ${taggedSha} but is not on npm. Re-run all jobs of the release run for that commit, or bump the version.`,
    );
  }
  if (onNpm) throw new Error(`${version} is on npm but has no ${tag} tag. Bump the version.`);

  const released = [...npmVersions, ...[...tags.keys()].map((name) => name.replace(/^v/, ''))];
  for (const other of released) {
    const otherParsed = parseVersion(other);
    if (otherParsed && !isNewer(parsed, otherParsed)) {
      throw new Error(`${version} is not newer than ${other}, which is already released.`);
    }
  }
  return { action: 'release', reason: `${tag} is a new version.` };
}

/** Parses `git ls-remote --tags`. The peeled `^{}` line of an annotated tag names the commit, so it wins. */
export function parseRemoteTags(output: string): Map<string, string> {
  const tags = new Map<string, string>();
  const peeled = new Map<string, string>();
  for (const line of output.split('\n')) {
    const match = /^([0-9a-f]{40,64})\trefs\/tags\/(.+?)(\^\{\})?$/.exec(line);
    if (match) (match[3] ? peeled : tags).set(match[2], match[1]);
  }
  return new Map([...tags, ...peeled]);
}

function main(): void {
  const run = (command: string, args: string[]): string => execFileSync(command, args, { encoding: 'utf8' });
  const pkg = JSON.parse(fs.readFileSync('package.json', 'utf8')) as { name: string; version: string };
  const npmVersions = [JSON.parse(run('npm', ['view', pkg.name, 'versions', '--json'])) as string | string[]].flat();

  const { action, reason } = planRelease({
    version: pkg.version,
    headSha: run('git', ['rev-parse', 'HEAD']).trim(),
    tags: parseRemoteTags(run('git', ['ls-remote', '--tags', 'origin'])),
    npmVersions,
  });

  console.log(`${action}: ${reason}`);
  if (process.env.GITHUB_OUTPUT) {
    fs.appendFileSync(process.env.GITHUB_OUTPUT, `action=${action}\nversion=${pkg.version}\n`);
  }
  if (process.env.GITHUB_STEP_SUMMARY) {
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `**${action}**: ${reason}\n`);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
