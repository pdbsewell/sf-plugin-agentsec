import assert from 'node:assert/strict';
import fs from 'node:fs';
import { describe, it } from 'node:test';
import { parseRemoteTags, planRelease } from '../scripts/release-plan.ts';

const HEAD = 'a'.repeat(40);
const OLDER = 'b'.repeat(40);
const released = { headSha: HEAD, tags: new Map([['v0.2.7', OLDER]]), npmVersions: ['0.0.0-stage', '0.2.7'] };

describe('release plan', () => {
  it('does nothing when the version was already released', () => {
    assert.equal(planRelease({ ...released, version: '0.2.7' }).action, 'none');
  });

  it('releases a version bump, comparing parts as numbers', () => {
    assert.equal(planRelease({ ...released, version: '0.2.8' }).action, 'release');
    assert.equal(planRelease({ ...released, version: '0.2.10' }).action, 'release');
    assert.equal(planRelease({ ...released, version: '1.0.0' }).action, 'release');
  });

  it('finishes a release whose tag was created on this commit but never published', () => {
    const tags = new Map([...released.tags, ['v0.2.8', HEAD]]);
    assert.equal(planRelease({ ...released, tags, version: '0.2.8' }).action, 'publish');
  });

  it('refuses an unpublished tag that points at another commit', () => {
    const tags = new Map([...released.tags, ['v0.2.8', OLDER]]);
    assert.throws(() => planRelease({ ...released, tags, version: '0.2.8' }), /not on npm/);
  });

  it('refuses a version that is on npm without a tag', () => {
    assert.throws(() => planRelease({ ...released, npmVersions: ['0.2.7', '0.2.8'], version: '0.2.8' }), /no v0\.2\.8 tag/);
  });

  it('refuses versions that are older or not plain X.Y.Z', () => {
    assert.throws(() => planRelease({ ...released, version: '0.2.6' }), /not newer/);
    for (const version of ['0.3.0-beta.1', '0.3', '0.3.0\naction=release', '$(id)']) {
      assert.throws(() => planRelease({ ...released, version }), /plain X\.Y\.Z/);
    }
  });

  it('resolves annotated tags to their commit', () => {
    const tags = parseRemoteTags(
      `${OLDER}\trefs/tags/v0.2.7\n${HEAD}\trefs/tags/v0.2.7^{}\n${OLDER}\trefs/tags/v0.1.1\n`,
    );
    assert.deepEqual([...tags], [['v0.2.7', HEAD], ['v0.1.1', OLDER]]);
  });
});

describe('release version', () => {
  it('is the same in every file that carries it', () => {
    const json = (file: string) => JSON.parse(fs.readFileSync(file, 'utf8'));
    const { version } = json('package.json');
    const lock = json('package-lock.json');
    assert.equal(lock.version, version, 'package-lock.json');
    assert.equal(lock.packages[''].version, version, 'package-lock.json root package');
    assert.equal(json('oclif.manifest.json').version, version, 'oclif.manifest.json');
    const manual = fs.readFileSync('docs/MANUAL.md', 'utf8');
    assert.equal(/^> \*\*Version:\*\* (\S+)/m.exec(manual)?.[1], version, 'docs/MANUAL.md header');
  });
});
