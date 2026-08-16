import { chmod, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';

import { afterEach, describe, expect, it } from 'vitest';

import { extractRepoCallGraph } from '../../src/context/relational/extractor/slither-overlay.js';

describe('Slither overlay target isolation', () => {
  let root = '';

  afterEach(async () => {
    if (root) await rm(root, { recursive: true, force: true });
    root = '';
  });

  it('captures printer output in scratch space instead of mutating the audited repo', async () => {
    root = await mkdtemp(join(tmpdir(), 'argus-slither-overlay-'));
    const repo = join(root, 'repo');
    const fakeSlither = join(root, 'slither');
    await mkdir(repo, { recursive: true });
    await writeFile(join(repo, 'foundry.toml'), '[profile.default]\nsrc = "src"\n', 'utf-8');
    await writeFile(fakeSlither, [
      '#!/usr/bin/env bash',
      'if [ "$1" = "--version" ]; then echo "fake-slither"; exit 0; fi',
      'printf "digraph { \\"1_A.f()\\" -> \\"1_A.g()\\" }\\n" > call-graph.dot',
      '',
    ].join('\n'), 'utf-8');
    await chmod(fakeSlither, 0o755);

    const result = await extractRepoCallGraph({ repoRoot: repo, slitherPath: fakeSlither });

    expect(result.succeeded).toBe(true);
    expect((await readdir(repo)).filter((name) => name.endsWith('.dot'))).toEqual([]);
    expect(await readFile(join(repo, 'foundry.toml'), 'utf-8')).toContain('src = "src"');
  });
});
