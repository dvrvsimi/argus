import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { audit } from '../../src/orchestrator-v2.js';

const roots: string[] = [];

afterEach(async () => {
  for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true });
});

describe('target execution preflight', () => {
  it('fails on the missing sealed execution manifest before provider preflight or target inspection', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'argus-execution-preflight-'));
    roots.push(repo);

    await expect(audit(repo, join(repo, 'report.md'), {
      allowTargetExecution: true,
      memoryMode: 'off',
    })).rejects.toThrow(/requires an explicit --execution-manifest/u);
  });
});
