import { mkdtemp, readFile, rm, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';

import { afterEach, describe, expect, it } from 'vitest';

import { CircuitBreaker } from '../../src/breaker/rules.js';
import { VerdictStore } from '../../src/feedback/store.js';
import type { Verdict } from '../../src/feedback/verdicts.js';

function verdict(overrides: Partial<Verdict> = {}): Verdict {
  return {
    finding_id: 'F-1',
    audit_id: 'audit-1',
    trace_id: 'trace-1',
    status: 'pending',
    timestamp: '2026-06-20T00:00:00.000Z',
    finding_type: 'accounting-error',
    ...overrides,
  };
}

describe('verdict store concurrency', () => {
  let dir = '';

  afterEach(async () => {
    if (dir) await rm(dir, { recursive: true, force: true });
    dir = '';
  });

  it('does not lose concurrent writes from separate store instances', async () => {
    dir = await mkdtemp(join(tmpdir(), 'argus-verdicts-'));
    const storePath = join(dir, 'verdicts.json');

    const left = new VerdictStore(storePath);
    const right = new VerdictStore(storePath);

    await Promise.all([
      left.addVerdict(verdict({ finding_id: 'F-left', status: 'false_positive' })),
      right.addVerdict(verdict({ finding_id: 'F-right', status: 'accepted' })),
    ]);

    const loaded = await new VerdictStore(storePath).getVerdicts();
    expect(loaded.map((entry) => entry.finding_id).sort()).toEqual(['F-left', 'F-right']);
  });

  it('serializes a burst of independent writers without transient lock failures', async () => {
    dir = await mkdtemp(join(tmpdir(), 'argus-verdicts-burst-'));
    const storePath = join(dir, 'verdicts.json');

    await Promise.all(Array.from({ length: 24 }, (_, index) =>
      new VerdictStore(storePath).addVerdict(verdict({
        finding_id: `F-${index}`,
        audit_id: `audit-${index}`,
      })),
    ));

    const loaded = await new VerdictStore(storePath).getVerdicts();
    expect(loaded).toHaveLength(24);
  });

  it('refuses to replace malformed verdict history when adding a verdict', async () => {
    dir = await mkdtemp(join(tmpdir(), 'argus-verdicts-corrupt-'));
    const storePath = join(dir, 'verdicts.json');
    const malformed = '{"finding_id":"truncated"';
    await writeFile(storePath, malformed, 'utf-8');

    await expect(
      new VerdictStore(storePath).addVerdict(verdict({ finding_id: 'F-new' })),
    ).rejects.toThrow(/refusing to replace existing history/i);
    expect(await readFile(storePath, 'utf-8')).toBe(malformed);
  });

  it('refuses to rewrite a verdict array containing invalid entries', async () => {
    dir = await mkdtemp(join(tmpdir(), 'argus-verdicts-invalid-entry-'));
    const storePath = join(dir, 'verdicts.json');
    const malformed = JSON.stringify([verdict(), { finding_id: 'missing-required-fields' }]);
    await writeFile(storePath, malformed, 'utf-8');

    await expect(
      new VerdictStore(storePath).addVerdict(verdict({ finding_id: 'F-new' })),
    ).rejects.toThrow(/invalid entry at index 1/i);
    expect(await readFile(storePath, 'utf-8')).toBe(malformed);
  });
});

describe('circuit breaker verdict semantics', () => {
  it('does not treat bounty rejection as a false-positive verdict', async () => {
    const breaker = new CircuitBreaker({ minSamples: 1, maxFPRate: 0.5, maxConsecutiveRejections: 1 });
    const store = {
      getVerdicts: async () => [
        verdict({ status: 'rejected', finding_type: 'access-control' }),
        verdict({
          finding_id: 'F-2',
          audit_id: 'audit-2',
          status: 'accepted',
          finding_type: 'access-control',
        }),
      ],
    } as VerdictStore;

    await breaker.refresh(store);

    const state = breaker.getState('access-control');
    expect(state?.total_rejections).toBe(0);
    expect(state?.total_confirmations).toBe(1);
    expect(state?.status).toBe('active');
  });
});
