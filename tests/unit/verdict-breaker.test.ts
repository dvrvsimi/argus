import { mkdtemp, readFile, rm, stat, writeFile } from 'fs/promises';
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

  it('rejects an invalid incoming verdict before creating or locking the store', async () => {
    dir = await mkdtemp(join(tmpdir(), 'argus-verdicts-invalid-input-'));
    const storePath = join(dir, 'verdicts.json');
    await expect(new VerdictStore(storePath).addVerdict({
      ...verdict(),
      timestamp: 'not-a-date',
    })).rejects.toThrow(/invalid verdict/i);
    await expect(stat(storePath)).rejects.toMatchObject({ code: 'ENOENT' });
  });

  it('refreshes already-loaded readers after another instance commits', async () => {
    dir = await mkdtemp(join(tmpdir(), 'argus-verdicts-refresh-'));
    const storePath = join(dir, 'verdicts.json');
    const reader = new VerdictStore(storePath);
    expect(await reader.getVerdicts()).toEqual([]);
    await new VerdictStore(storePath).addVerdict(verdict({ finding_id: 'F-external' }));
    expect((await reader.getVerdicts()).map((entry) => entry.finding_id)).toEqual(['F-external']);
  });

  it('publishes verdict history with private permissions', async () => {
    dir = await mkdtemp(join(tmpdir(), 'argus-verdicts-mode-'));
    const storePath = join(dir, 'verdicts.json');
    await new VerdictStore(storePath).addVerdict(verdict());
    expect((await stat(storePath)).mode & 0o777).toBe(0o600);
  });

  it('does not steal an expired-looking lease from a live local owner', async () => {
    dir = await mkdtemp(join(tmpdir(), 'argus-verdicts-live-lease-'));
    const storePath = join(dir, 'verdicts.json');
    const lockPath = `${storePath}.lock`;
    let clock = Date.now() + 100_000;
    await writeFile(lockPath, JSON.stringify({
      version: 1, token: 'live', pid: process.pid, hostname: 'unit-host',
      createdAt: 0, heartbeatAt: 0,
    }));
    const store = new VerdictStore(storePath, {
      now: () => clock,
      hostname: () => 'unit-host',
      isProcessAlive: () => true,
      sleep: async (ms) => { clock += ms; },
      lockTimeoutMs: 50,
      leaseDurationMs: 10,
    });
    await expect(store.addVerdict(verdict())).rejects.toThrow(/timed out acquiring/i);
    expect(JSON.parse(await readFile(lockPath, 'utf-8')).token).toBe('live');
  });

  it('recovers an expired lease whose local owner is dead', async () => {
    dir = await mkdtemp(join(tmpdir(), 'argus-verdicts-dead-lease-'));
    const storePath = join(dir, 'verdicts.json');
    await writeFile(`${storePath}.lock`, JSON.stringify({
      version: 1, token: 'dead', pid: 999_999, hostname: 'unit-host',
      createdAt: 0, heartbeatAt: 0,
    }));
    const store = new VerdictStore(storePath, {
      now: () => Date.now() + 100_000,
      hostname: () => 'unit-host',
      isProcessAlive: () => false,
      leaseDurationMs: 10,
    });
    await store.addVerdict(verdict({ finding_id: 'F-recovered' }));
    expect((await store.getVerdicts())[0].finding_id).toBe('F-recovered');
  });

  it('repairs only on explicit request and quarantines the original', async () => {
    dir = await mkdtemp(join(tmpdir(), 'argus-verdicts-repair-'));
    const storePath = join(dir, 'verdicts.json');
    await writeFile(storePath, JSON.stringify([verdict(), { finding_id: 'invalid' }]), 'utf-8');
    const store = new VerdictStore(storePath);
    await expect(store.getVerdicts()).rejects.toThrow(/invalid entry/i);
    const repaired = await store.repair();
    expect(repaired).toMatchObject({ repaired: true, retained: 1, discarded: 1 });
    expect(repaired.quarantinePath).toBeTruthy();
    expect((await store.getVerdicts()).map((entry) => entry.finding_id)).toEqual(['F-1']);
    expect(await readFile(repaired.quarantinePath!, 'utf-8')).toContain('invalid');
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
