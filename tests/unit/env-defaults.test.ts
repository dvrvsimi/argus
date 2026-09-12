import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

import { envNonNegativeInt, envNonNegativeNumber, envPositiveInt } from '../../src/utils/env.js';
import { topKByRelevance } from '../../src/memory/relevance-scorer.js';
import { MemoryStore } from '../../src/memory/store.js';
import { AttackMemoryStore } from '../../src/memory/attack-memory.js';
import { VerdictStore } from '../../src/feedback/store.js';

let tempDir: string | undefined;

afterEach(async () => {
  delete process.env.ARGUS_ENV_TEST;
  delete process.env.ARGUS_ENV_POSITIVE_INT_TEST;
  delete process.env.ARGUS_MEMORY_TOP_K;
  delete process.env.ARGUS_RUNTIME_ROOT;
  if (tempDir) await rm(tempDir, { recursive: true, force: true });
  tempDir = undefined;
});

describe('numeric environment defaults', () => {
  it('preserves an explicit zero for non-negative settings', () => {
    process.env.ARGUS_ENV_TEST = '0';
    expect(envNonNegativeInt('ARGUS_ENV_TEST')).toBe(0);
    expect(envNonNegativeNumber('ARGUS_ENV_TEST')).toBe(0);
    expect(envPositiveInt('ARGUS_ENV_TEST')).toBeUndefined();
  });

  it('does not turn a positive fraction into an invalid zero integer', () => {
    process.env.ARGUS_ENV_POSITIVE_INT_TEST = '0.5';
    expect(envPositiveInt('ARGUS_ENV_POSITIVE_INT_TEST')).toBeUndefined();
    process.env.ARGUS_ENV_POSITIVE_INT_TEST = '1.9';
    expect(envPositiveInt('ARGUS_ENV_POSITIVE_INT_TEST')).toBe(1);
  });

  it('allows ARGUS_MEMORY_TOP_K=0 to disable finding-memory injection', () => {
    process.env.ARGUS_MEMORY_TOP_K = '0';
    const memory = {
      record_id: 'r', audit_id: 'a', finding_id: 'f', target: '/repo', protocol_id: 'p',
      protocol_type: 'vault', chain: 'evm', type: 'accounting', severity: 'high', hunter: 'h',
      surface_families: [], evidence_classes: [], description: 'x', root_cause_key: 'x', file: 'A.sol',
      timestamp: new Date(0).toISOString(), excluded: false,
    } as Parameters<typeof topKByRelevance>[0][number];
    expect(topKByRelevance([memory], {
      protocolId: undefined,
      protocolType: undefined,
      surfaceFamilies: [],
    })).toEqual([]);
  });

  it('excludes learned history but preserves built-in knowledge in clean-room mode', async () => {
    const store = new MemoryStore(false);
    const retrieval = await store.retrieveForHunt({ chain: 'evm' });
    expect(retrieval.lessons).toEqual([]);
    expect(retrieval.findings).toEqual([]);
    expect(retrieval.hunterStats).toEqual([]);
    expect(retrieval.auditBankCases.exploitPatterns.length).toBeGreaterThan(0);
    expect((await store.derivePolicy({ chain: 'evm' })).policy.suppressedHunters).toEqual([]);

    const attackMemory = await new AttackMemoryStore(false).retrieve({
      chain: 'evm',
      text: 'vault accounting oracle bridge',
    });
    expect(attackMemory.attackPatterns.length).toBeGreaterThan(0);
    expect(attackMemory.candidateLedger).toEqual([]);
    expect(attackMemory.blackboard).toBeUndefined();
  });

  it('does not learn negative policy from eligibility-gate rejections', async () => {
    tempDir = await mkdtemp(join(tmpdir(), 'argus-memory-gate-'));
    process.env.ARGUS_RUNTIME_ROOT = tempDir;
    const memoryPath = join(tempDir, 'data', 'memory');
    await mkdir(memoryPath, { recursive: true });
    const records = [1, 2].map((index) => ({
      record_id: `r-${index}`, audit_id: `a-${index}`, finding_id: `f-${index}`,
      target: '/synthetic', protocol_id: 'synthetic', protocol_type: 'vault', chain: 'evm',
      type: 'accounting', severity: 'medium', description: 'synthetic out of scope warning',
      file: 'Synthetic.sol', hunter: 'accounting-invariants', root_cause_key: 'same-root',
      surface_families: ['vault'], evidence_classes: ['implementation'],
      falsification_status: index === 1 ? 'gate-rejected' : 'failed-validation',
      excluded: false, timestamp: new Date(index).toISOString(),
    }));
    await writeFile(join(memoryPath, 'findings.ndjson'), records.map((record) => JSON.stringify(record)).join('\n'));

    const adjustment = await new MemoryStore(true, false).derivePolicy({
      chain: 'evm', protocolType: 'vault', surfaceFamilies: ['vault'], evidenceClasses: ['implementation'],
    });
    expect(adjustment.reasons).not.toContain(expect.stringContaining('scope/evidence mismatch cluster'));
  });

  it('accepts an explicit verdict-store path without ambient configuration', async () => {
    tempDir = await mkdtemp(join(tmpdir(), 'argus-verdict-store-'));
    const storePath = join(tempDir, 'verdicts.json');
    const store = new VerdictStore(storePath);
    await store.addVerdict({
      finding_id: 'F-1', audit_id: 'A-1', trace_id: 'T-1', status: 'false_positive',
      reason: 'test', timestamp: new Date(0).toISOString(),
    });
    expect(JSON.parse(await readFile(storePath, 'utf-8'))).toHaveLength(1);
  });
});
