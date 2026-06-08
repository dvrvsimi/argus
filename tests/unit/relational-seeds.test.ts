import { describe, expect, it } from 'vitest';

import { buildRelationalSeeds } from '../../src/memory/relational-seeds.js';
import type { MemoryFindingRecord, MemoryStore } from '../../src/memory/store.js';
import type { RelationalGraph } from '../../src/types/index.js';
import { emptyGraph } from '../../src/context/relational-extract.js';

function makeGraph(): RelationalGraph {
  const g = emptyGraph('merged');
  // Two functions in two contracts, in the same file. Plus a function in
  // a different file (out-of-scope for the FP).
  g.nodes.set('packages/contracts/Vault.sol::Vault', {
    id: 'packages/contracts/Vault.sol::Vault',
    file: 'packages/contracts/Vault.sol',
    contract: 'Vault',
    name: 'Vault',
    kind: 'contract',
    line: 1,
  });
  g.nodes.set('packages/contracts/Vault.sol::Vault::deposit(uint256)', {
    id: 'packages/contracts/Vault.sol::Vault::deposit(uint256)',
    file: 'packages/contracts/Vault.sol',
    contract: 'Vault',
    name: 'deposit',
    kind: 'function',
    line: 10,
    signature: 'deposit(uint256)',
  });
  g.nodes.set('packages/contracts/Vault.sol::Vault::withdraw(uint256)', {
    id: 'packages/contracts/Vault.sol::Vault::withdraw(uint256)',
    file: 'packages/contracts/Vault.sol',
    contract: 'Vault',
    name: 'withdraw',
    kind: 'function',
    line: 22,
    signature: 'withdraw(uint256)',
  });
  g.nodes.set('packages/contracts/Other.sol::Other::foo()', {
    id: 'packages/contracts/Other.sol::Other::foo()',
    file: 'packages/contracts/Other.sol',
    contract: 'Other',
    name: 'foo',
    kind: 'function',
    line: 5,
    signature: 'foo()',
  });
  return g;
}

function makeRecord(overrides: Partial<MemoryFindingRecord> = {}): MemoryFindingRecord {
  return {
    record_id: 'r1',
    audit_id: 'a1',
    finding_id: 'f1',
    timestamp: '2026-05-01T00:00:00.000Z',
    target: '/tmp/repo',
    protocol_id: 'graph-horizon',
    protocol_type: 'graph-horizon',
    chain: 'evm',
    type: 'reentrancy',
    severity: 'high',
    description: 'desc',
    file: 'packages/contracts/Vault.sol',
    surface_families: ['vault'],
    evidence_classes: ['implementation'],
    excluded: false,
    ...overrides,
  };
}

function makeStore(records: MemoryFindingRecord[]): MemoryStore {
  // Cast to MemoryStore — only `findingsForTarget` is consumed by the
  // seeds builder, so we can stub the API surface.
  return {
    findingsForTarget: async (target: string) =>
      records.filter((r) => r.target === target),
  } as unknown as MemoryStore;
}

describe('buildRelationalSeeds', () => {
  it('returns empty seeds when disabled', async () => {
    const result = await buildRelationalSeeds(makeStore([]), makeGraph(), {
      target: '/tmp/repo',
      disabled: true,
    });
    expect(result.seeds.confirmedFindings.size).toBe(0);
    expect(result.seeds.notABugLocations.size).toBe(0);
  });

  it('returns empty seeds when no records match target', async () => {
    const result = await buildRelationalSeeds(makeStore([]), makeGraph(), {
      target: '/tmp/repo',
    });
    expect(result.seeds.confirmedFindings.size).toBe(0);
    expect(result.seeds.notABugLocations.size).toBe(0);
  });

  it('boosts confirmed true-positive verdicts at function granularity', async () => {
    const records = [makeRecord({
      verdict_status: 'true_positive',
      root_cause_key: 'reentrancy::packages/contracts/Vault.sol::deposit::cross-contract-callhook',
    })];
    const result = await buildRelationalSeeds(makeStore(records), makeGraph(), {
      target: '/tmp/repo',
    });
    expect(result.seeds.confirmedFindings.has('packages/contracts/Vault.sol::Vault::deposit')).toBe(true);
    expect(result.stats.confirmedRecords).toBe(1);
  });

  it('suppresses explicit false-positive verdicts', async () => {
    const records = [makeRecord({
      verdict_status: 'false_positive',
      root_cause_key: 'reentrancy::packages/contracts/Vault.sol::withdraw::missing-reentrancy-guard',
    })];
    const result = await buildRelationalSeeds(makeStore(records), makeGraph(), {
      target: '/tmp/repo',
    });
    expect(result.seeds.notABugLocations.has('packages/contracts/Vault.sol::Vault::withdraw')).toBe(true);
    expect(result.stats.suppressedRecords).toBe(1);
  });

  it('treats auto-falsifier "confirmed" as boost when no human verdict', async () => {
    const records = [makeRecord({
      falsification_status: 'confirmed',
      root_cause_key: 'x::packages/contracts/Vault.sol::deposit::y',
    })];
    const result = await buildRelationalSeeds(makeStore(records), makeGraph(), {
      target: '/tmp/repo',
    });
    expect(result.seeds.confirmedFindings.size).toBe(1);
  });

  it('treats pre-deployment-regression as boost (real bug, undeployed)', async () => {
    const records = [makeRecord({
      falsification_status: 'pre-deployment-regression',
      root_cause_key: 'x::packages/contracts/Vault.sol::deposit::y',
    })];
    const result = await buildRelationalSeeds(makeStore(records), makeGraph(), {
      target: '/tmp/repo',
    });
    expect(result.seeds.confirmedFindings.size).toBe(1);
  });

  it('treats auto-falsifier "disproved" as suppress when no human verdict', async () => {
    const records = [makeRecord({
      falsification_status: 'disproved',
      root_cause_key: 'x::packages/contracts/Vault.sol::withdraw::y',
    })];
    const result = await buildRelationalSeeds(makeStore(records), makeGraph(), {
      target: '/tmp/repo',
    });
    expect(result.seeds.notABugLocations.size).toBe(1);
  });

  it('prefers human verdict over auto-falsifier status', async () => {
    const records = [makeRecord({
      verdict_status: 'true_positive',  // human says real
      falsification_status: 'disproved', // auto says fake
      root_cause_key: 'x::packages/contracts/Vault.sol::deposit::y',
    })];
    const result = await buildRelationalSeeds(makeStore(records), makeGraph(), {
      target: '/tmp/repo',
    });
    expect(result.seeds.confirmedFindings.size).toBe(1);
    expect(result.seeds.notABugLocations.size).toBe(0);
  });

  it('falls back to file-level prefix when function not in graph', async () => {
    const records = [makeRecord({
      verdict_status: 'true_positive',
      // Function name from root_cause_key does NOT match any graph node.
      root_cause_key: 'x::packages/contracts/Vault.sol::missingFunction::y',
    })];
    const result = await buildRelationalSeeds(makeStore(records), makeGraph(), {
      target: '/tmp/repo',
    });
    expect(result.seeds.confirmedFindings.has('packages/contracts/Vault.sol::')).toBe(true);
  });

  it('skips records whose file is not in the graph at all', async () => {
    const records = [makeRecord({
      verdict_status: 'true_positive',
      file: 'packages/contracts/UnknownFile.sol',
      root_cause_key: 'x::packages/contracts/UnknownFile.sol::foo::y',
    })];
    const result = await buildRelationalSeeds(makeStore(records), makeGraph(), {
      target: '/tmp/repo',
    });
    expect(result.seeds.confirmedFindings.size).toBe(0);
    expect(result.stats.skippedRecords).toBe(1);
  });

  it('ignores records for a different target', async () => {
    const records = [makeRecord({
      target: '/other/repo',
      verdict_status: 'true_positive',
      root_cause_key: 'x::packages/contracts/Vault.sol::deposit::y',
    })];
    const result = await buildRelationalSeeds(makeStore(records), makeGraph(), {
      target: '/tmp/repo',
    });
    expect(result.seeds.confirmedFindings.size).toBe(0);
  });

  it('handles records without root_cause_key by falling back to file-level prefix', async () => {
    const records = [makeRecord({
      verdict_status: 'true_positive',
      root_cause_key: undefined,
    })];
    const result = await buildRelationalSeeds(makeStore(records), makeGraph(), {
      target: '/tmp/repo',
    });
    expect(result.seeds.confirmedFindings.has('packages/contracts/Vault.sol::')).toBe(true);
  });

  it('aggregates multiple records into deduped prefix sets', async () => {
    const records = [
      makeRecord({
        record_id: 'a',
        verdict_status: 'true_positive',
        root_cause_key: 'x::packages/contracts/Vault.sol::deposit::v1',
      }),
      makeRecord({
        record_id: 'b',
        verdict_status: 'true_positive',
        root_cause_key: 'x::packages/contracts/Vault.sol::deposit::v2',
      }),
      makeRecord({
        record_id: 'c',
        falsification_status: 'disproved',
        root_cause_key: 'x::packages/contracts/Vault.sol::withdraw::v1',
      }),
    ];
    const result = await buildRelationalSeeds(makeStore(records), makeGraph(), {
      target: '/tmp/repo',
    });
    expect(result.seeds.confirmedFindings.size).toBe(1); // dedup
    expect(result.seeds.notABugLocations.size).toBe(1);
    expect(result.stats.confirmedRecords).toBe(2);
    expect(result.stats.suppressedRecords).toBe(1);
  });

  // Behavioral guard for the orchestrator-wiring fix: reports persist
  // `target: repoPath`, but acquired-code/Immunefi audits reassign
  // effectiveRepoPath to `${repoPath}/corpus`. Keying seeds on effectiveRepoPath
  // (the old bug) made findingsForTarget return [] and silently no-op the whole
  // memory→PageRank personalization. The seeds target MUST equal the persisted
  // repoPath. This proves the contract behaviorally (not via source-grep).
  it('resolves only when queried with the persisted repoPath, not the acquired-corpus path', async () => {
    const records = [makeRecord({
      target: '/abs/myrepo',
      verdict_status: 'true_positive',
      root_cause_key: 'x::packages/contracts/Vault.sol::deposit::y',
    })];
    const store = makeStore(records);

    const resolved = await buildRelationalSeeds(store, makeGraph(), { target: '/abs/myrepo' });
    expect(resolved.seeds.confirmedFindings.size).toBe(1);

    const mismatched = await buildRelationalSeeds(store, makeGraph(), { target: '/abs/myrepo/corpus' });
    expect(mismatched.seeds.confirmedFindings.size).toBe(0);
  });
});
