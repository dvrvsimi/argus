import { mkdtemp, rm } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { afterEach, describe, expect, it } from 'vitest';

import {
  AttackMemoryStore,
  formatAttackMemoryContext,
  type AttackMemoryRetrieval,
} from '../../src/memory/attack-memory.js';

describe('attack memory', () => {
  let testRuntimeRoot: string | undefined;

  afterEach(async () => {
    delete process.env.ARGUS_RUNTIME_ROOT;
    if (testRuntimeRoot) await rm(testRuntimeRoot, { recursive: true, force: true });
    testRuntimeRoot = undefined;
  });

  it('formats actionable attack memory sections for hunter injection', () => {
    const context = formatAttackMemoryContext({
      blackboard: {
        target: '/tmp/protocol',
        last_audit_ids: ['audit-1'],
        survivors: [],
        still_smells: ['CAND-1: held balance may be counted as bridgeable'],
        falsified: ['OLD-1: direct replay blocked by version check'],
        runtime_dependencies: ['CAND-1: needs live bridge validation'],
        severity_risks: ['CAND-1: medium'],
        duplicate_risks: [],
        next_run_focus: ['CAND-1: force held balance then call bridge'],
        updated_at: '2026-05-04T00:00:00.000Z',
      },
      stillSmells: [{
        smell_id: 'smell-1',
        target: '/tmp/protocol',
        protocol_id: 'protocol',
        surface: 'Vault.sol',
        concepts: ['usable-balance'],
        hypothesis: 'held balance is accepted as bridgeable balance',
        why_it_still_smells: 'guard checks total instead of free',
        last_probe: 'local simulator only',
        next_probe: 'force held balance then call the bridge path',
        status: 'needs-context',
        priority: 0.9,
        sources: ['manual-run/example.md'],
        last_seen_at: '2026-05-04T00:00:00.000Z',
      }],
      attackPatterns: [{
        pattern_id: 'pattern-1',
        title: 'Accounting balance used as spendable balance',
        root_cause_shape: 'guard uses total instead of free balance',
        concepts: ['usable-balance'],
        surfaces: [],
        chains: ['evm'],
        required_conditions: [],
        failure_invariant: 'guard must check the balance class consumed by the sink',
        example_probes: ['compare total/free'],
        severity_notes: 'principal freeze is stronger than yield loss',
        sources: ['seed'],
        weight: 0.9,
        last_seen_at: '2026-05-04T00:00:00.000Z',
      }],
      probeRecipes: [{
        recipe_id: 'recipe-1',
        concepts: ['usable-balance'],
        goal: 'Compare total and available balances',
        setup: 'Seed held balance only',
        actions: ['call bridge'],
        assertions: ['bridge must not debit local liabilities'],
        fuzz_dimensions: [],
        live_runtime_required: true,
        strengthens_if: 'debit occurs with no deliverable balance',
        falsifies_if: 'runtime rejects the transition',
        sources: ['seed'],
        weight: 0.9,
        last_seen_at: '2026-05-04T00:00:00.000Z',
      }],
      candidateLedger: [{
        candidate_id: 'candidate-1',
        target: '/tmp/protocol',
        protocol_id: 'protocol',
        audit_ids: ['audit-1'],
        type: 'usable-balance',
        status: 'needs-context',
        file: 'Vault.sol',
        concepts: ['usable-balance'],
        hypothesis: 'held balance is accepted as bridgeable balance',
        controlled_variables: ['held amount'],
        evidence: 'guard reads total',
        poc_status: 'partial',
        fuzz_status: 'unknown',
        runtime_status: 'needs-live-validation',
        next_probe: 'force held balance then call bridge',
        sources: ['reports/audit.json'],
        history: [{ audit_id: 'audit-1', status: 'needs-context', timestamp: '2026-05-04T00:00:00.000Z' }],
        last_seen_at: '2026-05-04T00:00:00.000Z',
      }],
      falsifications: [{
        falsification_id: 'false-1',
        target: '/tmp/protocol',
        protocol_id: 'protocol',
        candidate_or_finding_id: 'OLD-1',
        type: 'stale-replay',
        file: 'Vault.sol',
        concepts: ['shared-accounting'],
        reason: 'version check rejects stale state',
        invariant_that_held: 'current hash must match',
        assumptions_checked: ['static review'],
        remaining_untested: 'runtime ordering',
        mutation_guidance: 'try a different state transition',
        sources: ['reports/audit.json'],
        last_seen_at: '2026-05-04T00:00:00.000Z',
      }],
      runtimeAssumptions: [],
      severityRules: [],
      duplicateRisks: [],
    } satisfies AttackMemoryRetrieval);

    expect(context).toContain('<argus_attack_memory>');
    expect(context).toContain('<candidate_ledger>');
    expect(context).toContain('<must_continue_smells>');
    expect(context).toContain('<probe_recipes>');
    expect(context).toContain('<nearby_falsifications>');
    expect(context).toContain('<required_candidate_output>');
  });

  it('persists per-target blackboard state and removes resolved smells', async () => {
    testRuntimeRoot = await mkdtemp(join(tmpdir(), 'argus-attack-memory-'));
    process.env.ARGUS_RUNTIME_ROOT = testRuntimeRoot;
    const store = new AttackMemoryStore();
    const target = '/tmp/argus-attack-memory-unit-target';

    await store.updateBlackboardFromAudit({
      auditId: 'unit-audit-1',
      target,
      candidates: [{
        id: 'CAND-UNIT',
        status: 'needs-context',
        severityGuess: 'medium',
        hypothesis: 'async bridge debit happens before delivery finality',
        nextProbe: 'live-runtime bridge delivery failure probe',
        runtimeDependency: 'external bridge runtime',
      }],
      findings: [],
    });

    const resolved = await store.updateBlackboardFromAudit({
      auditId: 'unit-audit-2',
      target,
      candidates: [{
        id: 'CAND-UNIT',
        status: 'falsified',
        hypothesis: 'async bridge debit happens before delivery finality',
        nextProbe: 'live-runtime bridge delivery failure probe',
      }],
      findings: [{
        id: 'FIND-OLD',
        type: 'stale-replay',
        severity: 'medium',
        falsification: { status: 'disproved' },
      }],
    });

    expect(resolved.still_smells.some((item) => item.includes('CAND-UNIT'))).toBe(false);
    expect(resolved.runtime_dependencies.some((item) => item.includes('CAND-UNIT'))).toBe(false);
    expect(resolved.falsified.some((item) => item.includes('CAND-UNIT'))).toBe(true);
    expect(resolved.falsified.some((item) => item.includes('FIND-OLD'))).toBe(true);

    const loaded = await store.loadBlackboard(target);
    expect(loaded?.last_audit_ids[0]).toBe('unit-audit-2');
  });
});
