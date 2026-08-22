import { describe, expect, it, vi } from 'vitest';

import { runPostRunMemoryIndexing } from '../../src/memory/post-run-indexing.js';
import { createPostRunMemoryWriter } from '../../src/memory/store.js';
import type { VerdictStore } from '../../src/feedback/store.js';

const candidate = {
  id: 'CAND-SYNTHETIC',
  status: 'needs-context',
  hypothesis: 'synthetic hypothesis',
  nextProbe: 'synthetic local check',
};

const finding = {
  id: 'FIND-SYNTHETIC',
  type: 'synthetic',
  severity: 'low',
  falsification: { status: 'needs-context' },
};

function blackboard() {
  return {
    target: '/tmp/synthetic-target',
    last_audit_ids: ['audit-synthetic'],
    survivors: [],
    still_smells: ['one'],
    falsified: [],
    runtime_dependencies: ['one'],
    severity_risks: [],
    duplicate_risks: [],
    next_run_focus: [],
    updated_at: new Date(0).toISOString(),
  };
}

describe('post-run memory indexing', () => {
  it('exposes a storage-only capability with no retrieval or policy surface', () => {
    const writer = createPostRunMemoryWriter(false);
    expect(Object.keys(writer)).toEqual(['syncFromReports']);
    expect('retrieveForHunt' in writer).toBe(false);
    expect('retrieveForFalsification' in writer).toBe(false);
    expect('derivePolicy' in writer).toBe(false);
    expect(Object.isFrozen(writer)).toBe(true);
  });
  it('skips every store when indexing is disabled', async () => {
    const updateBlackboardFromAudit = vi.fn();
    const syncFromReports = vi.fn();
    const result = await runPostRunMemoryIndexing({
      enabled: false,
      auditId: 'audit-synthetic',
      target: '/tmp/synthetic-target',
      candidates: [candidate],
      findings: [finding],
      attackMemoryStore: { updateBlackboardFromAudit },
      storageMemoryStore: { syncFromReports },
      verdictStore: {} as VerdictStore,
      log: vi.fn(),
    });

    expect(result).toEqual({ blackboardUpdated: false, reportMemorySynced: false, warnings: [] });
    expect(updateBlackboardFromAudit).not.toHaveBeenCalled();
    expect(syncFromReports).not.toHaveBeenCalled();
  });

  it('reports indexing failures without rejecting a completed audit', async () => {
    const log = vi.fn();
    const result = await runPostRunMemoryIndexing({
      enabled: true,
      auditId: 'audit-synthetic',
      target: '/tmp/synthetic-target',
      candidates: [candidate],
      findings: [finding],
      attackMemoryStore: {
        updateBlackboardFromAudit: vi.fn(async () => { throw new Error('synthetic blackboard failure'); }),
      },
      storageMemoryStore: {
        syncFromReports: vi.fn(async () => { throw new Error('synthetic report-memory failure'); }),
      },
      verdictStore: {} as VerdictStore,
      log,
    });

    expect(result).toMatchObject({ blackboardUpdated: false, reportMemorySynced: false });
    expect(result.warnings).toEqual([
      'Blackboard indexing failed: synthetic blackboard failure',
      'Report-memory indexing failed: synthetic report-memory failure',
    ]);
    expect(log).toHaveBeenCalledWith(expect.stringContaining('[MEMORY][WARNING]'));
  });

  it('keeps successful indexes distinct from a sibling maintenance failure', async () => {
    const result = await runPostRunMemoryIndexing({
      enabled: true,
      auditId: 'audit-synthetic',
      target: '/tmp/synthetic-target',
      candidates: [candidate],
      findings: [finding],
      attackMemoryStore: { updateBlackboardFromAudit: vi.fn(async () => blackboard()) },
      storageMemoryStore: {
        syncFromReports: vi.fn(async () => { throw new Error('sync unavailable'); }),
      },
      verdictStore: {} as VerdictStore,
      log: vi.fn(),
    });

    expect(result.blackboardUpdated).toBe(true);
    expect(result.reportMemorySynced).toBe(false);
    expect(result.warnings).toEqual(['Report-memory indexing failed: sync unavailable']);
  });
});
