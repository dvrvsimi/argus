import { mkdtemp, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import {
  appendManualReviewUnit,
  createManualReviewCheckpoint,
  loadLatestManualReviewCheckpoint,
  manualReviewCheckpointHash,
  persistManualReviewCheckpoint,
  verifyManualReviewCheckpoint,
  type ManualReviewCheckpoint,
  type ManualReviewUnitResult,
} from '../../src/manual/manual-review-checkpoint.js';

const roots: string[] = [];
const sourceBundleIdentity = 'a'.repeat(64);

function unit(
  checkpoint: ManualReviewCheckpoint,
  overrides: Partial<ManualReviewUnitResult> = {},
): ManualReviewUnitResult {
  return {
    schemaVersion: 1,
    auditId: checkpoint.auditId,
    sourceBundleIdentity: checkpoint.sourceBundleIdentity,
    baseCheckpointSha256: checkpoint.checkpointSha256,
    unitId: checkpoint.remainingUnitIds[0],
    coverageStatus: 'complete',
    inspectedLocations: [{
      file: 'src/Synthetic.sol',
      functions: ['settle(uint256)'],
      evidenceHandleIds: ['synthetic-evidence'],
    }],
    candidates: [],
    disprovedClaims: [],
    openQuestions: [],
    coverageNotes: ['synthetic unit completed'],
    ...overrides,
  };
}

afterEach(async () => {
  for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true });
});

describe('manual review checkpoint', () => {
  it('chains source-bound unit results and preserves terminal unit accounting', () => {
    const initial = createManualReviewCheckpoint({
      auditId: 'synthetic-audit',
      sourceBundleIdentity,
      plannedUnitIds: ['unit-a', 'unit-b'],
    });
    const second = appendManualReviewUnit(initial, unit(initial));
    const final = appendManualReviewUnit(second, unit(second));

    expect(second.previousCheckpointSha256).toBe(initial.checkpointSha256);
    expect(final.sequence).toBe(2);
    expect(final.remainingUnitIds).toEqual([]);
    expect(verifyManualReviewCheckpoint(final)).toEqual(final);
  });

  it('rejects stale, cross-audit, duplicate, and escaping unit state', () => {
    const initial = createManualReviewCheckpoint({
      auditId: 'synthetic-audit',
      sourceBundleIdentity,
      plannedUnitIds: ['unit-a'],
    });
    expect(() => appendManualReviewUnit(initial, unit(initial, {
      baseCheckpointSha256: 'b'.repeat(64),
    }))).toThrow(/stale or substituted/u);
    expect(() => appendManualReviewUnit(initial, unit(initial, {
      auditId: 'other-audit',
    }))).toThrow(/different audit/u);
    expect(() => appendManualReviewUnit(initial, unit(initial, {
      inspectedLocations: [{
        file: '../outside.sol',
        functions: [],
        evidenceHandleIds: [],
      }],
    }))).toThrow(/relative source path/u);
    expect(() => appendManualReviewUnit(initial, unit(initial, {
      candidates: [{
        id: 'candidate-a',
        type: 'synthetic',
        status: 'unproven',
        location: { file: '/outside.sol' },
        hypothesis: 'Synthetic hypothesis.',
        evidence: 'Synthetic evidence.',
        nextProbe: 'Synthetic probe.',
        evidenceHandleIds: [],
      }],
    }))).toThrow(/relative source path/u);

    const completed = appendManualReviewUnit(initial, unit(initial));
    expect(() => appendManualReviewUnit(completed, unit(completed, {
      unitId: 'unit-a',
    }))).toThrow(/not open/u);
  });

  it('persists immutable checkpoints and rejects tampering or source substitution', async () => {
    const root = await mkdtemp(join(tmpdir(), 'argus-manual-checkpoint-test-'));
    roots.push(root);
    const initial = createManualReviewCheckpoint({
      auditId: 'synthetic-audit',
      sourceBundleIdentity,
      plannedUnitIds: ['unit-a'],
    });
    const path = await persistManualReviewCheckpoint(root, initial);
    expect(await persistManualReviewCheckpoint(root, initial)).toBe(path);
    expect((await loadLatestManualReviewCheckpoint({
      root,
      auditId: initial.auditId,
      sourceBundleIdentity,
    }))?.checkpointSha256).toBe(initial.checkpointSha256);
    await expect(loadLatestManualReviewCheckpoint({
      root,
      auditId: initial.auditId,
      sourceBundleIdentity: 'b'.repeat(64),
    })).rejects.toThrow(/active audit source/u);

    const stored = JSON.parse(await readFile(path, 'utf8')) as Record<string, unknown>;
    stored.sequence = 1;
    await writeFile(path, JSON.stringify(stored));
    await expect(loadLatestManualReviewCheckpoint({
      root,
      auditId: initial.auditId,
      sourceBundleIdentity,
    })).rejects.toThrow(/hash mismatch/u);
  });

  it('rejects a recomputed terminal hash with a broken unit chain and a substituted filename', async () => {
    const initial = createManualReviewCheckpoint({
      auditId: 'synthetic-audit',
      sourceBundleIdentity,
      plannedUnitIds: ['unit-a'],
    });
    const completed = appendManualReviewUnit(initial, unit(initial));
    const { checkpointSha256: _oldHash, ...payload } = completed;
    payload.completedUnits[0] = {
      ...payload.completedUnits[0],
      baseCheckpointSha256: 'b'.repeat(64),
    };
    expect(() => verifyManualReviewCheckpoint({
      ...payload,
      checkpointSha256: manualReviewCheckpointHash(payload),
    })).toThrow(/broken unit hash chain/u);

    const root = await mkdtemp(join(tmpdir(), 'argus-manual-checkpoint-name-test-'));
    roots.push(root);
    const path = await persistManualReviewCheckpoint(root, initial);
    const substitutedPath = join(root, initial.auditId, `checkpoint-0000-${'b'.repeat(64)}.json`);
    await rename(path, substitutedPath);
    await expect(loadLatestManualReviewCheckpoint({
      root,
      auditId: initial.auditId,
      sourceBundleIdentity,
    })).rejects.toThrow(/filename does not match/u);
  });
});
