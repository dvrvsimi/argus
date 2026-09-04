import { describe, expect, it } from 'vitest';

import { buildProfileSpecificCheckSegment } from '../../src/agents/coordinator-prompts.js';
import { loadProtocols, type ProtocolEntry, type ProtocolMatch, type SpecificCheckEntry } from '../../src/context/protocol-context.js';
import { ProtocolEntrySchema } from '../../src/context/protocol-schema.js';
import {
  buildProtocolContextCatalog,
  projectProtocolContext,
  scopeProtocolContextCatalog,
  scopeProtocolMatchForProvider,
} from '../../src/context/protocol-context-router.js';

const ARC_CHECK_IDS = Array.from(
  { length: 12 },
  (_, index) => `ARC-DOWN-${String(index + 1).padStart(3, '0')}`,
);
const ARC_CHAIN_IDS = Array.from(
  { length: 5 },
  (_, index) => `ARC-DOWN-C${String(index + 1).padStart(2, '0')}`,
);
const ARCORAPAY_TRUST_IDS = Array.from(
  { length: 5 },
  (_, index) => `ARCORAPAY-TRUST-${String(index + 1).padStart(3, '0')}`,
);
const SYNARC_TRUST_IDS = Array.from(
  { length: 6 },
  (_, index) => `SYNARC-TRUST-${String(index + 1).padStart(3, '0')}`,
);

function integrationChecks(entry: ProtocolEntry): SpecificCheckEntry[] {
  return (entry.specificChecks ?? [])
    .filter((check): check is SpecificCheckEntry => typeof check !== 'string' && Boolean(check.id?.startsWith('ARC-DOWN-')))
    .sort((left, right) => left.id!.localeCompare(right.id!));
}

function asMatch(entry: ProtocolEntry): ProtocolMatch {
  return {
    entry,
    genericEntry: null,
    confidence: 1,
    matchReason: 'synthetic exact profile binding',
    matchedSignals: [],
    relevantExploits: [],
    runtimeSignals: [],
    runtimeHeuristics: [],
  } as unknown as ProtocolMatch;
}

describe('Arc child profile integration context', () => {
  it('keeps both child profiles self-contained and parity-bound', async () => {
    const protocols = await loadProtocols();
    const synarc = protocols.find(({ id }) => id === 'synarc');
    const arcorapay = protocols.find(({ id }) => id === 'arcorapay');
    expect(synarc).toBeDefined();
    expect(arcorapay).toBeDefined();

    const synarcChecks = integrationChecks(synarc!);
    const arcorapayChecks = integrationChecks(arcorapay!);
    expect(synarcChecks.map(({ id }) => id)).toEqual(ARC_CHECK_IDS);
    expect(arcorapayChecks).toEqual(synarcChecks);

    const accessChecks = buildProfileSpecificCheckSegment('access-control', asMatch(synarc!));
    expect(accessChecks).toContain('ARC-DOWN-001');
    expect(accessChecks).toContain('ARC-DOWN-010');
    expect(accessChecks).not.toContain('ARC-DOWN-011');

    const invalid = structuredClone(synarc!);
    invalid.hunterAssignments![0].checkIds = ['ARC-DOWN-UNKNOWN'];
    expect(ProtocolEntrySchema.safeParse(invalid).success).toBe(false);

    for (const entry of [synarc!, arcorapay!]) {
      const assigned = new Set((entry.hunterAssignments ?? []).flatMap((assignment) =>
        Array.isArray(assignment.checkIds) ? assignment.checkIds : assignment.checkIds ? [assignment.checkIds] : [],
      ));
      expect([...assigned].filter((id) => id.startsWith('ARC-DOWN-')).sort()).toEqual(ARC_CHECK_IDS);
      expect((entry.compositeAttackProfile?.compositeChains ?? []).map(({ id }) => id))
        .toEqual(expect.arrayContaining(ARC_CHAIN_IDS));
      expect(entry.notABug).toContain(
        'Do not report an Arc-core behavior as a downstream product defect without a reachable downstream reliance and impact.',
      );
    }

    const synarcAssigned = new Set((synarc!.hunterAssignments ?? []).flatMap(({ checkIds }) =>
      Array.isArray(checkIds) ? checkIds : checkIds ? [checkIds] : [],
    ));
    const arcorapayAssigned = new Set((arcorapay!.hunterAssignments ?? []).flatMap(({ checkIds }) =>
      Array.isArray(checkIds) ? checkIds : checkIds ? [checkIds] : [],
    ));
    expect([...synarcAssigned].filter((id) => id.startsWith('SYNARC-TRUST-')).sort()).toEqual(SYNARC_TRUST_IDS);
    expect([...arcorapayAssigned].filter((id) => id.startsWith('ARCORAPAY-TRUST-')).sort())
      .toEqual(ARCORAPAY_TRUST_IDS);
  });

  it('binds every Arcorapay executable probe to the sealed harness test path', async () => {
    const entry = (await loadProtocols()).find(({ id }) => id === 'arcorapay')!;
    expect(entry.executableProbes).toHaveLength(3);
    expect(entry.executableProbes?.map(({ expectedTests }) => expectedTests?.[0])).toContain(
      'test_Profile_ExactFloorAppliesClaimFee',
    );
    for (const probe of entry.executableProbes ?? []) {
      const matchPath = probe.command.indexOf('--match-path');
      const matchTest = probe.command.indexOf('--match-test');
      expect(matchPath).toBeGreaterThan(1);
      expect(probe.command[matchPath + 1]).toBe('test/ArcorapayProfile.t.sol');
      expect(matchTest).toBeGreaterThan(matchPath);
      expect(probe.command[matchTest + 1]).toBe(probe.expectedTests?.[0]);
    }
  });

  it('keeps off-chain Arcorapay profile units out of a contract-only provider scope', async () => {
    const entry = (await loadProtocols()).find(({ id }) => id === 'arcorapay')!;
    const allowed = ['packages/contracts/src/ArcFXGateway.sol'];
    const scopedMatch = scopeProtocolMatchForProvider(asMatch(entry), allowed);
    const scopedCatalog = scopeProtocolContextCatalog(buildProtocolContextCatalog(asMatch(entry)), allowed);

    expect(scopedMatch.entry.aggressiveSearchAreas?.every((area) => allowed.includes(area.file))).toBe(true);
    expect(scopedMatch.entry.specificChecks).not.toContainEqual(expect.objectContaining({
      surface: 'webhook-delivery',
    }));
    expect(scopedMatch.entry.specificChecks).toContainEqual(expect.objectContaining({
      surface: 'invoice-lifecycle',
    }));
    expect(scopedMatch.entry.knownIssueClaims).toEqual([]);
    expect(scopedCatalog.catalog.units.filter((unit) =>
      unit.kind === 'known-issue-claim' && unit.consumer === 'provider'
    )).toEqual([]);
    expect(scopedCatalog.alignment.excludedFromProvider).toBeGreaterThan(0);
    expect(scopedCatalog.catalog.units.filter((unit) =>
      unit.consumer === 'provider' && unit.files.length > 0
    ).every((unit) => unit.files.some((file) => allowed.includes(file)))).toBe(true);
  });

  it('routes assigned integration checks without making global profile material mandatory', async () => {
    const entry = (await loadProtocols()).find(({ id }) => id === 'synarc')!;
    const catalog = buildProtocolContextCatalog(asMatch(entry));
    const assignedChecks = catalog.units.filter((unit) =>
      unit.kind === 'specific-check' && unit.hunters.includes('access-control')
    );
    const ordinary = projectProtocolContext(catalog, {
      phase: 'hunter',
      hunter: 'access-control',
      round: 1,
      batchFiles: assignedChecks.flatMap((unit) => unit.files),
      checkIds: assignedChecks.flatMap((unit) => unit.claimIds),
    });
    const synthesis = projectProtocolContext(catalog, {
      phase: 'meta',
      hunter: 'chain-hunter',
      round: 1,
    });
    const ordinarySelections = ordinary.manifest.selected.map(({ unitId }) => unitId);
    const synthesisSelections = synthesis.manifest.selected.map(({ unitId }) => unitId);

    expect(ordinarySelections).toEqual(expect.arrayContaining([
      'specific-check:ARC-DOWN-001',
      'specific-check:ARC-DOWN-007',
      'specific-check:ARC-DOWN-009',
      'specific-check:ARC-DOWN-010',
      'specific-check:SYNARC-TRUST-001',
      'specific-check:SYNARC-TRUST-002',
      'specific-check:SYNARC-TRUST-003',
      'specific-check:SYNARC-TRUST-005',
    ]));
    expect(ordinarySelections).not.toContain('specific-check:ARC-DOWN-011');
    expect(ordinarySelections).not.toContain('specific-check:SYNARC-TRUST-006');
    expect(ordinary.manifest.selected.filter(({ reason }) => reason === 'mandatory-core').map(({ unitId }) => unitId))
      .toEqual(['core:protocol', 'core:high-leverage-invariants']);
    expect(ordinarySelections.some((unitId) => unitId.startsWith('invariant:'))).toBe(false);
    expect(synthesisSelections.some((unitId) => unitId.startsWith('invariant:'))).toBe(true);
    expect(synthesis.manifest.selected.find(({ unitId }) => unitId.startsWith('invariant:'))?.reason)
      .toBe('phase-fallback');
  });

  it('routes child trust-break checks only to their assigned lanes', async () => {
    const entry = (await loadProtocols()).find(({ id }) => id === 'arcorapay')!;
    const catalog = buildProtocolContextCatalog(asMatch(entry));
    const accessChecks = catalog.units.filter((unit) =>
      unit.kind === 'specific-check' && unit.hunters.includes('access-control')
    );
    const adversarialChecks = catalog.units.filter((unit) =>
      unit.kind === 'specific-check' && unit.hunters.includes('adversarial')
    );
    const accessSelections = projectProtocolContext(catalog, {
      phase: 'hunter',
      hunter: 'access-control',
      round: 1,
      batchFiles: accessChecks.flatMap((unit) => unit.files),
      checkIds: accessChecks.flatMap((unit) => unit.claimIds),
    }).manifest.selected.map(({ unitId }) => unitId);
    const adversarialSelections = projectProtocolContext(catalog, {
      phase: 'hunter',
      hunter: 'adversarial',
      round: 1,
      batchFiles: adversarialChecks.flatMap((unit) => unit.files),
      checkIds: adversarialChecks.flatMap((unit) => unit.claimIds),
    }).manifest.selected.map(({ unitId }) => unitId);

    expect(accessSelections).toEqual(expect.arrayContaining([
      'specific-check:ARCORAPAY-TRUST-001',
      'specific-check:ARCORAPAY-TRUST-002',
      'specific-check:ARCORAPAY-TRUST-003',
      'specific-check:ARCORAPAY-TRUST-004',
    ]));
    expect(accessSelections).not.toContain('specific-check:ARCORAPAY-TRUST-005');
    expect(adversarialSelections).toEqual(expect.arrayContaining([
      'specific-check:ARCORAPAY-TRUST-001',
      'specific-check:ARCORAPAY-TRUST-003',
      'specific-check:ARCORAPAY-TRUST-004',
      'specific-check:ARCORAPAY-TRUST-005',
    ]));
    expect(adversarialSelections).not.toContain('specific-check:ARCORAPAY-TRUST-002');
  });

  it('routes every child trust-break check to each declared hunter', async () => {
    const protocols = await loadProtocols();
    for (const { profileId, prefix } of [
      { profileId: 'arcorapay', prefix: 'ARCORAPAY-TRUST-' },
      { profileId: 'synarc', prefix: 'SYNARC-TRUST-' },
    ]) {
      const entry = protocols.find(({ id }) => id === profileId)!;
      const catalog = buildProtocolContextCatalog(asMatch(entry));
      const checks = (entry.specificChecks ?? []).filter((check): check is SpecificCheckEntry =>
        typeof check !== 'string' && Boolean(check.id?.startsWith(prefix)),
      );

      for (const check of checks) {
        for (const hunter of check.hunters ?? []) {
          const selected = projectProtocolContext(catalog, {
            phase: hunter === 'chain-hunter' ? 'meta' : 'hunter',
            hunter,
            round: 1,
            batchFiles: check.targetFiles ?? [],
            checkIds: check.id ? [check.id] : [],
          }).manifest.selected.map(({ unitId }) => unitId);
          expect(selected, `${check.id} was not routed to ${hunter}`)
            .toContain(`specific-check:${check.id}`);
        }
      }
    }
  });
});
