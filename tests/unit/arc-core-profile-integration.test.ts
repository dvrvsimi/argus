import { describe, expect, it } from 'vitest';

import {
  loadProtocols,
  type ProtocolEntry,
  type ProtocolMatch,
  type SpecificCheckEntry,
} from '../../src/context/protocol-context.js';
import { ProtocolEntrySchema } from '../../src/context/protocol-schema.js';
import {
  buildProtocolContextCatalog,
  projectProtocolContext,
  ProtocolContextRoutingTracker,
} from '../../src/context/protocol-context-router.js';

const ARC_CORE_CHECK_IDS = Array.from(
  { length: 20 },
  (_, index) => `ARC-CORE-${String(index + 1).padStart(3, '0')}`,
);

function coreChecks(entry: ProtocolEntry): SpecificCheckEntry[] {
  return (entry.specificChecks ?? [])
    .filter((check): check is SpecificCheckEntry =>
      typeof check !== 'string' && Boolean(check.id?.startsWith('ARC-CORE-')),
    )
    .sort((left, right) => left.id!.localeCompare(right.id!));
}

function asMatch(entry: ProtocolEntry): ProtocolMatch {
  return {
    entry,
    genericEntry: null,
    confidence: 1,
    matchReason: 'synthetic exact Arc core profile binding',
    relevantExploits: [],
    overflowChecksEnabled: null,
    readmeSnippet: '',
    runtimeSignals: [],
    runtimeHeuristics: [],
  };
}

function profileSurfaces(entry: ProtocolEntry): string[] {
  return [...new Set([
    ...(entry.aggressiveSearchAreas ?? []).flatMap((area) => area.surface ? [area.surface] : []),
    ...(entry.criticalFlows ?? []).flatMap((flow) => flow.surface ? [flow.surface] : []),
    ...(entry.specificChecks ?? []).flatMap((check) =>
      typeof check === 'string'
        ? []
        : [...(check.surface ? [check.surface] : []), ...(check.surfaces ?? [])],
    ),
    ...(entry.knownIssueClaims ?? []).flatMap((claim) => claim.affectedSurfaces),
    ...(entry.intendedDesignClaims ?? []).flatMap((claim) => claim.affectedSurfaces),
  ])];
}

describe('Arc core profile integration context', () => {
  it('binds every core check to stable routing and evidence metadata', async () => {
    const entry = (await loadProtocols()).find(({ id }) => id === 'arc');
    expect(entry).toBeDefined();
    expect(ProtocolEntrySchema.safeParse(entry).success).toBe(true);

    const checks = coreChecks(entry!);
    expect(checks.map(({ id }) => id)).toEqual(ARC_CORE_CHECK_IDS);
    for (const check of checks) {
      expect(check.title).toBeTruthy();
      expect(check.hunters?.length).toBeGreaterThan(0);
      expect(check.requiredEvidence?.length).toBeGreaterThan(0);
      expect(check.falsifiers?.length).toBeGreaterThan(0);
      expect(check.evidenceClass).toBeTruthy();
    }

    const assigned = new Set((entry!.hunterAssignments ?? []).flatMap((assignment) =>
      Array.isArray(assignment.checkIds)
        ? assignment.checkIds
        : assignment.checkIds
          ? [assignment.checkIds]
          : [],
    ));
    expect([...assigned].sort()).toEqual(ARC_CORE_CHECK_IDS);

    const invalid = structuredClone(entry!);
    invalid.hunterAssignments![0].checkIds = ['ARC-CORE-UNKNOWN'];
    expect(ProtocolEntrySchema.safeParse(invalid).success).toBe(false);
  });

  it('routes stable lane assignments and lifecycle-filtered candidate re-entry', async () => {
    const entry = (await loadProtocols()).find(({ id }) => id === 'arc')!;
    const catalog = buildProtocolContextCatalog(asMatch(entry));
    const proxyProjection = projectProtocolContext(catalog, {
      phase: 'hunter',
      hunter: 'proxy-upgrade',
      round: 1,
    });
    const proxyChecks = proxyProjection.manifest.selected
      .map(({ unitId }) => unitId)
      .filter((unitId) => unitId.startsWith('specific-check:'));
    expect(proxyChecks).toEqual(expect.arrayContaining([
      'specific-check:ARC-CORE-005',
      'specific-check:ARC-CORE-017',
      'specific-check:ARC-CORE-018',
    ]));
    expect(proxyChecks).not.toContain('specific-check:ARC-CORE-006');

    const active = projectProtocolContext(catalog, {
      phase: 'hunter',
      hunter: 'access-control',
      round: 2,
      candidates: [{
        id: 'arc-core-active',
        status: 'needs-context',
        rootCause: 'Recheck ARC-CORE-020 against the bound runtime.',
      }],
    });
    expect(active.manifest.selected).toContainEqual(expect.objectContaining({
      unitId: 'specific-check:ARC-CORE-020',
      reason: 'candidate-match',
      layer: 'variable',
    }));

    const falsified = projectProtocolContext(catalog, {
      phase: 'hunter',
      hunter: 'access-control',
      round: 3,
      candidates: [{
        id: 'arc-core-terminal',
        status: 'falsified',
        rootCause: 'Recheck ARC-CORE-020 against the bound runtime.',
      }],
    });
    expect(falsified.manifest.selected.map(({ unitId }) => unitId))
      .not.toContain('specific-check:ARC-CORE-020');
    expect(falsified.manifest.omitted).toContainEqual({
      unitId: 'specific-check:ARC-CORE-020',
      reason: 'lifecycle-excluded',
    });
  });

  it('gives every provider-eligible Arc core unit a terminally accountable route', async () => {
    const entry = (await loadProtocols()).find(({ id }) => id === 'arc')!;
    const catalog = buildProtocolContextCatalog(asMatch(entry));
    const tracker = new ProtocolContextRoutingTracker(catalog);
    const surfaces = profileSurfaces(entry);

    for (const [index, assignment] of (entry.hunterAssignments ?? []).entries()) {
      const callName = `arc_core_${assignment.hunter}_${index + 1}`;
      const projection = projectProtocolContext(catalog, {
        phase: assignment.hunter === 'chain-hunter' ? 'meta' : 'hunter',
        hunter: assignment.hunter,
        round: 1,
        surfaces,
      });
      tracker.recordProjection(callName, projection.manifest);
      tracker.recordOutcome(callName, 'ok', 1);
    }

    const coverage = tracker.coverage();
    expect(coverage.neverRouted).toBe(0);
    expect(coverage.failedDeliveryOnly).toBe(0);
    expect(coverage.delivered).toBe(
      coverage.totalUnits - coverage.deterministicConsumer - coverage.manualOnly,
    );
  });
});
