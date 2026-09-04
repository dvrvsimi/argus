import { describe, expect, it } from 'vitest';

import {
  loadProtocols,
  matchProtocol,
  type ProtocolEntry,
  type ProtocolMatch,
  type SpecificCheckEntry,
} from '../../src/context/protocol-context.js';
import { ProtocolEntrySchema } from '../../src/context/protocol-schema.js';
import {
  buildProtocolContextCatalog,
  projectProtocolContext,
  ProtocolContextRoutingTracker,
  scopeProtocolContextCatalog,
  scopeProtocolMatchForProvider,
} from '../../src/context/protocol-context-router.js';

const CHECK_IDS = Array.from(
  { length: 18 },
  (_, index) => `RIPIO-WFIAT-${String(index + 1).padStart(3, '0')}`,
);

function profileChecks(entry: ProtocolEntry): SpecificCheckEntry[] {
  return (entry.specificChecks ?? [])
    .filter((check): check is SpecificCheckEntry =>
      typeof check !== 'string' && Boolean(check.id?.startsWith('RIPIO-WFIAT-')),
    )
    .sort((left, right) => left.id!.localeCompare(right.id!));
}

function asMatch(entry: ProtocolEntry): ProtocolMatch {
  return {
    entry,
    genericEntry: null,
    confidence: 1,
    matchReason: 'synthetic exact Ripio wFIAT profile binding',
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

describe('Ripio wFIAT profile integration context', () => {
  it('fingerprint-matches the bounded repository signal set', async () => {
    const match = await matchProtocol({
      protocolHints: ['stablecoin'],
      dependencies: ['forge-std', 'openzeppelin-contracts', 'openzeppelin-contracts-upgradeable'],
      topLevelDirs: ['src', 'test'],
      structs: ['LatamStable', 'LimitedMinter', 'LimitedMinterBridge', 'BridgeDeposit'],
      functions: [
        'depositForBridge',
        'fulfillBridgeMint',
        'mintedPerDay',
        'bridgeFulfilled',
        '_authorizeUpgrade',
      ],
      testKeywords: [
        'LatamStableTest',
        'LimitedMinterTest',
        'LimitedMinterBridgeTest',
        'BridgeDepositTest',
      ],
      buildFlags: { overflowChecks: null },
      readmeSnippet: '',
      callGraph: { edges: [], stateAccesses: [], functions: [], guards: [] },
      detectedSemantics: [],
    });

    expect(match.entry.id).toBe('ripio-wfiat');
    expect(match.confidence).toBeGreaterThanOrEqual(0.3);
  });

  it('loads the enriched profile with stable, fully assigned evidence checks', async () => {
    const entry = (await loadProtocols()).find(({ id }) => id === 'ripio-wfiat');
    expect(entry).toBeDefined();
    expect(ProtocolEntrySchema.safeParse(entry).success).toBe(true);

    const checks = profileChecks(entry!);
    expect(checks.map(({ id }) => id)).toEqual(CHECK_IDS);
    for (const check of checks) {
      expect(check.title).toBeTruthy();
      expect(check.hunters?.length).toBeGreaterThan(0);
      expect(check.requiredEvidence?.length).toBeGreaterThan(0);
      expect(check.falsifiers?.length).toBeGreaterThan(0);
      expect(check.evidenceClass).toBeTruthy();
      expect(check.targetFiles?.length).toBeGreaterThan(0);
    }

    const assigned = new Set((entry!.hunterAssignments ?? []).flatMap((assignment) =>
      Array.isArray(assignment.checkIds)
        ? assignment.checkIds
        : assignment.checkIds
          ? [assignment.checkIds]
          : [],
    ));
    expect([...assigned].sort()).toEqual(CHECK_IDS);

    const assignedHunters = new Map<string, string[]>();
    for (const assignment of entry!.hunterAssignments ?? []) {
      const ids = Array.isArray(assignment.checkIds)
        ? assignment.checkIds
        : assignment.checkIds ? [assignment.checkIds] : [];
      for (const id of ids) {
        assignedHunters.set(id, [...(assignedHunters.get(id) ?? []), assignment.hunter]);
      }
    }
    for (const check of checks) {
      expect([...check.hunters!].sort()).toEqual(
        [...(assignedHunters.get(check.id!) ?? [])].sort(),
      );
    }

    const surfaces = new Map((entry!.aggressiveSearchAreas ?? []).map((area) => [
      area.file,
      area.functions ?? [],
    ]));
    expect(surfaces.get('src/LimitedMinter.sol')).toContain('updateMintDestination');
    expect(surfaces.get('src/BridgeDeposit.sol')).toEqual(expect.arrayContaining([
      'setBridgeRoutes',
      'updateLimitedMinter',
      'setFeeCollector',
      'updateRouteFee',
      'rescueTokens',
    ]));
    expect(surfaces.get('src/BridgeDeposit.sol')).not.toEqual(expect.arrayContaining([
      'setMinter',
      'setFeeConfig',
      'rescueToken',
    ]));

    const invalid = structuredClone(entry!);
    invalid.hunterAssignments![0].checkIds = ['RIPIO-WFIAT-UNKNOWN'];
    expect(ProtocolEntrySchema.safeParse(invalid).success).toBe(false);
  });

  it('routes protocol checks to the intended specialized lanes', async () => {
    const entry = (await loadProtocols()).find(({ id }) => id === 'ripio-wfiat')!;
    const catalog = buildProtocolContextCatalog(asMatch(entry));
    const tokenUnits = catalog.units.filter((unit) =>
      unit.kind === 'specific-check' && unit.hunters.includes('token-behavior')
    );

    const tokenProjection = projectProtocolContext(catalog, {
      phase: 'hunter',
      hunter: 'token-behavior',
      round: 1,
      surfaces: ['token-lifecycle', 'mint-policy', 'bridge-deposit'],
      batchFiles: tokenUnits.flatMap((unit) => unit.files),
      checkIds: tokenUnits.flatMap((unit) => unit.claimIds),
    });
    const tokenChecks = tokenProjection.manifest.selected
      .map(({ unitId }) => unitId)
      .filter((unitId) => unitId.startsWith('specific-check:'));
    expect(tokenChecks).toEqual(expect.arrayContaining([
      'specific-check:RIPIO-WFIAT-004',
      'specific-check:RIPIO-WFIAT-011',
      'specific-check:RIPIO-WFIAT-017',
    ]));
    expect(tokenChecks).not.toContain('specific-check:RIPIO-WFIAT-009');

    const proxyUnits = catalog.units.filter((unit) =>
      unit.kind === 'specific-check' && unit.hunters.includes('proxy-upgrade')
    );
    const proxyProjection = projectProtocolContext(catalog, {
      phase: 'hunter',
      hunter: 'proxy-upgrade',
      round: 1,
      surfaces: ['token-lifecycle', 'cross-contract-role-graph'],
      batchFiles: proxyUnits.flatMap((unit) => unit.files),
      checkIds: proxyUnits.flatMap((unit) => unit.claimIds),
    });
    const proxyChecks = proxyProjection.manifest.selected.map(({ unitId }) => unitId);
    expect(proxyChecks).toEqual(expect.arrayContaining([
      'specific-check:RIPIO-WFIAT-001',
      'specific-check:RIPIO-WFIAT-002',
      'specific-check:RIPIO-WFIAT-016',
      'specific-check:RIPIO-WFIAT-018',
    ]));
    expect(proxyChecks).not.toContain('specific-check:RIPIO-WFIAT-010');
  });

  it('keeps out-of-scope bridge units accounted but away from a token-only provider view', async () => {
    const entry = (await loadProtocols()).find(({ id }) => id === 'ripio-wfiat')!;
    const match = asMatch(entry);
    const fullCatalog = buildProtocolContextCatalog(match);
    const { catalog, alignment } = scopeProtocolContextCatalog(fullCatalog, [
      'src/LatamStable.sol',
    ]);

    expect(alignment.explicitlyScoped).toBe(true);
    expect(alignment.excludedFromProvider).toBeGreaterThan(0);
    expect(catalog.units.find(({ id }) => id === 'specific-check:RIPIO-WFIAT-001')?.consumer)
      .toBe('provider');
    expect(catalog.units.find(({ id }) => id === 'specific-check:RIPIO-WFIAT-009')?.consumer)
      .toBe('manual');

    const legacyView = scopeProtocolMatchForProvider(match, ['src/LatamStable.sol']);
    const retainedIds = profileChecks(legacyView.entry).map(({ id }) => id);
    expect(retainedIds).toContain('RIPIO-WFIAT-001');
    expect(retainedIds).not.toContain('RIPIO-WFIAT-009');
    expect(legacyView.entry.aggressiveSearchAreas?.map(({ file }) => file))
      .toEqual(['src/LatamStable.sol']);
  });

  it('gives every provider-eligible profile unit terminal routing coverage', async () => {
    const entry = (await loadProtocols()).find(({ id }) => id === 'ripio-wfiat')!;
    const catalog = buildProtocolContextCatalog(asMatch(entry));
    const tracker = new ProtocolContextRoutingTracker(catalog);
    const surfaces = profileSurfaces(entry);

    for (const [index, assignment] of (entry.hunterAssignments ?? []).entries()) {
      const callName = `ripio_wfiat_${assignment.hunter}_${index + 1}`;
      const assignedUnits = catalog.units.filter((unit) =>
        unit.kind === 'specific-check' && unit.hunters.includes(assignment.hunter)
      );
      const projection = projectProtocolContext(catalog, {
        phase: assignment.hunter === 'chain-hunter' ? 'meta' : 'hunter',
        hunter: assignment.hunter,
        round: 1,
        surfaces,
        batchFiles: assignedUnits.flatMap((unit) => unit.files),
        checkIds: assignedUnits.flatMap((unit) => unit.claimIds),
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
