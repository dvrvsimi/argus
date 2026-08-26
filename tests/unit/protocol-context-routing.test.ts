import { describe, expect, it } from 'vitest';

import {
  buildHunterPayload,
  buildLegacyTargetedProtocolContextSegment,
  buildProtocolInvariantsSegment,
  MAX_INLINE_EVIDENCE_FILES,
  maximumInlineEvidenceCorpusBytes,
  selectRelevantEvidenceFiles,
} from '../../src/agents/coordinator-prompts.js';
import { projectedSourceBatchCharacterLimit } from '../../src/agents/coordinator.js';
import { batchFiles, MAX_CHARS_PER_BATCH } from '../../src/agents/hunters.js';
import { loadProtocols, type ProtocolMatch } from '../../src/context/protocol-context.js';
import { buildPathHunterPreamble } from '../../src/context/hunter-preamble.js';
import {
  buildProtocolContextCatalog,
  bindProtocolContextPrompt,
  projectProtocolContext,
  ProtocolContextRoutingTracker,
} from '../../src/context/protocol-context-router.js';
import {
  PromptBudgetEstimator,
  promptBudgetComponent,
  promptUsageCalibrationTokens,
} from '../../src/context/prompt-budget.js';
import {
  buildAuditReportV3,
  deriveAuditCoverage,
  parseAuditReportV3,
} from '../../src/report/schema-v3.js';
import type { AuditContext } from '../../src/types/index.js';

function protocolMatch(): ProtocolMatch {
  return {
    entry: {
      id: 'synthetic-routing',
      displayName: 'Synthetic Routing',
      type: 'vault',
      fingerprint: {},
      trustModel: 'Untrusted callers may request settlement.',
      invariants: ['INV1 liabilities remain covered'],
      auditorHeuristics: ['Trace settlement authorization.'],
      historicalExploitClasses: ['stale settlement snapshot'],
      notABug: ['A documented rounding bound is accepted.'],
      hunterAssignments: [{
        hunter: 'access-control',
        goal: 'Trace settlement authorization.',
        playbookInputs: ['INV1'],
        checkIds: ['SYN-CHECK-1'],
      }, {
        hunter: 'adversarial',
        goal: 'Challenge the settlement assumptions.',
      }],
      aggressiveSearchAreas: [{
        file: './src/Vault.sol',
        functions: ['Vault::settle(uint256)'],
        vulnerabilities: ['authorization mismatch'],
        searchPatterns: ['settlementNonce'],
        surface: 'settlement',
      }],
      criticalFlows: [{
        name: 'Custom child flow',
        path: 'entry -> child -> settlement',
        check: 'Trace the full child flow.',
        surface: 'custom-child-surface',
      }],
      specificChecks: [{
        id: 'SYN-CHECK-1',
        title: 'Assigned settlement check',
        check: 'Verify the assigned settlement authorization path.',
      }],
      knownIssueClaims: [{
        id: 'SYN-KI-1',
        title: 'Historical settlement behavior',
        claim: 'A prior settlement defect was fixed.',
        status: 'fixed',
        source: { kind: 'source-code', reference: 'src/Vault.sol', pinnedRevision: 'abc123' },
        affectedSurfaces: ['claims'],
        auditTreatment: 'Run the regression check.',
        fixedIn: 'v2.0.0',
        regressionChecks: ['confirm the replacement guard'],
      }],
      postMortemAttackPlaybook: [{
        incident: 'Synthetic settlement incident',
        source: 'synthetic://incident',
        attackLesson: 'Trace snapshot freshness.',
        waysToBreak: ['reuse a stale snapshot'],
        entryPoints: ['settle'],
      }],
      compositeAttackProfile: {
        compositeChains: [{ id: 'SYN-CHAIN-1', description: 'Synthetic chained settlement check.' }],
      },
      executableProbes: [{
        name: 'synthetic-probe',
        command: ['synthetic-runner', 'test'],
        reason: 'Exercise INV1.',
        surfaces: ['settlement'],
      }],
      memoryInjectionHints: ['Manual-only operator note.'],
    },
    confidence: 0.9,
    matchedSignals: ['synthetic'],
    relevantExploits: [],
    runtimeSignals: [],
    runtimeHeuristics: [],
  } as unknown as ProtocolMatch;
}

describe('protocol context routing', () => {
  it('confines historical material to adversarial/validator lanes and chain material to meta', () => {
    const catalog = buildProtocolContextCatalog(protocolMatch());
    expect(catalog.units.find((unit) => unit.id === 'search-area:1')?.content).toContain('settlementNonce');
    expect(catalog.units.find((unit) => unit.id === 'known-issue:SYN-KI-1')?.content).toContain('confirm the replacement guard');
    const ordinary = projectProtocolContext(catalog, {
      phase: 'hunter',
      hunter: 'access-control',
      round: 1,
      batchFiles: ['src/Vault.sol'],
      batchFunctions: ['Vault.settle'],
      surfaces: ['settlement'],
    });
    const meta = projectProtocolContext(catalog, {
      phase: 'meta',
      hunter: 'chain-hunter',
      round: 1,
      batchFiles: ['src/Vault.sol'],
    });
    const adversarial = projectProtocolContext(catalog, {
      phase: 'hunter', hunter: 'adversarial', round: 1,
    });
    const validator = projectProtocolContext(catalog, {
      phase: 'validator', round: 1,
    });

    expect(ordinary.manifest.selected.map((item) => item.unitId)).not.toContain('historical:1');
    expect(ordinary.manifest.selected.map((item) => item.unitId)).not.toContain('post-mortem:1');
    expect(meta.manifest.selected.map((item) => item.unitId)).not.toContain('historical:1');
    expect(meta.manifest.selected.map((item) => item.unitId)).not.toContain('post-mortem:1');
    expect(meta.manifest.selected.map((item) => item.unitId)).toContain('composite-chain:SYN-CHAIN-1');
    expect(meta.manifest.selected).toContainEqual(expect.objectContaining({
      unitId: 'critical-flow:1', reason: 'phase-fallback',
    }));
    expect(meta.manifest.selected.map((item) => item.unitId)).not.toContain('assignment:adversarial:2');
    expect(adversarial.manifest.selected.map((item) => item.unitId)).toContain('historical:1');
    expect(adversarial.manifest.selected.map((item) => item.unitId)).toContain('post-mortem:1');
    expect(adversarial.manifest.selected.map((item) => item.unitId)).toContain('assignment:adversarial:2');
    expect(validator.manifest.selected.map((item) => item.unitId)).toContain('historical:1');
    expect(ordinary.manifest.selected).toEqual(expect.arrayContaining([
      expect.objectContaining({ unitId: 'search-area:1', reason: 'file-match' }),
      expect.objectContaining({ unitId: 'specific-check:SYN-CHECK-1', reason: 'hunter-assignment' }),
    ]));
  });

  it('keeps each invariant source single-copy and gives legacy targeted calls their assignment', () => {
    const match = protocolMatch();
    const context = {
      protocolMatch: match,
      invariants: [{ property: 'RECON liabilities remain covered' }],
    } as unknown as AuditContext;
    const profileOnly = buildProtocolInvariantsSegment('chain-hunter', context, {
      includeProfile: true,
      includeRecon: false,
    });
    const reconOnly = buildProtocolInvariantsSegment('chain-hunter', context, {
      includeProfile: false,
      includeRecon: true,
    });
    const neither = buildProtocolInvariantsSegment('chain-hunter', context, {
      includeProfile: false,
      includeRecon: false,
    });
    const targeted = buildLegacyTargetedProtocolContextSegment('access-control', match);

    expect(profileOnly).toContain('INV1 liabilities remain covered');
    expect(profileOnly).not.toContain('RECON liabilities remain covered');
    expect(reconOnly).not.toContain('INV1 liabilities remain covered');
    expect(reconOnly).toContain('RECON liabilities remain covered');
    expect(neither).toBe('');
    expect(targeted).toContain('Untrusted callers may request settlement.');
    expect(targeted).toContain('<profile_hunter_assignment>');
  });

  it('sizes source batches from the lane projection rather than unrelated profile history', () => {
    const catalog = buildProtocolContextCatalog(protocolMatch());
    const historical = catalog.units.find((unit) => unit.id === 'historical:1');
    expect(historical).toBeDefined();
    historical!.content = 'h'.repeat(120_000);
    const budgetEstimator = new PromptBudgetEstimator();
    const context = {
      protocolContextRouting: {
        mode: 'projected', catalog, budgetEstimator,
        tracker: new ProtocolContextRoutingTracker(catalog, budgetEstimator),
      },
      deterministic: { callGraph: { functions: [] } },
    } as unknown as AuditContext;
    const files = [{ path: 'src/Vault.sol', content: '', chars: 0 }];
    const ordinaryLimit = projectedSourceBatchCharacterLimit(
      context, 'access-control', 'hunter', files, ['settlement'],
    );
    const adversarialLimit = projectedSourceBatchCharacterLimit(
      context, 'adversarial', 'hunter', files, [],
    );

    expect(ordinaryLimit).toBeDefined();
    expect(adversarialLimit).toBeDefined();
    expect(ordinaryLimit!).toBeGreaterThan(adversarialLimit!);
  });

  it('bounds supporting-evidence injection while retaining repository-tool access to the corpus', () => {
    const context = {
      protocolMatch: protocolMatch(),
      files: [{ path: 'src/Vault.sol', content: '', chars: 0 }],
      evidenceFiles: Array.from({ length: 20 }, (_, index) => ({
        path: `evidence/config-${index}.json`,
        content: 'x'.repeat(10_000),
        chars: 10_000,
        evidenceClass: 'config' as const,
      })),
      hunterSurfaceIntents: {
        'access-control': {
          targetSurfaces: ['settlement'], evidenceFocus: ['authorization'],
          scopePolicy: 'implementation-first', rationale: [],
        },
      },
    } as unknown as AuditContext;

    expect(selectRelevantEvidenceFiles(context, 'access-control', 'settle authorization'))
      .toHaveLength(MAX_INLINE_EVIDENCE_FILES);
    expect(maximumInlineEvidenceCorpusBytes(context)).toBeLessThan(40_000);
  });

  it('catalogs material real-profile families and disables the legacy meta preamble in projected mode', async () => {
    const protocols = await loadProtocols();
    const entry = protocols.find((candidate) => candidate.id === 'synarc');
    expect(entry).toBeDefined();
    const match = {
      entry: entry!, genericEntry: null, confidence: 1, matchReason: 'synthetic test binding',
      matchedSignals: [], relevantExploits: [], runtimeSignals: [], runtimeHeuristics: [],
    } as unknown as ProtocolMatch;
    const catalog = buildProtocolContextCatalog(match);
    const kinds = new Set(catalog.units.map((unit) => unit.kind));
    expect(kinds.has('entry-point')).toBe(true);
    expect(kinds.has('composite-chain')).toBe(true);
    expect(kinds.has('deployment-frontier')).toBe(true);
    expect(kinds.has('profile-metadata')).toBe(true);

    const projectedPreamble = buildPathHunterPreamble(
      match,
      { edges: [], stateAccesses: [], functions: [], guards: [] },
      [], [], [], [], 'evm', undefined, undefined,
      { includeProtocolProfileContext: false },
    );
    expect(projectedPreamble).not.toContain('<research_context>');
    expect(projectedPreamble).not.toContain('<attack_surfaces>');
    expect(projectedPreamble).not.toContain('<protocol_context>');

    const arcEntry = protocols.find((candidate) => candidate.id === 'arc');
    expect(arcEntry).toBeDefined();
    const arcCatalog = buildProtocolContextCatalog({
      entry: arcEntry!, genericEntry: null, confidence: 1, matchReason: 'synthetic test binding',
      matchedSignals: [], relevantExploits: [], runtimeSignals: [], runtimeHeuristics: [],
    } as unknown as ProtocolMatch);
    expect(arcCatalog.units.find((unit) => unit.id === 'program-context')?.content)
      .toContain('<policy_sources>');
    expect(arcCatalog.units.find((unit) => unit.id === 'program-context')?.content)
      .toContain('<behavior_claim_precedence>pinned-source</behavior_claim_precedence>');
    expect(arcCatalog.units.find((unit) => unit.id === 'prior-audit-corpus')?.content)
      .toContain('<sources_checked>');
  });

  it('keeps projected tail controls out of the legacy-full payload', () => {
    const context = {
      protocolMatch: protocolMatch(),
      recon: { chain: 'evm', framework: 'foundry', language: 'solidity', programs: [] },
      profile: { chain: 'evm', language: 'solidity' },
    } as unknown as AuditContext;
    const payload = buildHunterPayload('prior state', context, 'access-control', 'contract Synthetic {}', {
      protocolContextMode: 'legacy-full',
      roundDirective: 'projected-only directive',
    });
    const historicalPayload = buildHunterPayload(
      'prior state', context, 'access-control', 'contract Synthetic {}',
    );

    expect(payload.prompt).not.toContain('<round_directive>');
    expect(payload.prompt).toContain('<protocol_context>');
    expect(payload).toEqual(historicalPayload);
  });

  it('does not bypass projected profile routing through enriched invariant or unrelated lead blocks', () => {
    const match = protocolMatch();
    const catalog = buildProtocolContextCatalog(match);
    const projection = projectProtocolContext(catalog, {
      phase: 'hunter', hunter: 'precision-boundaries', round: 1,
    });
    const context = {
      protocolMatch: match,
      recon: { chain: 'evm', framework: 'foundry', language: 'solidity', programs: [] },
      profile: { chain: 'evm', language: 'solidity' },
      invariantTargets: [{ source: 'protocol', property: 'PROFILE ENRICHED INVARIANT' }, {
        source: 'recon', property: 'RECON ENRICHED INVARIANT', type: 'accounting', critical: true,
        id: 'recon-1', components: [], assets: [], accountingVariables: [], entrypoints: [],
        expectedProbeType: 'invariant-test', breakSignals: [],
      }],
      guardAsymmetryLeads: [{
        score: 1, sinkKind: 'slot', sinkName: 'owner',
        weak: { name: 'weak', visibility: 'external' }, strong: { name: 'strong' },
        missingGuards: ['onlyOwner'],
      }],
    } as unknown as AuditContext;
    const payload = buildHunterPayload('', context, 'precision-boundaries', 'contract Synthetic {}', {
      protocolContextMode: 'projected', protocolProjection: projection,
    });

    expect(payload.prompt).not.toContain('PROFILE ENRICHED INVARIANT');
    expect(payload.prompt).toContain('RECON ENRICHED INVARIANT');
    expect(payload.prompt).not.toContain('<guard_asymmetry');
  });

  it('does not re-route generic candidate language into unrelated profile units', async () => {
    const protocols = await loadProtocols();
    for (const profileId of ['synarc', 'arcorapay']) {
      const entry = protocols.find((candidate) => candidate.id === profileId);
      expect(entry).toBeDefined();
      const match = {
        entry: entry!, genericEntry: null, confidence: 1, matchReason: 'synthetic test binding',
        matchedSignals: [], relevantExploits: [], runtimeSignals: [], runtimeHeuristics: [],
      } as unknown as ProtocolMatch;
      const projection = projectProtocolContext(buildProtocolContextCatalog(match), {
        phase: 'hunter', hunter: 'access-control', round: 2,
        candidates: [{
          id: 'generic-candidate', status: 'needs-context',
          rootCause: 'token transfer state check', hypothesis: 'state transfer check',
        }],
      });
      expect(projection.manifest.selected.filter((selection) => selection.layer === 'variable')).toEqual([]);
    }
  });

  it('confines candidate re-matches to active lifecycle states and the variable tail', () => {
    const catalog = buildProtocolContextCatalog(protocolMatch());
    const beforeCandidate = projectProtocolContext(catalog, {
      phase: 'hunter', hunter: 'access-control', round: 1,
    });
    const active = projectProtocolContext(catalog, {
      phase: 'hunter', hunter: 'access-control', round: 2,
      candidates: [{ id: 'candidate-active', status: 'needs-context', hypothesis: 'Recheck SYN-KI-1.' }],
    });
    const falsified = projectProtocolContext(catalog, {
      phase: 'hunter', hunter: 'access-control', round: 3,
      candidates: [{ id: 'candidate-dead', status: 'falsified', hypothesis: 'Recheck SYN-KI-1.' }],
    });

    expect(beforeCandidate.manifest.selected.map((item) => item.unitId)).not.toContain('known-issue:SYN-KI-1');
    expect(beforeCandidate.manifest.omitted).toContainEqual({
      unitId: 'known-issue:SYN-KI-1', reason: 'no-routing-match',
    });
    expect(active.manifest.selected).toContainEqual(expect.objectContaining({
      unitId: 'known-issue:SYN-KI-1', reason: 'candidate-match', layer: 'variable',
    }));
    expect(falsified.manifest.selected.map((item) => item.unitId)).not.toContain('known-issue:SYN-KI-1');
    expect(falsified.manifest.omitted).toContainEqual({
      unitId: 'known-issue:SYN-KI-1', reason: 'lifecycle-excluded',
    });
  });

  it('keeps the per-lane prefix stable across rounds while candidate context changes', () => {
    const catalog = buildProtocolContextCatalog(protocolMatch());
    const roundOne = projectProtocolContext(catalog, {
      phase: 'hunter', hunter: 'access-control', round: 1,
      batchFiles: ['src/Vault.sol'], surfaces: ['settlement'],
    });
    const roundThree = projectProtocolContext(catalog, {
      phase: 'hunter', hunter: 'access-control', round: 3,
      batchFiles: ['src/Vault.sol'], surfaces: ['settlement'],
      candidates: [{ id: 'candidate', status: 'needs-poc', hypothesis: 'SYN-KI-1 remains reachable.' }],
    });

    expect(roundThree.stableContent).toBe(roundOne.stableContent);
    expect(roundThree.manifest.stableSha256).toBe(roundOne.manifest.stableSha256);
    expect(roundThree.manifest.stableRoutingKeySha256).toBe(roundOne.manifest.stableRoutingKeySha256);
    expect(roundThree.manifest.routingInputSha256).not.toBe(roundOne.manifest.routingInputSha256);
    expect(roundThree.variableContent).not.toBe(roundOne.variableContent);
    expect(roundThree.manifest.variableSha256).not.toBe(roundOne.manifest.variableSha256);
    expect(roundThree.manifest.stableBytes).toBe(roundOne.manifest.stableBytes);

    const context = {
      protocolMatch: protocolMatch(),
      recon: { chain: 'evm', framework: 'foundry', language: 'solidity', programs: [] },
      profile: { chain: 'evm', language: 'solidity' },
    } as unknown as AuditContext;
    const firstPayload = buildHunterPayload('', context, 'access-control', 'contract Synthetic {}', {
      protocolProjection: roundOne,
      protocolContextMode: 'projected',
      roundDirective: '',
    });
    const thirdPayload = buildHunterPayload('candidate state', context, 'access-control', 'contract Synthetic {}', {
      protocolProjection: roundThree,
      protocolContextMode: 'projected',
      roundDirective: 'round three',
    });
    expect(thirdPayload.cacheablePrefix).toBe(firstPayload.cacheablePrefix);
    expect(firstPayload.variableTail).toContain('<round_directive></round_directive>');
    expect(thirdPayload.variableTail).not.toBe(firstPayload.variableTail);
    const estimator = new PromptBudgetEstimator();
    const firstDecision = estimator.decision([
      promptBudgetComponent('cacheable_prefix', 'prose-xml', firstPayload.cacheablePrefix),
      promptBudgetComponent('variable_tail', 'prose-xml', firstPayload.variableTail),
    ]);
    const thirdDecision = estimator.decision([
      promptBudgetComponent('cacheable_prefix', 'prose-xml', thirdPayload.cacheablePrefix),
      promptBudgetComponent('variable_tail', 'prose-xml', thirdPayload.variableTail),
    ]);
    bindProtocolContextPrompt(roundOne, firstPayload.cacheablePrefix, firstDecision);
    bindProtocolContextPrompt(roundThree, thirdPayload.cacheablePrefix, thirdDecision);
    expect(roundThree.manifest.cacheablePrefixSha256).toBe(roundOne.manifest.cacheablePrefixSha256);
    expect(roundThree.manifest.cacheablePrefixBytes).toBe(roundOne.manifest.cacheablePrefixBytes);
  });

  it('binds candidate selector fields into the routing input identity', () => {
    const catalog = buildProtocolContextCatalog(protocolMatch());
    const first = projectProtocolContext(catalog, {
      phase: 'hunter', hunter: 'access-control', round: 2,
      candidates: [{ id: 'same-id', status: 'needs-context', hypothesis: 'Inspect unrelated behavior.' }],
    });
    const changed = projectProtocolContext(catalog, {
      phase: 'hunter', hunter: 'access-control', round: 2,
      candidates: [{ id: 'same-id', status: 'needs-context', hypothesis: 'Recheck SYN-KI-1.' }],
    });

    expect(changed.manifest.stableRoutingKeySha256).toBe(first.manifest.stableRoutingKeySha256);
    expect(changed.manifest.routingInputSha256).not.toBe(first.manifest.routingInputSha256);
    expect(changed.manifest.variableSha256).not.toBe(first.manifest.variableSha256);
  });

  it('accounts interrupted calls conservatively unless valid output was consumed', () => {
    const catalog = buildProtocolContextCatalog(protocolMatch());
    const projection = projectProtocolContext(catalog, {
      phase: 'hunter', hunter: 'access-control', round: 1,
      batchFiles: ['src/Vault.sol'], surfaces: ['settlement'],
    });

    const failed = new ProtocolContextRoutingTracker(catalog);
    failed.recordProjection('hunter:failed', projection.manifest);
    failed.recordOutcome('hunter:failed', 'provider-failure', 0);
    expect(failed.coverage().failedDeliveryOnly).toBeGreaterThan(0);
    expect(failed.coverage().delivered).toBe(0);

    const salvaged = new ProtocolContextRoutingTracker(catalog);
    salvaged.recordProjection('hunter:salvaged', projection.manifest);
    salvaged.recordOutcome('hunter:salvaged', 'provider-failure', 1);
    expect(salvaged.coverage().delivered).toBeGreaterThan(0);
    expect(salvaged.coverage().units
      .filter((unit) => unit.disposition === 'delivered')
      .every((unit) => unit.degradedCallNames.includes('hunter:salvaged'))).toBe(true);
  });

  it('does not count an invalid-only completed response as delivered context', () => {
    const catalog = buildProtocolContextCatalog(protocolMatch());
    const projection = projectProtocolContext(catalog, {
      phase: 'hunter', hunter: 'access-control', round: 1,
      batchFiles: ['src/Vault.sol'], surfaces: ['settlement'],
    });
    const tracker = new ProtocolContextRoutingTracker(catalog);
    tracker.recordProjection('hunter:invalid-only', projection.manifest);
    tracker.recordOutcome('hunter:invalid-only', 'partial-invalid', 0);

    const coverage = tracker.coverage();
    expect(coverage.delivered).toBe(0);
    expect(coverage.failedDeliveryOnly).toBeGreaterThan(0);
  });

  it('retains a rejected admission decision on the content-free manifest', () => {
    const catalog = buildProtocolContextCatalog(protocolMatch());
    const projection = projectProtocolContext(catalog, {
      phase: 'hunter', hunter: 'access-control', round: 1,
    });
    const estimator = new PromptBudgetEstimator();
    const decision = estimator.decision([
      promptBudgetComponent('variable_tail', 'prose-xml', 'x'.repeat(400_000)),
    ]);

    expect(decision.admitted).toBe(false);
    bindProtocolContextPrompt(projection, projection.stableContent, decision);
    expect(projection.manifest.promptBudget).toEqual(decision);
    expect(projection.manifest.cacheablePrefixSha256).toMatch(/^[a-f0-9]{64}$/u);
  });

  it('gives never-routed units an explicit reason when no call was projected', () => {
    const catalog = buildProtocolContextCatalog(protocolMatch());
    const coverage = new ProtocolContextRoutingTracker(catalog).coverage();
    const providerUnits = coverage.units.filter((unit) => unit.disposition === 'never-routed');

    expect(providerUnits.length).toBeGreaterThan(0);
    expect(providerUnits.every((unit) => unit.omissionReasons.includes('no-projection'))).toBe(true);
  });

  it('turns never-routed and failed-delivery units into blocking report gaps', () => {
    const catalog = buildProtocolContextCatalog(protocolMatch());
    const estimator = new PromptBudgetEstimator();
    const tracker = new ProtocolContextRoutingTracker(catalog, estimator);
    const projection = projectProtocolContext(catalog, {
      phase: 'hunter', hunter: 'access-control', round: 1,
      batchFiles: ['src/Vault.sol'], surfaces: ['settlement'],
    });
    const decision = estimator.decision([
      promptBudgetComponent('cacheable_prefix', 'prose-xml', projection.stableContent),
      promptBudgetComponent('variable_tail', 'prose-xml', projection.variableContent),
    ]);
    bindProtocolContextPrompt(projection, projection.stableContent, decision);
    estimator.calibrate({
      callName: 'hunter:failed', provider: 'synthetic', model: 'synthetic-model', lane: 'hunter',
      requestNumber: 1, components: decision.components, estimatedTokens: decision.estimatedTokens,
      actualInputTokens: decision.estimatedTokens, cachedTokens: 0,
      basisCharsPerToken: decision.effectiveCharsPerToken,
    });
    tracker.recordProjection('hunter:failed', projection.manifest);
    tracker.recordOutcome('hunter:failed', 'provider-failure', 0);
    const coverage = deriveAuditCoverage({
      findings: [],
      protocolContextRoutingExpected: true,
      protocolContextRouting: tracker.coverage(),
    });

    expect(coverage.gaps).toEqual(expect.arrayContaining([
      expect.objectContaining({ code: 'protocol-context-never-routed', blocking: true }),
      expect.objectContaining({ code: 'protocol-context-delivery-failed', blocking: true }),
    ]));
    expect(coverage.protocolContext?.projections).toContainEqual(expect.objectContaining({
      callName: 'hunter:failed',
      manifest: expect.objectContaining({
        stableSha256: projection.manifest.stableSha256,
        variableSha256: projection.manifest.variableSha256,
      }),
    }));
    expect(coverage.status).toBe('degraded');

    const report = buildAuditReportV3({
      auditId: 'routing-audit',
      target: '/synthetic/target',
      timestamp: '2026-08-24T00:00:00.000Z',
      scopeResolution: {
        source: 'synthetic',
        platform: 'unknown',
        explicit: true,
        declaration_kind: 'caller-globs',
        in_scope: ['src/Vault.sol'],
        out_of_scope: [],
        evidence_files: [],
        diagnostics: [],
      },
      coverage,
      findings: [],
      body: {},
    });
    const parsed = parseAuditReportV3(report);
    expect(parsed.coverage.protocolContext?.projections).toHaveLength(1);
    expect(parsed.coverage.protocolContext?.promptBudget?.calibrationSamples).toHaveLength(1);
    expect(parsed.coverage.protocolContext?.projections[0].manifest.cacheablePrefixSha256)
      .toBe(projection.manifest.cacheablePrefixSha256);
  });
});

describe('prompt budget calibration', () => {
  it('retains the historical 400K-character default for legacy-full batching', () => {
    expect(MAX_CHARS_PER_BATCH).toBe(400_000);
    expect(batchFiles([
      { path: 'src/A.sol', content: 'a', chars: 200_000 },
      { path: 'src/B.sol', content: 'b', chars: 200_000 },
    ])).toHaveLength(1);
  });

  it('tightens on underestimation and replays the recorded sequence exactly', () => {
    const estimator = new PromptBudgetEstimator();
    const initialBatchLimit = estimator.sourceBatchCharacterLimit();
    const components = [promptBudgetComponent('source', 'source', 'x'.repeat(33_000))];
    const initial = estimator.decision(components);
    estimator.calibrate({
      callName: 'hunter:one', provider: 'synthetic', model: 'synthetic-model', lane: 'hunter', requestNumber: 1,
      components: initial.components,
      estimatedTokens: initial.estimatedTokens,
      actualInputTokens: initial.estimatedTokens * 2,
      cachedTokens: 0,
      basisCharsPerToken: initial.effectiveCharsPerToken,
    });
    const tightened = estimator.decision(components);
    expect(tightened.estimatedTokens).toBeGreaterThan(initial.estimatedTokens);
    expect(estimator.sourceBatchCharacterLimit()).toBeLessThan(initialBatchLimit);

    const files = [
      { path: 'src/A.sol', content: 'a'.repeat(50_000), chars: 50_000 },
      { path: 'src/B.sol', content: 'b'.repeat(50_000), chars: 50_000 },
    ];
    expect(batchFiles(files, initialBatchLimit)).toHaveLength(1);
    const tightenedBatches = batchFiles(files, estimator.sourceBatchCharacterLimit());
    expect(tightenedBatches).toHaveLength(2);

    const replay = new PromptBudgetEstimator();
    replay.replay(estimator.calibrationSamples());
    expect(replay.decision(components)).toEqual(tightened);
    expect(batchFiles(files, replay.sourceBatchCharacterLimit())).toEqual(tightenedBatches);
  });

  it('does not compound concurrent observations produced from one estimator state', () => {
    const estimator = new PromptBudgetEstimator();
    const components = [promptBudgetComponent('source', 'source', 'x'.repeat(33_000))];
    const decision = estimator.decision(components);
    for (const callName of ['hunter:a', 'hunter:b', 'hunter:c', 'hunter:d']) {
      estimator.queueCalibration(callName, {
        provider: 'synthetic', model: 'synthetic-model', lane: 'hunter',
        components: decision.components,
        estimatedTokens: decision.estimatedTokens,
        actualInputTokens: Math.ceil(decision.estimatedTokens * 1.1),
        cachedTokens: 0,
        basisCharsPerToken: decision.effectiveCharsPerToken,
      });
    }
    estimator.flushCalibration();

    expect(estimator.decision(components).effectiveCharsPerToken.source).toBeCloseTo(3, 5);
    expect(estimator.calibrationSamples().map((sample) => sample.callName)).toEqual([
      'hunter:a', 'hunter:b', 'hunter:c', 'hunter:d',
    ]);
  });

  it('records cache tokens as a subset instead of double-counting prompt input', () => {
    expect(promptUsageCalibrationTokens({
      input_tokens: 230,
      cache_read_input_tokens: 130,
    })).toEqual({ actualInputTokens: 230, cachedTokens: 130 });
    expect(promptUsageCalibrationTokens({
      input_tokens: 100,
      cache_creation_input_tokens: 70,
      cache_read_input_tokens: 60,
    })).toEqual({ actualInputTokens: 100, cachedTokens: 100 });
  });
});
