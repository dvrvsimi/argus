import { describe, expect, it } from 'vitest';

import {
  buildHunterPayload,
  buildLegacyTargetedProtocolContextSegment,
  buildProtocolInvariantsSegment,
  MAX_INLINE_EVIDENCE_FILES,
  maximumInlineEvidenceCorpusBytes,
  selectRelevantEvidenceFiles,
} from '../../src/agents/coordinator-prompts.js';
import {
  ensureProjectedSpecificCheckBundles,
  fitProjectedBatchesToPromptBudget,
  projectedSourceBatchCharacterLimit,
  routePriorStateForBatch,
} from '../../src/agents/coordinator.js';
import { batchFiles, MAX_CHARS_PER_BATCH, type PriorCandidate } from '../../src/agents/hunters.js';
import { loadProtocols, type ProtocolMatch } from '../../src/context/protocol-context.js';
import { buildPathHunterPreamble } from '../../src/context/hunter-preamble.js';
import {
  buildProtocolContextCatalog,
  bindProtocolContextPrompt,
  projectProtocolContext,
  ProtocolContextRoutingTracker,
  scopeProtocolContextCatalog,
  scopeProtocolContextCatalogToAvailableHunters,
  scopeProtocolMatchForProvider,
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
        targetFiles: ['src/Vault.sol'],
      }],
      knownIssueClaims: [{
        id: 'SYN-KI-1',
        title: 'Historical settlement behavior',
        claim: 'A prior settlement defect was fixed.',
        status: 'fixed',
        source: { kind: 'project-documentation', reference: 'docs/KNOWN.md', pinnedRevision: 'abc123' },
        affectedSurfaces: ['claims'],
        auditTreatment: 'Run the regression check.',
        fixedIn: 'v2.0.0',
        regressionChecks: ['confirm the replacement guard'],
      }],
      intendedDesignClaims: [{
        id: 'SYN-ID-1',
        title: 'Settlement accounting is check-bound',
        claim: 'Settlement is expected to preserve the assigned liability invariant.',
        status: 'accepted',
        source: {
          kind: 'project-documentation',
          reference: 'https://example.test/specification',
          additionalReferences: ['docs/DESIGN.md'],
          pinnedRevision: 'abc123',
        },
        affectedSurfaces: ['settlement'],
        auditTreatment: 'Verify the claim against the assigned implementation check.',
        verifyAgainst: ['SYN-CHECK-1'],
      }],
      postMortemAttackPlaybook: [{
        incident: 'Synthetic settlement incident',
        source: 'synthetic://incident',
        attackLesson: 'Trace snapshot freshness.',
        waysToBreak: ['reuse a stale snapshot'],
        entryPoints: ['settle'],
      }],
      compositeAttackProfile: {
        highLeverageInvariants: [{
          slot: 'Vault::liabilities',
          claim: 'Recorded liabilities remain covered by held assets.',
        }],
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
  it('excludes file-bound profile units outside an explicit scope in both context modes', () => {
    const match = protocolMatch();
    const fullCatalog = buildProtocolContextCatalog(match);
    const scoped = scopeProtocolContextCatalog(fullCatalog, ['src/Other.sol']);
    const scopedLegacy = scopeProtocolMatchForProvider(match, ['src/Other.sol']);

    expect(scoped.alignment).toMatchObject({
      explicitlyScoped: true,
      fileBoundProviderUnits: 4,
      inScopeProviderUnits: 0,
      excludedFromProvider: 4,
    });
    expect(scoped.catalog.units.find((unit) => unit.id === 'search-area:1')?.consumer).toBe('manual');
    expect(scoped.catalog.units.find((unit) => unit.id === 'specific-check:SYN-CHECK-1')?.consumer).toBe('manual');
    expect(scoped.catalog.units.find((unit) => unit.id === 'known-issue:SYN-KI-1')?.consumer).toBe('manual');
    expect(scoped.catalog.units.find((unit) => unit.id === 'known-issue:SYN-KI-1')?.files).toEqual(['docs/KNOWN.md']);
    expect(scoped.catalog.units.find((unit) => unit.id === 'intended-design:SYN-ID-1')?.files)
      .toEqual(['docs/DESIGN.md', 'src/Vault.sol']);
    expect(scoped.catalog.units.find((unit) => unit.id === 'core:protocol')?.consumer).toBe('provider');
    expect(scopedLegacy.entry.aggressiveSearchAreas).toEqual([]);
    expect(scopedLegacy.entry.specificChecks).toEqual([]);
    expect(scopedLegacy.entry.knownIssueClaims).toEqual([]);
    expect(scopedLegacy.entry.intendedDesignClaims).toEqual([]);
  });

  it('requires every declared specific-check file in projected scope without changing legacy filtering', () => {
    const match = protocolMatch();
    const check = match.entry.specificChecks?.[0];
    if (typeof check === 'string' || !check) throw new Error('synthetic check missing');
    check.targetFiles = ['src/Vault.sol', 'src/Policy.sol'];

    const scoped = scopeProtocolContextCatalog(
      buildProtocolContextCatalog(match),
      ['src/Vault.sol'],
    );
    const scopedLegacy = scopeProtocolMatchForProvider(match, ['src/Vault.sol']);

    expect(scoped.catalog.units.find((unit) =>
      unit.id === 'specific-check:SYN-CHECK-1'
    )?.consumer).toBe('manual');
    expect(scopedLegacy.entry.specificChecks).toHaveLength(1);
  });

  it('canonicalizes checkout-relative profile files against a unique multi-checkout scope suffix', () => {
    const scoped = scopeProtocolContextCatalog(
      buildProtocolContextCatalog(protocolMatch()),
      ['origin-dollar/src/Vault.sol'],
    );

    expect(scoped.catalog.units.find((unit) => unit.id === 'search-area:1')).toMatchObject({
      consumer: 'provider',
      files: ['origin-dollar/src/Vault.sol'],
    });
    expect(scoped.catalog.units.find((unit) =>
      unit.id === 'specific-check:SYN-CHECK-1'
    )).toMatchObject({
      consumer: 'provider',
      files: ['origin-dollar/src/Vault.sol'],
    });
  });

  it('fails closed when a checkout-relative profile file has multiple scoped suffix matches', () => {
    const scoped = scopeProtocolContextCatalog(
      buildProtocolContextCatalog(protocolMatch()),
      ['origin-dollar/src/Vault.sol', 'arm-oeth/src/Vault.sol'],
    );

    expect(scoped.catalog.units.find((unit) => unit.id === 'search-area:1')?.consumer)
      .toBe('manual');
    expect(scoped.catalog.units.find((unit) =>
      unit.id === 'specific-check:SYN-CHECK-1'
    )?.consumer).toBe('manual');
  });

  it('routes compact high-leverage invariants as mandatory stable context', () => {
    const catalog = buildProtocolContextCatalog(protocolMatch());
    const projection = projectProtocolContext(catalog, {
      phase: 'hunter', hunter: 'token-behavior', round: 1,
    });

    expect(catalog.units.find((unit) =>
      unit.id === 'core:high-leverage-invariants'
    )?.content).toContain('Vault::liabilities');
    expect(projection.manifest.selected).toContainEqual(expect.objectContaining({
      unitId: 'core:high-leverage-invariants',
      reason: 'mandatory-core',
      layer: 'stable',
    }));
  });

  it('makes exclusively unavailable hunter assignments manual-only', () => {
    const match = protocolMatch();
    const check = match.entry.specificChecks?.[0];
    if (typeof check === 'string' || !check) throw new Error('synthetic check missing');
    check.hunters = ['slot-graph', 'access-control'];
    match.entry.hunterAssignments!.push({
      hunter: 'slot-graph',
      goal: 'Inspect compiler-backed storage pairs.',
      checkIds: ['SYN-CHECK-1'],
    });
    const scoped = scopeProtocolContextCatalogToAvailableHunters(
      buildProtocolContextCatalog(match),
      ['access-control'],
    );

    expect(scoped.units.find(({ id }) => id === 'assignment:slot-graph:3')?.consumer)
      .toBe('manual');
    expect(scoped.units.find(({ id }) => id === 'specific-check:SYN-CHECK-1')?.consumer)
      .toBe('provider');
    expect(scoped.units.find(({ id }) => id === 'assignment:access-control:1')?.consumer)
      .toBe('provider');
  });

  it('routes file-bound specific checks only after explicit complete-bundle admission', () => {
    const match = protocolMatch();
    const check = match.entry.specificChecks?.[0];
    if (typeof check === 'string' || !check) throw new Error('synthetic check missing');
    check.targetFiles = ['src/Vault.sol', 'src/Policy.sol'];
    const catalog = buildProtocolContextCatalog(match);
    const withoutAdmission = projectProtocolContext(catalog, {
      phase: 'hunter', hunter: 'access-control', round: 1,
      batchFiles: ['src/Vault.sol', 'src/Policy.sol'],
    });
    const incompleteAdmission = projectProtocolContext(catalog, {
      phase: 'hunter', hunter: 'access-control', round: 1,
      batchFiles: ['src/Vault.sol'],
      checkIds: ['SYN-CHECK-1'],
    });
    const admitted = projectProtocolContext(catalog, {
      phase: 'hunter', hunter: 'access-control', round: 1,
      batchFiles: ['src/Vault.sol', 'src/Policy.sol'],
      checkIds: ['SYN-CHECK-1'],
    });

    expect(withoutAdmission.manifest.selected.map((item) => item.unitId))
      .not.toContain('specific-check:SYN-CHECK-1');
    expect(incompleteAdmission.manifest.selected.map((item) => item.unitId))
      .not.toContain('specific-check:SYN-CHECK-1');
    expect(admitted.manifest.selected).toContainEqual(expect.objectContaining({
      unitId: 'specific-check:SYN-CHECK-1',
      reason: 'hunter-assignment',
    }));
    expect(admitted.manifest.stableRoutingKeySha256)
      .not.toBe(withoutAdmission.manifest.stableRoutingKeySha256);

    const wrongHunter = projectProtocolContext(catalog, {
      phase: 'hunter', hunter: 'reentrancy', round: 1,
      batchFiles: ['src/Vault.sol', 'src/Policy.sol'],
      checkIds: ['SYN-CHECK-1'],
    });
    expect(wrongHunter.manifest.selected.map((item) => item.unitId))
      .not.toContain('specific-check:SYN-CHECK-1');
  });

  it('does not re-admit a whole-file check through same-file candidates when source is partial', () => {
    const catalog = buildProtocolContextCatalog(protocolMatch());
    const request = {
      phase: 'hunter' as const, hunter: 'access-control', batchFiles: ['src/Vault.sol'],
      checkIds: [], candidates: [{ id: 'synthetic-current', status: 'needs-context', file: 'src/Vault.sol' }],
    };
    const legacyFull = projectProtocolContext(catalog, request);
    expect(legacyFull.manifest.selected.some((unit) => unit.unitId === 'specific-check:SYN-CHECK-1')).toBe(true);
    const partial = projectProtocolContext(catalog, { ...request, completeBatchFiles: [] });
    expect(partial.manifest.selected.some((unit) => unit.unitId === 'specific-check:SYN-CHECK-1')).toBe(false);
    const tracker = new ProtocolContextRoutingTracker(catalog);
    tracker.recordProjection('synthetic-fragment', partial.manifest);
    tracker.recordOutcome('synthetic-fragment', 'ok', 0);
    const identity = { taskId: 'synthetic-source', lane: 'hunter-access-control', file: 'src/Vault.sol',
      sourceSha256: 'f'.repeat(64), startLine: 1, endLine: 1, startOffset: 0, endOffset: 20, totalSourceChars: 20 };
    tracker.recordBudgetBlockedWork({ ...identity, reason: 'source-unit-too-large', decisionSha256: 'e'.repeat(64),
      estimatedTokens: 90_000, admissionTargetTokens: 80_000 });
    tracker.recordBudgetWorkDelivered({ ...identity, taskId: 'left', endOffset: 10 });
    tracker.recordBudgetWorkDelivered({ ...identity, taskId: 'right', startOffset: 10 });
    const routing = tracker.coverage();
    expect(routing.budgetBlockedWork).toEqual([]);
    expect(routing.units.find((unit) => unit.unitId === 'specific-check:SYN-CHECK-1'))
      .toMatchObject({ disposition: 'never-routed', deliveredCallNames: [] });
    const coverage = deriveAuditCoverage({ findings: [], protocolContextRouting: routing });
    expect(coverage.status).toBe('degraded');
    expect(coverage.gaps).toContainEqual(expect.objectContaining({ code: 'protocol-context-never-routed', blocking: true }));
    expect(coverage.gaps.some((gap) => gap.code === 'source-work-budget-blocked')).toBe(false);
    const explicitButPartial = projectProtocolContext(catalog, { ...request,
      checkIds: ['SYN-CHECK-1'], completeBatchFiles: [] });
    expect(explicitButPartial.manifest.selected.some((unit) => unit.unitId === 'specific-check:SYN-CHECK-1')).toBe(false);
  });

  it('requires complete check files in both the current batch and explicit complete-file inventory', () => {
    const match = protocolMatch();
    const check = match.entry.specificChecks?.[0];
    if (typeof check === 'string' || !check) throw new Error('synthetic check missing');
    check.targetFiles = ['src/Vault.sol', 'src/Policy.sol'];
    const catalog = buildProtocolContextCatalog(match);
    const base = { phase: 'hunter' as const, hunter: 'access-control',
      checkIds: ['SYN-CHECK-1'], candidates: [{ id: 'synthetic-current', status: 'needs-context', file: 'src/Vault.sol' }] };
    for (const [batchFiles, completeBatchFiles] of [
      [['src/Vault.sol'], ['src/Vault.sol', 'src/Policy.sol']],
      [['src/Vault.sol', 'src/Policy.sol'], ['src/Vault.sol']],
      [['src/Vault.sol', 'src/Policy.sol'], ['src/Policy.sol']],
    ]) {
      const projected = projectProtocolContext(catalog, { ...base, batchFiles, completeBatchFiles });
      expect(projected.manifest.selected.some((unit) => unit.unitId === 'specific-check:SYN-CHECK-1')).toBe(false);
    }
    const complete = projectProtocolContext(catalog, { ...base, batchFiles: check.targetFiles, completeBatchFiles: check.targetFiles });
    expect(complete.manifest.selected.some((unit) => unit.unitId === 'specific-check:SYN-CHECK-1')).toBe(true);
  });

  it('binds normalized complete-file metadata into both routing identities', () => {
    const catalog = buildProtocolContextCatalog(protocolMatch());
    const base = { phase: 'hunter' as const, hunter: 'access-control', batchFiles: ['src/Vault.sol'] };
    const legacy = projectProtocolContext(catalog, base);
    const explicit = projectProtocolContext(catalog, { ...base, completeBatchFiles: ['src/Vault.sol'] });
    const normalized = projectProtocolContext(catalog, { ...base, completeBatchFiles: ['./src/Vault.sol', 'src/Vault.sol'] });
    const partial = projectProtocolContext(catalog, { ...base, completeBatchFiles: [] });
    for (const key of ['routingInputSha256', 'stableRoutingKeySha256'] as const) {
      expect(explicit.manifest[key]).toBe(legacy.manifest[key]);
      expect(normalized.manifest[key]).toBe(explicit.manifest[key]);
      expect(partial.manifest[key]).not.toBe(explicit.manifest[key]);
    }
  });

  it('forms complete protocol-agnostic check bundles and refuses oversized bundles', () => {
    const match = protocolMatch();
    const check = match.entry.specificChecks?.[0];
    if (typeof check === 'string' || !check) throw new Error('synthetic check missing');
    check.targetFiles = ['src/Vault.sol', 'src/Policy.sol'];
    const catalog = buildProtocolContextCatalog(match);
    const files = [
      { path: 'src/Vault.sol', content: 'v', chars: 40 },
      { path: 'src/Policy.sol', content: 'p', chars: 40 },
      { path: 'src/Other.sol', content: 'o', chars: 40 },
    ];
    const routing = {
      mode: 'projected' as const,
      catalog,
      budgetEstimator: new PromptBudgetEstimator(),
      tracker: new ProtocolContextRoutingTracker(catalog),
    };
    const context = { files, protocolContextRouting: routing } as unknown as AuditContext;

    const complete = ensureProjectedSpecificCheckBundles(
      context,
      'access-control',
      [[files[0]], [files[2]]],
      100,
    );
    expect(complete.some((batch) => {
      const paths = batch.files.map((file) => file.path);
      return paths.includes('src/Vault.sol') && paths.includes('src/Policy.sol');
    })).toBe(true);
    expect(complete.every((batch) =>
      batch.files.reduce((sum, file) => sum + file.chars, 0) <= 100
    )).toBe(true);
    expect(complete.filter((batch) => batch.checkIds.includes('SYN-CHECK-1')))
      .toHaveLength(1);

    const partialCandidate = projectProtocolContext(catalog, {
      phase: 'hunter', hunter: 'access-control', round: 2,
      batchFiles: ['src/Vault.sol'],
      candidates: [{ id: 'candidate-1', file: 'src/Vault.sol' }],
    });
    const completeCandidate = projectProtocolContext(catalog, {
      phase: 'hunter', hunter: 'access-control', round: 2,
      batchFiles: ['src/Vault.sol', 'src/Policy.sol'],
      candidates: [{ id: 'candidate-1', file: 'src/Vault.sol' }],
    });
    expect(partialCandidate.manifest.selected.map((item) => item.unitId))
      .not.toContain('specific-check:SYN-CHECK-1');
    expect(completeCandidate.manifest.selected).toContainEqual(expect.objectContaining({
      unitId: 'specific-check:SYN-CHECK-1',
      reason: 'candidate-match',
      layer: 'variable',
    }));

    const oversizedFiles = files.map((file) => ({ ...file, chars: 60 }));
    const oversizedContext = {
      files: oversizedFiles,
      protocolContextRouting: routing,
    } as unknown as AuditContext;
    const oversized = ensureProjectedSpecificCheckBundles(
      oversizedContext,
      'access-control',
      [[oversizedFiles[0]], [oversizedFiles[1]]],
      100,
    );
    expect(oversized.some((batch) => {
      const paths = batch.files.map((file) => file.path);
      return paths.includes('src/Vault.sol') && paths.includes('src/Policy.sol');
    })).toBe(false);
    expect(oversized.some((batch) => batch.checkIds.includes('SYN-CHECK-1')))
      .toBe(false);

    const missingContext = {
      files: [files[0], files[2]],
      protocolContextRouting: routing,
    } as unknown as AuditContext;
    const missing = ensureProjectedSpecificCheckBundles(
      missingContext,
      'access-control',
      [[files[0]], [files[2]]],
      100,
    );
    expect(missing.some((batch) => batch.checkIds.includes('SYN-CHECK-1')))
      .toBe(false);

    const missingTracker = new ProtocolContextRoutingTracker(catalog);
    missing.forEach((batch, index) => {
      const projection = projectProtocolContext(catalog, {
        phase: 'hunter', hunter: 'access-control', round: 1,
        batchFiles: batch.files.map((file) => file.path),
        checkIds: batch.checkIds,
      });
      const callName = `missing-bundle-${index}`;
      missingTracker.recordProjection(callName, projection.manifest);
      missingTracker.recordOutcome(callName, 'ok', 1);
    });
    expect(missingTracker.coverage().units.find((unit) =>
      unit.unitId === 'specific-check:SYN-CHECK-1'
    )?.disposition).toBe('never-routed');
  });

  it('splits projected batches against the exact current-round prompt decision', () => {
    const catalog = buildProtocolContextCatalog(protocolMatch());
    const estimator = new PromptBudgetEstimator();
    const files = [
      { path: 'src/A.sol', content: '', chars: 150_000 },
      { path: 'src/B.sol', content: '', chars: 150_000 },
    ];
    const context = {
      files,
      protocolContextRouting: {
        mode: 'projected' as const,
        catalog,
        budgetEstimator: estimator,
        tracker: new ProtocolContextRoutingTracker(catalog, estimator),
      },
    } as unknown as AuditContext;
    const priorState = 'p'.repeat(60_000);
    const decide = (batch: { files: typeof files }) => estimator.decision([
      promptBudgetComponent(
        'cacheable_prefix',
        'unknown',
        's'.repeat(batch.files.reduce((sum, file) => sum + file.chars, 0)),
      ),
      promptBudgetComponent('variable_tail', 'prose-xml', priorState),
    ]);

    const plan = fitProjectedBatchesToPromptBudget(
      context,
      [{ files, checkIds: [] }],
      decide,
    );

    expect(plan.batches).toHaveLength(2);
    expect(plan.batches.every((batch) => decide(batch).admitted)).toBe(true);
    expect(plan.unsplittableBatches).toBe(0);
  });

  it('routes detailed prior state by source batch and retains compact pointers for the remainder', () => {
    const catalog = buildProtocolContextCatalog(protocolMatch());
    const estimator = new PromptBudgetEstimator();
    const files = [
      { path: 'src/A.sol', content: '', chars: 1 },
      { path: 'src/B.sol', content: '', chars: 1 },
    ];
    const context = {
      files,
      protocolContextRouting: {
        mode: 'projected' as const,
        catalog,
        budgetEstimator: estimator,
        tracker: new ProtocolContextRoutingTracker(catalog, estimator),
      },
    } as unknown as AuditContext;
    const candidates: PriorCandidate[] = Array.from({ length: 40 }, (_, index) => ({
      id: `candidate-${index}`,
      type: 'reentrancy',
      status: 'needs-context',
      severityGuess: 'low',
      file: index < 10 ? 'src/A.sol' : 'src/B.sol',
      function: `function${index}`,
      hypothesis: index < 10 ? `A_DETAIL_${index}` : `B_ONLY_EVIDENCE_${index}`,
      evidence: index < 10 ? `A_EVIDENCE_${index}` : `B_ONLY_EVIDENCE_${index}`,
      nextProbe: 'Inspect the matching source batch.',
      hunter: 'reentrancy',
    }));

    const routed = routePriorStateForBatch(
      context,
      'access-control',
      [files[0]],
      [],
      [],
      candidates,
      1,
    );

    expect(routed.candidates).toHaveLength(10);
    expect(routed.candidates.every((candidate) => candidate.file === 'src/A.sol')).toBe(true);
    expect(routed.rendered).toContain('A_EVIDENCE_0');
    expect(routed.rendered).toContain('candidate-39');
    expect(routed.rendered).not.toContain('B_ONLY_EVIDENCE_39');
  });

  it('isolates fitting check bundles and reports bundles that cannot fit intact', () => {
    const match = protocolMatch();
    const check = match.entry.specificChecks?.[0];
    if (typeof check === 'string' || !check) throw new Error('synthetic check missing');
    check.targetFiles = ['src/Vault.sol', 'src/Policy.sol'];
    const catalog = buildProtocolContextCatalog(match);
    const estimator = new PromptBudgetEstimator();
    const files = [
      { path: 'src/Vault.sol', content: '', chars: 90_000 },
      { path: 'src/Policy.sol', content: '', chars: 90_000 },
      { path: 'src/Other.sol', content: '', chars: 90_000 },
    ];
    const context = {
      files,
      protocolContextRouting: {
        mode: 'projected' as const,
        catalog,
        budgetEstimator: estimator,
        tracker: new ProtocolContextRoutingTracker(catalog, estimator),
      },
    } as unknown as AuditContext;
    const decide = (batch: { files: typeof files }) => estimator.decision([
      promptBudgetComponent(
        'cacheable_prefix',
        'unknown',
        's'.repeat(batch.files.reduce((sum, file) => sum + file.chars, 0)),
      ),
    ]);

    const isolated = fitProjectedBatchesToPromptBudget(
      context,
      [{ files, checkIds: ['SYN-CHECK-1'] }],
      decide,
    );
    expect(isolated.batches).toHaveLength(2);
    expect(isolated.batches.find((batch) => batch.checkIds.includes('SYN-CHECK-1'))?.files)
      .toEqual(files.slice(0, 2));
    expect(isolated.omittedCheckIds).toEqual([]);
    expect(isolated.batches.every((batch) => decide(batch).admitted)).toBe(true);

    const constrained = fitProjectedBatchesToPromptBudget(
      context,
      [{ files: files.slice(0, 2), checkIds: ['SYN-CHECK-1'] }],
      () => estimator.decision([
        promptBudgetComponent('variable_tail', 'prose-xml', 'p'.repeat(310_000)),
      ]),
    );
    expect(constrained.omittedCheckIds).toEqual(['SYN-CHECK-1']);
    expect(constrained.batches.every((batch) => batch.checkIds.length === 0)).toBe(true);
  });

  it('preserves unassigned file-bound checks only for hunters that selected a required file', () => {
    const match = protocolMatch();
    match.entry.hunterAssignments = [];
    const catalog = buildProtocolContextCatalog(match);
    const files = [
      { path: 'src/Vault.sol', content: 'v', chars: 20 },
      { path: 'src/Other.sol', content: 'o', chars: 20 },
    ];
    const context = {
      files,
      protocolContextRouting: {
        mode: 'projected',
        catalog,
        budgetEstimator: new PromptBudgetEstimator(),
        tracker: new ProtocolContextRoutingTracker(catalog),
      },
    } as unknown as AuditContext;

    const related = ensureProjectedSpecificCheckBundles(
      context, 'access-control', [[files[0]]], 100,
    );
    const unrelated = ensureProjectedSpecificCheckBundles(
      context, 'access-control', [[files[1]]], 100,
    );

    expect(related[0].checkIds).toContain('SYN-CHECK-1');
    expect(unrelated.some((batch) => batch.checkIds.includes('SYN-CHECK-1')))
      .toBe(false);
  });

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
      checkIds: ['SYN-CHECK-1'],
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
    expect(meta.manifest.selected.map((item) => item.unitId)).not.toContain('known-issue:SYN-KI-1');
    expect(meta.manifest.selected.map((item) => item.unitId)).toContain('composite-chain:SYN-CHAIN-1');
    expect(meta.manifest.selected).toContainEqual(expect.objectContaining({
      unitId: 'critical-flow:1', reason: 'phase-fallback',
    }));
    expect(meta.manifest.selected.map((item) => item.unitId)).not.toContain('assignment:adversarial:2');
    expect(adversarial.manifest.selected.map((item) => item.unitId)).toContain('historical:1');
    expect(adversarial.manifest.selected.map((item) => item.unitId)).toContain('post-mortem:1');
    expect(adversarial.manifest.selected.map((item) => item.unitId)).toContain('known-issue:SYN-KI-1');
    expect(adversarial.manifest.selected.map((item) => item.unitId)).toContain('assignment:adversarial:2');
    expect(validator.manifest.selected.map((item) => item.unitId)).toContain('historical:1');
    expect(validator.manifest.selected.map((item) => item.unitId)).toContain('known-issue:SYN-KI-1');
    expect(ordinary.manifest.selected).toEqual(expect.arrayContaining([
      expect.objectContaining({ unitId: 'search-area:1', reason: 'file-match' }),
      expect.objectContaining({ unitId: 'specific-check:SYN-CHECK-1', reason: 'hunter-assignment' }),
      expect.objectContaining({ unitId: 'intended-design:SYN-ID-1', reason: 'file-match' }),
    ]));
  });

  it('binds intended-design claims to local references and verifyAgainst check files', () => {
    const catalog = buildProtocolContextCatalog(protocolMatch());
    const claim = catalog.units.find((unit) => unit.id === 'intended-design:SYN-ID-1');

    expect(claim?.files).toEqual(['docs/DESIGN.md', 'src/Vault.sol']);
    expect(claim?.claimIds).toEqual(['SYN-ID-1', 'SYN-CHECK-1']);
    const projection = projectProtocolContext(catalog, {
      phase: 'hunter', hunter: 'token-behavior', round: 1,
      batchFiles: ['src/Vault.sol'],
    });
    expect(projection.manifest.selected).toContainEqual(expect.objectContaining({
      unitId: 'intended-design:SYN-ID-1', reason: 'file-match', layer: 'stable',
    }));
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
      candidates: [{ id: 'candidate-active', status: 'needs-context', hypothesis: 'Recheck SYN-ID-1.' }],
    });
    const falsified = projectProtocolContext(catalog, {
      phase: 'hunter', hunter: 'access-control', round: 3,
      candidates: [{ id: 'candidate-dead', status: 'falsified', hypothesis: 'Recheck SYN-ID-1.' }],
    });

    expect(beforeCandidate.manifest.selected.map((item) => item.unitId)).not.toContain('intended-design:SYN-ID-1');
    expect(beforeCandidate.manifest.omitted).toContainEqual({
      unitId: 'intended-design:SYN-ID-1', reason: 'no-routing-match',
    });
    expect(active.manifest.selected).toContainEqual(expect.objectContaining({
      unitId: 'intended-design:SYN-ID-1', reason: 'candidate-match', layer: 'variable',
    }));
    expect(falsified.manifest.selected.map((item) => item.unitId)).not.toContain('intended-design:SYN-ID-1');
    expect(falsified.manifest.omitted).toContainEqual({
      unitId: 'intended-design:SYN-ID-1', reason: 'lifecycle-excluded',
    });
  });

  it('keeps the per-lane prefix stable across rounds while candidate context changes', () => {
    const catalog = buildProtocolContextCatalog(protocolMatch());
    const roundOne = projectProtocolContext(catalog, {
      phase: 'hunter', hunter: 'access-control', round: 1,
      batchFiles: ['src/Other.sol'],
    });
    const roundThree = projectProtocolContext(catalog, {
      phase: 'hunter', hunter: 'access-control', round: 3,
      batchFiles: ['src/Other.sol'],
      candidates: [{ id: 'candidate', status: 'needs-poc', hypothesis: 'SYN-ID-1 remains reachable.' }],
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
      candidates: [{ id: 'same-id', status: 'needs-context', hypothesis: 'Recheck SYN-ID-1.' }],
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
      protocolContextMode: 'projected',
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
