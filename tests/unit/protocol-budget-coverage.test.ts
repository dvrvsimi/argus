import { randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  ProtocolContextRoutingTracker, projectProtocolContext, MAX_BUDGET_DELIVERED_INTERVALS,
  type BudgetBlockedSourceWork, type ProtocolContextCatalog, type ProtocolContextRoutingCoverage,
} from '../../src/context/protocol-context-router.js';
import { PromptBudgetEstimator, promptBudgetComponent, type PromptBudgetDecision } from '../../src/context/prompt-budget.js';
import { buildAuditReportV3, deriveAuditCoverage, parseAuditReportV3 } from '../../src/report/schema-v3.js';
import { resolveModelContextBudget } from '../../src/providers/model-context-limits.js';
import { fitProjectedBatchesToPromptBudget } from '../../src/agents/coordinator.js';
import type { AuditContext } from '../../src/types/index.js';

function catalog(withCore = false): ProtocolContextCatalog {
  return { profileId: `synthetic-${randomUUID()}`, profileSha256: 'a'.repeat(64), catalogSha256: 'b'.repeat(64),
    units: withCore ? [{ id: 'synthetic-core', kind: 'core', content: 'synthetic', surfaces: [], hunters: [],
      files: [], functions: [], claimIds: [], keywords: [], consumer: 'provider', broadHistorical: false }] : [] };
}

function blocked(): BudgetBlockedSourceWork {
  return { taskId: 'synthetic-task', lane: 'hunter:synthetic', file: 'src/Synthetic.sol', sourceSha256: 'c'.repeat(64),
    startLine: 1, endLine: 1, startOffset: 0, endOffset: 20, totalSourceChars: 40,
    reason: 'source-unit-too-large', decisionSha256: 'd'.repeat(64), estimatedTokens: 90_000, admissionTargetTokens: 80_000 };
}

function report(coverage: ProtocolContextRoutingCoverage) {
  return buildAuditReportV3({ auditId: randomUUID(), target: 'synthetic', timestamp: new Date().toISOString(),
    protocolContextMode: 'projected', scopeResolution: null, findings: [], body: {},
    coverage: deriveAuditCoverage({ findings: [], protocolContextRouting: coverage }) });
}

describe('prompt budget coverage reporting', () => {
  it('blocks clean reporting for mandatory source work even with no profile units', () => {
    const tracker = new ProtocolContextRoutingTracker(catalog(), new PromptBudgetEstimator());
    tracker.recordBudgetBlockedWork(blocked());
    const parsed = parseAuditReportV3(report(tracker.coverage()));
    expect(parsed.coverageStatus).toBe('degraded');
    expect(parsed.coverage.gaps).toContainEqual(expect.objectContaining({
      code: 'source-work-budget-blocked', phase: 'hunt', blocking: true, count: 1,
    }));
    expect(parsed.coverage.gaps.some((gap) => gap.code === 'provider-failure')).toBe(false);
    expect(parsed.coverage.protocolContext?.totalUnits).toBe(0);
    expect(parsed.coverage.protocolContext?.budgetBlockedWork).toEqual([blocked()]);
  });

  it('deduplicates unchanged work while preserving distinct same-line ranges and changed decisions', () => {
    const tracker = new ProtocolContextRoutingTracker(catalog());
    const work = blocked();
    tracker.recordBudgetBlockedWork(work);
    tracker.recordBudgetBlockedWork({ ...work });
    tracker.recordBudgetBlockedWork({ ...work, startOffset: 20, endOffset: 40 });
    tracker.recordBudgetBlockedWork({ ...work, decisionSha256: 'e'.repeat(64), admissionTargetTokens: 70_000 });
    work.file = 'mutated.sol';
    expect(tracker.coverage().budgetBlockedWork).toHaveLength(3);
    const snapshot = tracker.coverage().budgetBlockedWork!;
    snapshot[0]!.file = 'snapshot-mutated.sol';
    expect(tracker.coverage().budgetBlockedWork?.every((value) => value.file === 'src/Synthetic.sol')).toBe(true);
  });

  it.each([
    { file: '../escape.sol' }, { file: '/absolute.sol' }, { file: 'src/./Alias.sol' },
    { file: 'src\\Alias.sol' }, { taskId: 'not content\nfree' }, { sourceSha256: 'invalid' },
    { startLine: 2, endLine: 1 }, { endOffset: 41 }, { endOffset: undefined },
    { estimatedTokens: 80_000 }, { admissionTargetTokens: Number.NaN }, { rawPrompt: 'synthetic sentinel' },
  ])('rejects invalid or content-bearing blocked metadata %#', (change) => {
    const tracker = new ProtocolContextRoutingTracker(catalog());
    expect(() => tracker.recordBudgetBlockedWork({ ...blocked(), ...change } as BudgetBlockedSourceWork)).toThrow();
    expect(tracker.coverage().budgetBlockedWork).toEqual([]);
  });

  it('clears only exact delivered source identity and all its obsolete blocked decisions', () => {
    const tracker = new ProtocolContextRoutingTracker(catalog());
    const work = blocked();
    tracker.recordBudgetBlockedWork(work);
    tracker.recordBudgetBlockedWork({ ...work, decisionSha256: 'e'.repeat(64) });
    tracker.recordBudgetBlockedWork({ ...work, startOffset: 20, endOffset: 40 });
    const { taskId, lane, file, sourceSha256, startLine, endLine, startOffset, endOffset, totalSourceChars } = work;
    const identity = { taskId, lane, file, sourceSha256, startLine, endLine, startOffset, endOffset, totalSourceChars };
    tracker.recordBudgetWorkDelivered({ ...identity, sourceSha256: 'f'.repeat(64) });
    tracker.recordBudgetWorkDelivered({ ...identity, lane: 'other-lane' });
    expect(tracker.coverage().budgetBlockedWork).toHaveLength(3);
    tracker.recordBudgetWorkDelivered(identity);
    expect(tracker.coverage().budgetBlockedWork).toHaveLength(1);
    expect(tracker.coverage().budgetBlockedWork![0]).toMatchObject({ startOffset: 20, endOffset: 40 });
    tracker.recordBudgetWorkDelivered({ ...identity, startOffset: 20, endOffset: 40 });
    expect(tracker.coverage().budgetBlockedWork).toEqual([]);
    expect(report(tracker.coverage()).coverage.gaps.some((gap) => gap.code === 'source-work-budget-blocked')).toBe(false);
  });

  it('recovers an enclosing range only after the complete bounded fragment union is delivered', () => {
    const tracker = new ProtocolContextRoutingTracker(catalog());
    const work = { ...blocked(), endOffset: 40 };
    tracker.recordBudgetBlockedWork(work);
    const { taskId, lane, file, sourceSha256, startLine, endLine, startOffset, endOffset, totalSourceChars } = work;
    const identity = { taskId, lane, file, sourceSha256, startLine, endLine, startOffset, endOffset, totalSourceChars };
    tracker.recordBudgetWorkDelivered({ ...identity, taskId: 'right-child', startOffset: 21 });
    tracker.recordBudgetWorkDelivered({ ...identity, taskId: 'left-child', endOffset: 20 });
    tracker.recordBudgetWorkDelivered({ ...identity, taskId: 'left-duplicate', endOffset: 20 });
    expect(tracker.coverage().budgetBlockedWork).toHaveLength(1);
    for (const mismatch of [
      { lane: 'different-lane' }, { file: 'src/Different.sol' }, { sourceSha256: 'e'.repeat(64) }, { totalSourceChars: 41 },
    ]) {
      tracker.recordBudgetWorkDelivered({ ...identity, ...mismatch, startOffset: 20, endOffset: 21 });
      expect(tracker.coverage().budgetBlockedWork).toHaveLength(1);
    }
    tracker.recordBudgetWorkDelivered({ ...identity, taskId: 'gap-child', startOffset: 20, endOffset: 21 });
    expect(tracker.coverage().budgetBlockedWork).toEqual([]);
  });

  it('keeps complete-check lanes and legacy no-offset task identities isolated', () => {
    const tracker = new ProtocolContextRoutingTracker(catalog());
    const work = blocked();
    const legacy = { ...work };
    delete legacy.startOffset;
    delete legacy.endOffset;
    delete legacy.totalSourceChars;
    tracker.recordBudgetBlockedWork(legacy);
    tracker.recordBudgetBlockedWork({ ...work, lane: 'hunter-synthetic-checks' });
    const identity = { taskId: work.taskId, lane: work.lane, file: work.file, sourceSha256: work.sourceSha256,
      startLine: work.startLine, endLine: work.endLine };
    tracker.recordBudgetWorkDelivered({ ...identity, taskId: 'legacy-other-task' });
    tracker.recordBudgetWorkDelivered({ ...identity, startOffset: 0, endOffset: 20, totalSourceChars: 40 });
    expect(tracker.coverage().budgetBlockedWork).toHaveLength(2);
    tracker.recordBudgetWorkDelivered(identity);
    expect(tracker.coverage().budgetBlockedWork).toHaveLength(1);
    expect(tracker.coverage().budgetBlockedWork![0]!.lane).toBe('hunter-synthetic-checks');
  });

  it('bounds delivery aggregation without losing results and allows capacity-reducing merges after overflow', () => {
    const tracker = new ProtocolContextRoutingTracker(catalog());
    const identity = { taskId: 'synthetic', lane: 'synthetic', file: 'src/Synthetic.sol', sourceSha256: 'c'.repeat(64),
      startLine: 1, endLine: 1, startOffset: 0, endOffset: 1, totalSourceChars: 3 };
    tracker.recordBudgetWorkDelivered(identity);
    tracker.recordBudgetWorkDelivered({ ...identity, startOffset: 2, endOffset: 3 });
    for (let index = 0; index < MAX_BUDGET_DELIVERED_INTERVALS - 2; index++) {
      tracker.recordBudgetWorkDelivered({ ...identity, lane: `synthetic-${index}` });
    }
    const overflow = { ...identity, lane: 'overflow' };
    tracker.recordBudgetBlockedWork({ ...blocked(), ...overflow });
    const before = tracker.coverage();
    expect(tracker.recordBudgetWorkDelivered(overflow)).toBe(false);
    expect(tracker.coverage()).toEqual({ ...before, accountingFailures: [{
      code: 'capacity-exceeded', resource: 'delivered-source-intervals', limit: 10_000,
    }] });
    expect(tracker.coverage().budgetBlockedWork).toHaveLength(1);
    expect(tracker.recordBudgetWorkDelivered({ ...identity, lane: 'synthetic-0' })).toBe(true);
    expect(tracker.recordBudgetWorkDelivered({ ...identity, startOffset: 1, endOffset: 2 })).toBe(true);
    expect(tracker.recordBudgetWorkDelivered(overflow)).toBe(true);
    expect(tracker.coverage().budgetBlockedWork).toEqual([]);
    const parsed = parseAuditReportV3(report(tracker.coverage()));
    expect(parsed.coverage.gaps).toContainEqual(expect.objectContaining({
      code: 'protocol-context-accounting-failed', phase: 'hunt', blocking: true,
    }));
    expect(parsed.coverage.gaps.some((gap) => gap.code === 'provider-failure')).toBe(false);
  });

  it('distinguishes rejected admission from failed provider delivery and allows later actual delivery', () => {
    const active = catalog(true);
    const estimator = new PromptBudgetEstimator();
    const tracker = new ProtocolContextRoutingTracker(active, estimator);
    const rejected = projectProtocolContext(active, { phase: 'hunter', hunter: 'access-control' }).manifest;
    rejected.promptBudget = estimator.decision([promptBudgetComponent('synthetic', 'unknown', 'x'.repeat(300_000))]);
    tracker.recordProjection('rejected', rejected);
    tracker.recordOutcome('rejected', 'ok', 0); // Cannot override rejected pre-dispatch admission.
    const coverage = tracker.coverage();
    expect(coverage.budgetRejectedOnly).toBe(1);
    expect(coverage.failedDeliveryOnly).toBe(0);
    expect(coverage.units[0]?.disposition).toBe('budget-rejected-only');
    expect(report(coverage).coverage.gaps).toContainEqual(expect.objectContaining({
      code: 'protocol-context-budget-rejected', phase: 'hunt', blocking: true,
    }));
    const admitted = projectProtocolContext(active, { phase: 'hunter', hunter: 'access-control' }).manifest;
    admitted.promptBudget = estimator.decision([]);
    tracker.recordProjection('sent', admitted);
    tracker.recordOutcome('sent', 'provider-failure', 0);
    expect(tracker.coverage().failedDeliveryOnly).toBe(1);
    tracker.recordOutcome('sent', 'ok', 0);
    expect(tracker.coverage().delivered).toBe(1);
    expect(tracker.coverage().budgetRejectedOnly).toBe(0);
  });

  it('reads legacy summaries without new fields and validates dynamic decision policy bounds', () => {
    const active = catalog();
    const estimator = new PromptBudgetEstimator();
    const tracker = new ProtocolContextRoutingTracker(active, estimator);
    const legacy = tracker.coverage();
    delete legacy.budgetBlockedWork;
    delete legacy.budgetRejectedOnly;
    expect(parseAuditReportV3(report(legacy)).coverage.protocolContext?.promptBudget?.admissionTargetTokens).toBe(80_000);

    const policy = { schemaVersion: 1, provider: 'synthetic', model: 'synthetic-model', logicalCeilingTokens: 200_000,
      outputReserveTokens: 30_000, outputReserveSource: 'configured', safetyMarginTokens: 10_000,
      operationalInputCapTokens: 160_000, admissionTargetTokens: 160_000,
      provenance: { kind: 'conservative-unknown', note: 'synthetic fixture' } };
    const manifest = projectProtocolContext(active, { phase: 'hunter', hunter: 'access-control' }).manifest;
    manifest.promptBudget = { ...estimator.decision([]), logicalCeilingTokens: 200_000,
      admissionTargetTokens: 160_000, policy } as unknown as PromptBudgetDecision;
    tracker.recordProjection('dynamic', manifest);
    const dynamic = report(tracker.coverage());
    expect(dynamic.coverage.protocolContext?.promptBudget).toMatchObject({ logicalCeilingTokens: 200_000, admissionTargetTokens: 160_000 });
    expect(parseAuditReportV3(dynamic).coverage.protocolContext?.projections[0]?.manifest.promptBudget).toMatchObject({ policy });
    for (const invalid of [
      { logicalCeilingTokens: -1 }, { admissionTargetTokens: 200_001 },
      { admissionTargetTokens: 160_001 }, { policy: { ...policy, outputReserveTokens: 40_000 } },
    ]) {
      const mutated = structuredClone(dynamic);
      Object.assign(mutated.coverage.protocolContext!.projections[0]!.manifest.promptBudget!, invalid);
      expect(() => parseAuditReportV3(mutated)).toThrow();
    }
    const stricter = { ...manifest, promptBudget: { ...estimator.decision([]), logicalCeilingTokens: 120_000,
      admissionTargetTokens: 60_000 } as unknown as PromptBudgetDecision };
    tracker.recordProjection('stricter', stricter);
    expect(tracker.coverage().promptBudget).toMatchObject({ logicalCeilingTokens: 120_000, admissionTargetTokens: 60_000 });
  });

  it('serializes exhausted model reserves as zero admission, never as clean work', () => {
    const active = catalog();
    const policy = resolveModelContextBudget({ provider: 'synthetic', model: 'synthetic', outputReserveTokens: 110_000 });
    const estimator = new PromptBudgetEstimator();
    const decision = estimator.decision([], policy);
    expect(decision.admitted).toBe(false);
    expect(decision.admissionTargetTokens).toBe(0);
    const tracker = new ProtocolContextRoutingTracker(active, estimator);
    const manifest = projectProtocolContext(active, { phase: 'hunter', hunter: 'access-control' }).manifest;
    manifest.promptBudget = decision;
    tracker.recordProjection('no-capacity', manifest);
    tracker.recordBudgetBlockedWork({ ...blocked(), estimatedTokens: 0, admissionTargetTokens: 0 });
    const parsed = parseAuditReportV3(report(tracker.coverage()));
    expect(parsed.coverage.protocolContext?.promptBudget?.admissionTargetTokens).toBe(0);
    expect(parsed.coverage.gaps.some((gap) => gap.code === 'source-work-budget-blocked')).toBe(true);
  });

  it('retains actual model policy when all source work is blocked before any projection or call', () => {
    const active = catalog();
    const policy = resolveModelContextBudget({ provider: 'openai', model: 'gpt-5' });
    const estimator = new PromptBudgetEstimator();
    const tracker = new ProtocolContextRoutingTracker(active, estimator);
    const file = { path: 'src/Synthetic.sol', content: 'x', chars: 1 };
    const context = { files: [file], protocolContextRouting: { mode: 'projected', catalog: active,
      budgetEstimator: estimator, tracker } } as unknown as AuditContext;
    const plan = fitProjectedBatchesToPromptBudget(context, [{ files: [file], checkIds: [] }],
      () => estimator.decision([{ name: 'synthetic-overhead', contentClass: 'unknown', bytes: 600_000 }], policy));
    expect(plan.batches).toEqual([]);
    const coverage = tracker.coverage();
    expect(coverage.projections).toEqual([]);
    expect(coverage.promptBudget).toMatchObject({ logicalCeilingTokens: 400_000, admissionTargetTokens: 160_000, policies: [policy] });
    const parsed = parseAuditReportV3(report(coverage));
    expect(parsed.coverage.protocolContext?.promptBudget?.policies).toEqual([policy]);
    expect(parsed.coverage.providerCalls.logical).toBe(0);
    expect(parsed.coverage.gaps.some((gap) => gap.code === 'source-work-budget-blocked')).toBe(true);
  });

  it('bounds deduplicated policy metadata without retaining transient decision components', () => {
    const tracker = new ProtocolContextRoutingTracker(catalog());
    const estimator = new PromptBudgetEstimator();
    const policy = resolveModelContextBudget({ provider: 'synthetic', model: 'synthetic' });
    for (let index = 0; index < 256; index++) {
      tracker.recordBudgetDecision(estimator.decision([], { ...policy, model: `synthetic-${index}` }));
    }
    tracker.recordBudgetDecision(estimator.decision([{ name: 'transient-component', contentClass: 'unknown', bytes: 5 }],
      { ...policy, model: 'synthetic-0' }));
    expect(tracker.coverage().promptBudget?.policies).toHaveLength(256);
    expect(JSON.stringify(tracker.coverage())).not.toContain('transient-component');
    const before = tracker.coverage();
    expect(tracker.recordBudgetDecision(estimator.decision([], { ...policy, model: 'overflow' }))).toBe(false);
    expect(tracker.coverage()).toEqual({ ...before, accountingFailures: [{
      code: 'capacity-exceeded', resource: 'prompt-budget-policies', limit: 256,
    }] });
    expect(tracker.coverage().promptBudget?.policies).toHaveLength(256);
  });

  it.each(['BLR', 'BRL', 'LBR', 'LRB', 'RBL', 'RLB'])(
    'keeps source-only current-run coverage idempotent under %s event ordering', (order) => {
      const tracker = new ProtocolContextRoutingTracker(catalog());
      const work = blocked();
      const identity = { taskId: work.taskId, lane: work.lane, file: work.file, sourceSha256: work.sourceSha256,
        startLine: work.startLine, endLine: work.endLine, startOffset: 0, endOffset: 20, totalSourceChars: 40 };
      for (const event of order) {
        if (event === 'B') tracker.recordBudgetBlockedWork(work);
        else tracker.recordBudgetWorkDelivered({ ...identity, taskId: `${event}-child`,
          startOffset: event === 'L' ? 0 : 10, endOffset: event === 'L' ? 10 : 20 });
      }
      expect(tracker.coverage().budgetBlockedWork).toEqual([]);
      tracker.recordBudgetBlockedWork(work);
      tracker.recordBudgetBlockedWork({ ...work, decisionSha256: 'e'.repeat(64) });
      expect(tracker.coverage().budgetBlockedWork).toEqual([]);
      tracker.recordBudgetBlockedWork({ ...work, sourceSha256: 'f'.repeat(64) });
      tracker.recordBudgetBlockedWork({ ...work, lane: 'complete-check-lane' });
      expect(tracker.coverage().budgetBlockedWork).toHaveLength(2);
    },
  );

  it.each([true, false])('retains exact legacy terminal delivery with block-first=%s', (blockFirst) => {
    const tracker = new ProtocolContextRoutingTracker(catalog());
    const work = blocked();
    delete work.startOffset;
    delete work.endOffset;
    delete work.totalSourceChars;
    const identity = { taskId: work.taskId, lane: work.lane, file: work.file, sourceSha256: work.sourceSha256,
      startLine: work.startLine, endLine: work.endLine };
    if (blockFirst) tracker.recordBudgetBlockedWork(work);
    tracker.recordBudgetWorkDelivered(identity);
    tracker.recordBudgetBlockedWork(work);
    expect(tracker.coverage().budgetBlockedWork).toEqual([]);
    tracker.recordBudgetBlockedWork({ ...work, taskId: 'another-task' });
    expect(tracker.coverage().budgetBlockedWork).toHaveLength(1);
  });

  it('bounds blocked-work and legacy-delivery metadata with sticky first-failure records', () => {
    const tracker = new ProtocolContextRoutingTracker(catalog());
    for (let index = 0; index < 10_000; index++) tracker.recordBudgetBlockedWork({ ...blocked(), taskId: `work-${index}` });
    const before = tracker.coverage();
    expect(tracker.recordBudgetBlockedWork({ ...blocked(), taskId: 'overflow' })).toBe(false);
    expect(tracker.coverage()).toEqual({ ...before, accountingFailures: [{
      code: 'capacity-exceeded', resource: 'blocked-source-work', limit: 10_000,
    }] });
    const legacy = new ProtocolContextRoutingTracker(catalog());
    const identity = { taskId: 'synthetic', lane: 'synthetic', file: 'src/Synthetic.sol', sourceSha256: 'c'.repeat(64), startLine: 1, endLine: 1 };
    for (let index = 0; index < 10_000; index++) legacy.recordBudgetWorkDelivered({ ...identity, taskId: `delivered-${index}` });
    expect(legacy.recordBudgetWorkDelivered({ ...identity, taskId: 'overflow' })).toBe(false);
    expect(legacy.coverage().accountingFailures).toEqual([{
      code: 'capacity-exceeded', resource: 'legacy-source-deliveries', limit: 10_000,
    }]);
    tracker.recordAccountingFailure({ code: 'invalid-metadata', resource: 'delivered-source-intervals' });
    tracker.recordAccountingFailure({ code: 'capacity-exceeded', resource: 'delivered-source-intervals', limit: 10_000 });
    tracker.recordAccountingFailure({ code: 'invalid-metadata', resource: 'delivered-source-intervals' });
    expect(tracker.coverage().accountingFailures).toContainEqual({ code: 'invalid-metadata', resource: 'delivered-source-intervals' });
    expect(tracker.coverage().accountingFailures).toHaveLength(2);
  });
});
