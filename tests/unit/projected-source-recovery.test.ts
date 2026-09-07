import { createHash, randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { fitProjectedBatchesToPromptBudget, projectedBatchSourceKey, prepareTargetedDiscoveryPrompt, targetedPromptSourceFiles, recordProjectedSourceDelivery, hunterPromptBudgetDecision, ProjectedSourceBudgetError, pushFailedHunterResult, type HunterOutputIssue, type HunterRunResult } from '../../src/agents/coordinator.js';
import { formatBatchCode, promptSourceRange, splitPromptSourceFile } from '../../src/agents/hunters.js';
import { PromptBudgetEstimator, promptBudgetComponent } from '../../src/context/prompt-budget.js';
import { ProtocolContextRoutingTracker, type BudgetBlockedSourceWork, type ProtocolContextCatalog } from '../../src/context/protocol-context-router.js';
import type { AuditContext, FileContent } from '../../src/types/index.js';
import type { DiscoveryTask } from '../../src/agents/targeted-discovery.js';
import type { HunterConfig } from '../../src/agents/hunters.js';

function fixture(content: string) {
  const file = { path: 'src/Synthetic.sol', content, chars: content.length };
  const estimator = new PromptBudgetEstimator();
  const catalog: ProtocolContextCatalog = { profileId: 'synthetic', profileSha256: 'a'.repeat(64), catalogSha256: 'b'.repeat(64), units: [] };
  const tracker = new ProtocolContextRoutingTracker(catalog, estimator);
  const context = { auditId: randomUUID(), files: [file], protocolContextRouting: {
    mode: 'projected', catalog, budgetEstimator: estimator, tracker,
  } } as unknown as AuditContext;
  const decide = (batch: { files: FileContent[] }, overhead: string | number = '') => estimator.decision([
    promptBudgetComponent('source', 'unknown', formatBatchCode(batch.files, 'solidity')),
    promptBudgetComponent('mandatory', 'unknown', typeof overhead === 'string' ? overhead : ''),
  ]);
  return { file, context, decide, tracker };
}

describe('projected source range recovery', () => {
  it.each(['hunter', 'meta'] as const)('recovers an over-104241-token single file losslessly for %s', (lane) => {
    const content = 'uint256 syntheticValue = 1;\n'.repeat(18_000);
    const { file, context, decide } = fixture(content);
    const original = JSON.stringify(file);
    expect(decide({ files: [file] }).estimatedTokens).toBeGreaterThan(104_241);
    const plan = fitProjectedBatchesToPromptBudget(context, [{ files: [file], checkIds: [] }], decide, { lane });
    expect(plan.batches.length).toBeGreaterThan(1);
    expect(plan.blockedWork).toEqual([]);
    expect(plan.batches.every((batch) => decide(batch).admitted)).toBe(true);
    const recovered = plan.batches.flatMap((batch) => batch.files);
    expect(recovered.map((part) => part.content).join('')).toBe(content);
    expect(JSON.stringify(file)).toBe(original);
    const ranges = recovered.map(promptSourceRange);
    expect(ranges[0].startOffset).toBe(0);
    expect(ranges.at(-1)!.endOffset).toBe(content.length);
    for (let index = 1; index < ranges.length; index++) expect(ranges[index].startOffset).toBe(ranges[index - 1].endOffset);
    expect(new Set(ranges.map((range) => range.sourceSha256))).toEqual(new Set([createHash('sha256').update(content).digest('hex')]));
    expect(new Set(plan.batches.map((batch) => projectedBatchSourceKey(batch.files))).size).toBe(plan.batches.length);
    expect(formatBatchCode([recovered[1]], 'solidity')).toContain(`L${ranges[1].startLine}`);
  });

  it('recovers multibyte single-line source without splitting surrogate pairs', () => {
    const { file, context, decide } = fixture('😀界'.repeat(120_000));
    const plan = fitProjectedBatchesToPromptBudget(context, [{ files: [file], checkIds: [] }], decide);
    expect(plan.batches.length).toBeGreaterThan(1);
    expect(plan.batches.flatMap((batch) => batch.files).map((part) => part.content).join('')).toBe(file.content);
    expect(plan.batches.every((batch) => decide(batch).admitted)).toBe(true);
    for (const part of plan.batches.flatMap((batch) => batch.files)) {
      expect(Buffer.from(part.content).toString('utf8')).toBe(part.content);
      expect(promptSourceRange(part).startLine).toBe(1);
    }
    const second = plan.batches[1].files[0];
    expect(formatBatchCode([second], 'solidity')).toContain(`L1:C${promptSourceRange(second).startColumn}`);
  });

  it('prefers a balanced semantic boundary and never pads the source to its original line', () => {
    const { file } = fixture('line\n'.repeat(100));
    const parts = splitPromptSourceFile(file, [{ startLine: 1, endLine: 44 }, { startLine: 45, endLine: 100 }])!;
    expect(promptSourceRange(parts[1]).startLine).toBe(45);
    expect(parts.map((part) => part.content).join('')).toBe(file.content);
    expect(formatBatchCode([parts[1]], 'solidity').length).toBeLessThan(1500);
  });

  it.each(['😀a', 'a😀'])('finds the interior code-point boundary of %s', (content) => {
    const { file } = fixture(content);
    const parts = splitPromptSourceFile(file)!;
    expect(parts).toHaveLength(2);
    expect(parts.map((part) => part.content).join('')).toBe(content);
    expect(parts.every((part) => Buffer.from(part.content).toString('utf8') === part.content)).toBe(true);
    expect(promptSourceRange(parts[0]).endOffset).toBe(promptSourceRange(parts[1]).startOffset);
    expect(splitPromptSourceFile({ ...file, content: '😀', chars: 2 })).toBeUndefined();
  });

  it('blocks mandatory overhead without dispatch and deduplicates unchanged decisions across rounds', () => {
    const { file, context, decide, tracker } = fixture('synthetic source\n'.repeat(20));
    const cache = new Map<string, BudgetBlockedSourceWork['reason']>();
    let calls = 0;
    const over = (batch: { files: FileContent[] }) => { calls++; return decide(batch, 'x'.repeat(300_000)); };
    const first = fitProjectedBatchesToPromptBudget(context, [{ files: [file], checkIds: [] }], over, { lane: 'hunter-synthetic', blockedDecisions: cache });
    expect(first.batches).toEqual([]);
    expect(first.blockedWork[0].reason).toBe('mandatory-context-too-large');
    const initialCalls = calls;
    const second = fitProjectedBatchesToPromptBudget(context, [{ files: [file], checkIds: [] }], over, { lane: 'hunter-synthetic', blockedDecisions: cache });
    expect(second.batches).toEqual([]);
    expect(calls - initialCalls).toBe(1);
    expect(tracker.coverage().budgetBlockedWork).toHaveLength(1);
  });

  it('re-evaluates later-round growth and bounds split storms with explicit residual ranges', () => {
    const { file, context, decide } = fixture('x'.repeat(600_000));
    const initial = fitProjectedBatchesToPromptBudget(context, [{ files: [file], checkIds: [] }], decide);
    const later = fitProjectedBatchesToPromptBudget(context, initial.batches, (batch) => decide(batch, 'p'.repeat(120_000)));
    expect(later.batches.length).toBeGreaterThan(initial.batches.length);
    expect(later.batches.flatMap((batch) => batch.files).map((part) => part.content).join('')).toBe(file.content);
    const bounded = fitProjectedBatchesToPromptBudget(context, [{ files: [file], checkIds: [] }], decide, { maxSourceUnits: 2 });
    expect(bounded.unsplittableBatches).toBeGreaterThan(0);
    const covered = [...bounded.batches.flatMap((batch) => batch.files).map(promptSourceRange), ...bounded.blockedWork];
    expect(covered.reduce((sum, range) => sum + range.endOffset! - range.startOffset!, 0)).toBe(file.content.length);
  });

  it('uses the same targeted preparation for preflight and lossless range delivery', () => {
    const { file, context } = fixture('header\n' + 'synthetic();\n'.repeat(35_000));
    context.profile = { language: 'solidity' } as AuditContext['profile'];
    context.recon = { chain: 'evm', framework: 'foundry', language: 'solidity', programs: [] } as unknown as AuditContext['recon'];
    const task: DiscoveryTask = {
      id: `synthetic-${randomUUID()}`, source: 'semantic-depth', hunter: 'access-control', score: 1,
      primaryFile: file.path, relatedFiles: [file.path], attackQuestion: 'Synthetic bounded review?',
      killCondition: 'A verified control rules out the premise.', proofObligations: [{ kind: 'scope', question: 'Inspect the current source.' }],
      sourceSlices: [{ file: file.path, reason: 'synthetic role', startLine: 2, endLine: 35_002, content: file.content.slice(7) }],
    };
    const config = { type: 'access-control', model: 'synthetic' } as HunterConfig;
    const original = JSON.stringify(task);
    const files = targetedPromptSourceFiles(task, context.files);
    const prepare = (batch: { files: FileContent[] }) => prepareTargetedDiscoveryPrompt(task, config, 0, 'Synthetic system.', context, batch.files);
    const decide = (batch: { files: FileContent[] }) => {
      const prompt = prepare(batch);
      return context.protocolContextRouting!.budgetEstimator.decision([
        promptBudgetComponent('system', 'unknown', prompt.directSystemPrompt),
        promptBudgetComponent('prefix', 'unknown', prompt.targetedPrefix),
        promptBudgetComponent('tail', 'unknown', prompt.targetedPrompt),
      ]);
    };
    const plan = fitProjectedBatchesToPromptBudget(context, [{ files, checkIds: [] }], decide, { lane: 'targeted-synthetic' });
    expect(plan.batches.length).toBeGreaterThan(1);
    expect(plan.blockedWork).toEqual([]);
    expect(plan.batches.every((batch) => decide(batch).admitted)).toBe(true);
    expect(plan.batches.flatMap((batch) => batch.files).map((part) => part.content).join('')).toBe(task.sourceSlices[0].content);
    expect(promptSourceRange(plan.batches[0].files[0]).startOffset).toBe(7);
    expect(promptSourceRange(plan.batches[0].files[0]).sourceSha256).toBe(promptSourceRange(file).sourceSha256);
    expect(prepare(plan.batches[0]).targetedPrompt).toContain('L2 | synthetic();');
    expect(prepare(plan.batches[0]).targetedPrompt).toContain('Unseen proof obligations remain unresolved');
    expect(prepare(plan.batches[0]).targetedPrompt).toContain('synthetic role');
    expect(JSON.stringify(task)).toBe(original);
    expect(() => targetedPromptSourceFiles({ ...task, sourceSlices: [{ ...task.sourceSlices[0], content: 'different' }] }, context.files)).toThrow('does not match');
  });

  it('clears blocked work only after consumable delivery and keeps complete-check obligations separate', () => {
    const { file, context, decide, tracker } = fixture('synthetic source');
    const over = (batch: { files: FileContent[] }) => decide(batch, 'x'.repeat(300_000));
    fitProjectedBatchesToPromptBudget(context, [{ files: [file], checkIds: ['synthetic-check'] }], over, { lane: 'hunter-synthetic' });
    expect(tracker.coverage().budgetBlockedWork).toHaveLength(2);
    recordProjectedSourceDelivery(context, [file], 'hunter-synthetic', 'provider-failure', 0);
    expect(tracker.coverage().budgetBlockedWork).toHaveLength(2);
    recordProjectedSourceDelivery(context, [file], 'hunter-synthetic', 'partial-invalid', 1);
    expect(tracker.coverage().budgetBlockedWork).toHaveLength(1);
    expect(tracker.coverage().budgetBlockedWork![0].reason).toBe('specific-check-bundle-too-large');
    recordProjectedSourceDelivery(context, [file], 'hunter-synthetic', 'ok', 0, ['synthetic-check']);
    expect(tracker.coverage().budgetBlockedWork).toEqual([]);
  });

  it('does not invent a failed physical provider attempt for late admission rejection', () => {
    const { file, decide } = fixture('synthetic');
    const results: HunterRunResult[] = [];
    const issues: HunterOutputIssue[] = [];
    const reason = new ProjectedSourceBudgetError(decide({ files: [file] }, 'x'.repeat(300_000)));
    pushFailedHunterResult(results, issues, { hunter: 'access-control', round: 1, batch: 0, reason, error: reason.message });
    expect(reason.code).toBe('context-budget-exceeded');
    expect(results).toEqual([]);
    expect(issues).toEqual([]);
  });

  it.each(['system', 'prefix', 'tail'] as const)('retries same-length changed %s input but deduplicates unchanged prompt decisions', (component) => {
    const { file, context, tracker } = fixture('synthetic source');
    const cache = new Map<string, BudgetBlockedSourceWork['reason']>();
    let revision = 'a';
    let calls = 0;
    const decide = (batch: { files: FileContent[] }) => {
      calls++;
      const system = component === 'system' ? revision : 'a';
      const prefix = formatBatchCode(batch.files, 'solidity') + (component === 'prefix' ? revision : 'a');
      const tail = 'x'.repeat(400_000) + (component === 'tail' ? revision : 'a');
      return hunterPromptBudgetDecision(context, system, { cacheablePrefix: prefix, variableTail: tail, prompt: prefix + tail });
    };
    const plan = () => fitProjectedBatchesToPromptBudget(context, [{ files: [file], checkIds: [] }], decide,
      { lane: 'hunter-synthetic', blockedDecisions: cache });
    const first = plan();
    expect(calls).toBe(2);
    expect(first.batches).toEqual([]);
    expect(plan().blockedWork).toEqual(first.blockedWork);
    expect(calls).toBe(3);
    const before = decide({ files: [file] });
    revision = 'b';
    const after = decide({ files: [file] });
    expect(after).toEqual(before); // Numeric budgets cannot distinguish these inputs.
    const previousCalls = calls;
    const changed = plan();
    expect(calls - previousCalls).toBe(2); // A new input must re-evaluate fixed overhead.
    expect(changed.blockedWork[0].decisionSha256).not.toBe(first.blockedWork[0].decisionSha256);
    expect(tracker.coverage().budgetBlockedWork).toHaveLength(2);
    const unchangedCalls = calls;
    plan();
    expect(calls - unchangedCalls).toBe(1);
    expect(tracker.coverage().budgetBlockedWork).toHaveLength(2);
  });
});
