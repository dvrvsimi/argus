import { describe, expect, it } from 'vitest';
import { getModelContextLimits, resolveModelContextBudget } from '../../src/providers/model-context-limits.js';
import { PromptBudgetEstimator, promptBudgetComponent } from '../../src/context/prompt-budget.js';

describe('documented model-aware prompt budgets', () => {
  it.each([
    ['openai', 'gpt-5', 400_000, 128_000],
    ['openai', 'gpt-5-mini', 400_000, 128_000],
    ['codex', 'gpt-5.4-mini', 400_000, 128_000],
    ['codex', 'gpt-5.5', 1_050_000, 128_000],
    ['codex', 'gpt-5.6-sol', 1_050_000, 128_000],
    ['claude-direct', 'claude-sonnet-4-6', 1_000_000, 128_000],
    ['anthropic', 'claude-opus-4-7', 1_000_000, 128_000],
    ['anthropic', 'claude-haiku-4-5-20251001', 200_000, 64_000],
  ])('resolves exact %s/%s documentation', (provider, model, contextWindowTokens, maxOutputTokens) => {
    const limits = getModelContextLimits(provider as string, model as string);
    expect(limits).toMatchObject({ contextWindowTokens, maxOutputTokens,
      provenance: { kind: 'official-model-documentation', checkedDate: '2026-09-05' } });
    expect(limits?.provenance.sourceUrl).toMatch(/^https:\/\//u);
    expect(Object.isFrozen(limits)).toBe(true);
    expect(Object.isFrozen(limits?.provenance)).toBe(true);
  });

  it.each([
    ['auto', 'gpt-5'], ['kimi', 'gpt-5'], ['custom', 'gpt-5'],
    ['openai', 'gpt-5-invented'], ['anthropic', 'claude-sonnet-4-6-20990101'],
    ['anthropic', 'sonnet'], ['openai', ' GPT-5 '], ['openai', '__proto__'],
  ])('does not infer capacity for %s/%s', (provider, model) => {
    expect(getModelContextLimits(provider, model)).toBeUndefined();
    const policy = resolveModelContextBudget({ provider, model, outputReserveTokens: 16_000 });
    expect(policy.admissionTargetTokens).toBe(64_000);
    expect(policy.provenance.kind).toBe('conservative-unknown');
  });

  it('uses the Kimi Code cross-tier baseline and requires an output bound for expanded admission', () => {
    for (const model of ['k3', 'k3-256k']) {
      expect(getModelContextLimits('kimi', model)?.contextWindowTokens).toBe(262_144);
      expect(resolveModelContextBudget({ provider: 'kimi', model, outputReserveTokens: 32_768 }).admissionTargetTokens).toBe(160_000);
      expect(resolveModelContextBudget({ provider: 'kimi', model }).admissionTargetTokens).toBeLessThanOrEqual(80_000);
    }
    expect(getModelContextLimits('kimi', 'k3')?.provenance.note).toContain('higher-tier');
    expect(getModelContextLimits('kimi', 'kimi-k3')?.contextWindowTokens).toBe(1_000_000);
  });

  it('reserves the published maximum when the adapter does not bound output', () => {
    const policy = resolveModelContextBudget({ provider: 'anthropic', model: 'claude-haiku-4-5-20251001' });
    expect(policy).toMatchObject({ outputReserveTokens: 64_000, outputReserveSource: 'model-maximum',
      safetyMarginTokens: 20_000, admissionTargetTokens: 116_000 });
    const bounded = resolveModelContextBudget({ provider: 'anthropic', model: policy.model, outputReserveTokens: 8_192 });
    expect(bounded).toMatchObject({ admissionTargetTokens: 160_000, outputReserveSource: 'configured' });
  });

  it('caps million-token models operationally and subtracts a large configured reserve without clamping it', () => {
    const input = { provider: 'openai', model: 'gpt-5.5' };
    expect(resolveModelContextBudget(input).admissionTargetTokens).toBe(160_000);
    const restricted = resolveModelContextBudget({ ...input, outputReserveTokens: 980_000 });
    expect(restricted.admissionTargetTokens).toBe(50_000);
    expect(restricted.outputReserveTokens).toBe(980_000);
    expect(Object.isFrozen(restricted)).toBe(true);
  });

  it('reserves verified context for full physical history without enlarging projected source admission', () => {
    const input = { provider: 'codex', model: 'gpt-5.5' };
    const projected = resolveModelContextBudget(input);
    const physical = resolveModelContextBudget({ ...input, purpose: 'physical-request' });
    expect(projected.admissionTargetTokens).toBe(160_000);
    expect(physical).toMatchObject({ logicalCeilingTokens: 1_050_000,
      outputReserveTokens: 128_000, safetyMarginTokens: 20_000, admissionTargetTokens: 902_000 });
    expect(physical.logicalCeilingTokens).toBe(projected.logicalCeilingTokens);
    const estimator = new PromptBudgetEstimator();
    expect(estimator.decision([{ name: 'physical-boundary', contentClass: 'unknown', bytes: 902_000 * 3 }], physical).admitted).toBe(true);
    expect(estimator.decision([{ name: 'physical-boundary', contentClass: 'unknown', bytes: 902_000 * 3 + 1 }], physical).admitted).toBe(false);
  });

  it('retains conservative physical admission when model capacity or output bounds are unknown', () => {
    for (const input of [
      { provider: 'unverified-runtime', model: 'gpt-5.5' },
      { provider: 'codex', model: 'gpt-unknown' },
      { provider: 'kimi', model: 'k3' },
    ]) {
      expect(resolveModelContextBudget({ ...input, purpose: 'physical-request' }))
        .toEqual(resolveModelContextBudget(input));
    }
  });

  it.each([NaN, Infinity, -1, 0.5, Number.MAX_SAFE_INTEGER + 1])('rejects invalid reserve values %s', (value) => {
    const input = { provider: 'openai', model: 'gpt-5' };
    expect(() => resolveModelContextBudget({ ...input, outputReserveTokens: value })).toThrow(RangeError);
    expect(() => resolveModelContextBudget({ ...input, safetyMarginTokens: value })).toThrow(RangeError);
  });

  it('retains no-policy compatibility while admitting larger documented projected inputs', () => {
    const estimator = new PromptBudgetEstimator();
    const components = [promptBudgetComponent('synthetic', 'unknown', 'x'.repeat(300_000))];
    expect(estimator.decision(components)).toMatchObject({ logicalCeilingTokens: 100_000,
      admissionTargetTokens: 80_000, estimatedTokens: 100_000, admitted: false });
    expect(estimator.decision(components)).not.toHaveProperty('policy');
    expect(estimator.sourceBatchCharacterLimit()).toBe(165_000);
    const policy = resolveModelContextBudget({ provider: 'openai', model: 'gpt-5' });
    expect(estimator.decision(components, policy)).toMatchObject({ admitted: true, admissionTargetTokens: 160_000, policy });
    expect(estimator.sourceBatchCharacterLimit(25_000, policy)).toBe(405_000);
    expect(estimator.decision([{ name: 'exact', contentClass: 'unknown', bytes: 480_000 }], policy).admitted).toBe(true);
    expect(estimator.decision([{ name: 'over', contentClass: 'unknown', bytes: 480_001 }], policy).admitted).toBe(false);
  });

  it('does not invent space when the reserves exhaust the context or source allocation', () => {
    const policy = resolveModelContextBudget({ provider: 'openai', model: 'gpt-4o', outputReserveTokens: 128_000 });
    const estimator = new PromptBudgetEstimator();
    expect(policy.admissionTargetTokens).toBe(0);
    expect(estimator.decision([], policy).admitted).toBe(false);
    expect(estimator.sourceBatchCharacterLimit(25_000, policy)).toBe(0);
    expect(estimator.sourceBatchCharacterLimit(160_000, resolveModelContextBudget({ provider: 'openai', model: 'gpt-5' }))).toBe(0);
  });

  it('preserves monotone calibration and replay under a dynamic policy', () => {
    const estimator = new PromptBudgetEstimator();
    const policy = resolveModelContextBudget({ provider: 'openai', model: 'gpt-5' });
    const components = [promptBudgetComponent('synthetic', 'unknown', 'x'.repeat(300_000))];
    const decision = estimator.decision(components, policy);
    const initialLimit = estimator.sourceBatchCharacterLimit(25_000, policy);
    estimator.calibrate({ callName: 'synthetic', provider: 'openai', model: 'gpt-5', lane: 'hunter', requestNumber: 1,
      components, estimatedTokens: decision.estimatedTokens, actualInputTokens: 200_000, cachedTokens: 0,
      basisCharsPerToken: decision.effectiveCharsPerToken });
    expect(estimator.decision(components, policy).admitted).toBe(false);
    expect(estimator.sourceBatchCharacterLimit(25_000, policy)).toBeLessThan(initialLimit);
    const replay = new PromptBudgetEstimator();
    replay.replay(estimator.calibrationSamples());
    expect(replay.decision(components, policy)).toEqual(estimator.decision(components, policy));
  });
});
