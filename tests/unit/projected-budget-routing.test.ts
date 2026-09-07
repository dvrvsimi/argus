import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AuditContext } from '../../src/types/index.js';
import { PromptBudgetEstimator } from '../../src/context/prompt-budget.js';

const { preview } = vi.hoisted(() => ({ preview: vi.fn() }));
vi.mock('../../src/engine/sdk-client.js', async (original) => ({
  ...await original<typeof import('../../src/engine/sdk-client.js')>(),
  previewAgentCallRoutes: preview,
}));
import { hunterPromptBudgetDecision, projectedHunterBudgetPolicy } from '../../src/agents/coordinator.js';

function context(systemPrefixBytes = 0): AuditContext {
  return {
    repoPath: '/synthetic/projected-budget',
    protocolContextRouting: { budgetEstimator: new PromptBudgetEstimator(), systemPrefixBytes },
  } as AuditContext;
}
const route = { model: 'gpt-5', role: 'hunter' as const, callName: 'hunter_access-control_round1_b0' };

describe('coordinator projected budget routing', () => {
  beforeEach(() => preview.mockReset());

  it('admits the reported 104k-size prompt on a verified expanded route', () => {
    preview.mockReturnValue([{ provider: 'openai', model: 'gpt-5', contextCapacityTrusted: true }]);
    const decision = hunterPromptBudgetDecision(context(), '', {
      cacheablePrefix: 'x'.repeat(312_723), variableTail: '', prompt: '',
    }, route)!;
    expect(decision.estimatedTokens).toBeGreaterThan(104_241);
    expect(decision.admissionTargetTokens).toBe(160_000);
    expect(decision.admitted).toBe(true);
    expect(preview).toHaveBeenCalledWith(expect.objectContaining({
      model: route.model, providerRole: 'hunter', callName: route.callName,
      cwd: '/synthetic/projected-budget', outputSchema: expect.any(Object),
    }));
  });

  it('uses the smallest allowed fallback budget, not only the primary model', () => {
    preview.mockReturnValue([
      { provider: 'openai', model: 'gpt-5', contextCapacityTrusted: true },
      { provider: 'claude-direct', model: 'claude-haiku-4-5', contextCapacityTrusted: true },
    ]);
    expect(projectedHunterBudgetPolicy(context(), route)).toMatchObject({
      provider: 'claude-direct', model: 'claude-haiku-4-5', admissionTargetTokens: 116_000,
    });
  });

  it('does not expand an unresolved or unknown physical route', () => {
    preview.mockReturnValue([]);
    expect(projectedHunterBudgetPolicy(context(), route).admissionTargetTokens).toBeLessThanOrEqual(80_000);
    preview.mockReturnValue([{ provider: 'openai', model: 'unverified-model', contextCapacityTrusted: true }]);
    expect(projectedHunterBudgetPolicy(context(), route).provenance.kind).toBe('conservative-unknown');
  });

  it('reserves the actual Kimi lane output ceiling', () => {
    preview.mockReturnValue([{ provider: 'kimi', model: 'k3', contextCapacityTrusted: true }]);
    expect(projectedHunterBudgetPolicy(context(), {
      model: 'k3', role: 'meta_hunter', callName: 'hunter_adversarial_meta_b0',
    })).toMatchObject({ admissionTargetTokens: 160_000, outputReserveTokens: 32_768, outputReserveSource: 'configured' });
  });

  it('includes engine-injected instructions in the authoritative decision', () => {
    const payload = { cacheablePrefix: '', variableTail: '', prompt: '' };
    const without = hunterPromptBudgetDecision(context(), '', payload)!;
    const withPrefix = hunterPromptBudgetDecision(context(38_000), '', payload)!;
    expect(withPrefix.estimatedTokens - without.estimatedTokens).toBe(10_000);
    expect(withPrefix.components.find((component) => component.name === 'engine_system_prefix')?.bytes).toBe(38_000);
    expect(withPrefix.admissionTargetTokens).toBe(80_000);
    expect(preview).not.toHaveBeenCalled();
  });

  it('keeps familiar model names conservative on unverified runtimes and fallbacks', () => {
    preview.mockReturnValue([
      { provider: 'openai', model: 'gpt-5', contextCapacityTrusted: true },
      { provider: 'anthropic', model: 'claude-opus-4-7', contextCapacityTrusted: false },
    ]);
    const policy = projectedHunterBudgetPolicy(context(), route);
    expect(policy).toMatchObject({ provider: 'anthropic', model: 'claude-opus-4-7',
      provenance: { kind: 'conservative-unknown' } });
    expect(policy.admissionTargetTokens).toBeLessThanOrEqual(80_000);
  });
});
