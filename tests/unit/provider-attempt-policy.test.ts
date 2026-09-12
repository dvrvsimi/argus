import { afterEach, describe, expect, it, vi } from 'vitest';
import { ModelRouter } from '../../src/providers/router.js';
import { CodexProvider } from '../../src/providers/codex.js';
import { ProviderDispatchAdmission } from '../../src/providers/dispatch-admission.js';
import { ProviderCallRunner } from '../../src/providers/runner.js';
import { errorFromFailure, extractProviderFailure } from '../../src/providers/outcomes.js';
import { ProviderAttemptDeadline } from '../../src/providers/attempt-policy.js';
import type { CallIntent, ModelCallOptions, ModelCallResult, ModelProvider, ProviderRequestContext } from '../../src/providers/types.js';

afterEach(() => { vi.useRealTimers(); });
const result = (): ModelCallResult => ({ text: '{}', toolCalls: [], costUsd: 0,
  usage: { input_tokens: 1, output_tokens: 1 }, durationMs: 0, stopReason: 'stop', sessionId: null, numTurns: 1 });
const options = (): ModelCallOptions => ({ prompt: 'synthetic', systemPrompt: 'synthetic', model: 'synthetic', callName: 'synthetic_hunter' });
const intent = (provider: 'codex' | 'kimi' = 'codex'): CallIntent => ({ role: 'hunter', providerMode: 'strict',
  requestedProvider: provider, modelSource: 'role-default', requirements: {}, sideEffectClass: 'idempotent' });
type TestProviderName = 'anthropic' | 'openai' | 'codex' | 'kimi';
function provider(name: TestProviderName): ModelProvider {
  return { name, isAvailable: () => true, supportsModel: () => true, supportsEffort: () => true,
    supportsBuiltInTools: () => false, defaultModelForRole: () => 'synthetic', call: vi.fn(async () => result()) };
}
function transient(name: TestProviderName, extra = {}) {
  return errorFromFailure({ kind: 'transport', provider: name, model: 'synthetic', message: 'synthetic connection failure',
    retryableSameProvider: true, fallbackEligible: true, terminationStage: 'before_output', ...extra });
}
function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}
async function flush() { for (let i = 0; i < 30; i++) await Promise.resolve(); }

describe('provider attempt policy', () => {
  it('defaults to two primary attempts and one fallback attempt', async () => {
    const codex = provider('codex'), kimi = provider('kimi');
    vi.mocked(codex.call).mockRejectedValue(transient('codex'));
    vi.mocked(kimi.call).mockRejectedValue(transient('kimi'));
    const router = new ModelRouter({ defaultProvider: 'codex', providerFallbackProvider: 'kimi', retryBaseDelayMs: 0 });
    router.register(codex); router.register(kimi);
    const outcome = await new ProviderCallRunner(router).run(intent(), options());
    expect(outcome.attempts.map(attempt => attempt.provider)).toEqual(['codex', 'codex', 'kimi']);
    expect(router.getConfig().maxConcurrentAttemptsByProvider).toEqual({ codex: 8, kimi: 4 });
  });

  it('applies the one-attempt ceiling when routing selects fallback during preflight', async () => {
    const codex = provider('codex'), kimi = provider('kimi');
    codex.supportsModel = () => false;
    vi.mocked(kimi.call).mockRejectedValue(transient('kimi'));
    const router = new ModelRouter({ defaultProvider: 'codex', providerFallbackProvider: 'kimi', retryBaseDelayMs: 0 });
    router.register(codex); router.register(kimi);
    const outcome = await new ProviderCallRunner(router).run(intent(), options());
    expect(outcome.attempts.map(attempt => attempt.provider)).toEqual(['kimi']);
  });

  it('does not cascade through multiple unpinned fallback providers by default', async () => {
    const codex = provider('codex'), anthropic = provider('anthropic'), openai = provider('openai');
    vi.mocked(codex.call).mockRejectedValue(transient('codex'));
    vi.mocked(anthropic.call).mockRejectedValue(transient('anthropic'));
    vi.mocked(openai.call).mockRejectedValue(transient('openai'));
    const router = new ModelRouter({ defaultProvider: 'codex', providerFallback: true, retryBaseDelayMs: 0 });
    router.register(codex); router.register(anthropic); router.register(openai);
    const outcome = await new ProviderCallRunner(router).run(intent(), options());
    expect(outcome.attempts.map(attempt => attempt.provider)).toEqual(['codex', 'codex', 'anthropic']);
    expect(openai.call).not.toHaveBeenCalled();
  });

  it.each(['tool-effect', 'partial-output', 'partial-diagnostics', 'unknown-output'])('does not retry after %s', async mode => {
    const codex = provider('codex');
    const error = transient('codex', mode === 'partial-output' ? { terminationStage: 'after_partial_output' }
      : mode === 'partial-diagnostics' ? { diagnostics: { partial_content_chars: 1 } }
      : mode === 'unknown-output' ? { terminationStage: 'unknown' } : {});
    if (mode === 'tool-effect') Object.assign(error, { toolEffectsCommitted: true });
    vi.mocked(codex.call).mockRejectedValue(error);
    const router = new ModelRouter({ defaultProvider: 'codex', retryBaseDelayMs: 0 }); router.register(codex);
    expect((await new ProviderCallRunner(router).run(intent(), options())).attempts).toHaveLength(1);
  });

  it('does not serialize direct and fallback calls in a runner-global provider queue', async () => {
    const gate = deferred<ModelCallResult>();
    const codex = provider('codex'), kimi = provider('kimi');
    vi.mocked(codex.call).mockRejectedValue(transient('codex', { retryableSameProvider: false }));
    vi.mocked(kimi.call).mockImplementationOnce(() => gate.promise);
    const router = new ModelRouter({ defaultProvider: 'codex', providerFallbackProvider: 'kimi', maxConcurrentAttemptsByProvider: { kimi: 1 } });
    router.register(codex); router.register(kimi);
    const direct = new ProviderCallRunner(router).run(intent('kimi'), options());
    await flush();
    const fallback = new ProviderCallRunner(router).run(intent(), options());
    await flush();
    expect(kimi.call).toHaveBeenCalledTimes(2);
    expect(await fallback).toMatchObject({ kind: 'completed' });
    gate.resolve(result());
    expect(await direct).toMatchObject({ kind: 'completed' });
  });

  it('lets independent audit routers progress concurrently', async () => {
    const gates = [deferred<ModelCallResult>(), deferred<ModelCallResult>()];
    const calls = gates.map(gate => {
      const kimi = provider('kimi'); vi.mocked(kimi.call).mockImplementation(() => gate.promise);
      const router = new ModelRouter({ defaultProvider: 'kimi', maxConcurrentAttemptsByProvider: { kimi: 1 } }); router.register(kimi);
      return { kimi, promise: new ProviderCallRunner(router).run(intent('kimi'), options()) };
    });
    await flush();
    calls.forEach(call => expect(call.kimi.call).toHaveBeenCalledTimes(1));
    gates.forEach(gate => gate.resolve(result())); await Promise.all(calls.map(call => call.promise));
  });

  it('does not exceed an explicit total fallback ceiling across provider changes and retries', async () => {
    const codex = provider('codex'), anthropic = provider('anthropic'), openai = provider('openai');
    vi.mocked(codex.call).mockRejectedValue(transient('codex', { retryableSameProvider: false }));
    vi.mocked(anthropic.call).mockRejectedValue(transient('anthropic', { retryableSameProvider: false }));
    vi.mocked(openai.call).mockRejectedValue(transient('openai'));
    const router = new ModelRouter({ defaultProvider: 'codex', providerFallback: true,
      maxFallbackAttempts: 2, retryBaseDelayMs: 0 });
    router.register(codex); router.register(anthropic); router.register(openai);
    const outcome = await new ProviderCallRunner(router).run(intent(), options());
    expect(outcome.attempts.map(attempt => attempt.provider)).toEqual(['codex', 'anthropic', 'openai']);
  });

  it('keeps the per-provider retry ceiling independent from the total recovery budget', async () => {
    const codex = provider('codex'), anthropic = provider('anthropic'), openai = provider('openai');
    vi.mocked(codex.call).mockRejectedValue(transient('codex'));
    vi.mocked(anthropic.call).mockRejectedValue(transient('anthropic'));
    vi.mocked(openai.call).mockRejectedValue(transient('openai'));
    const router = new ModelRouter({ defaultProvider: 'codex', providerFallback: true,
      maxAttemptsPerProvider: 1, maxFallbackAttempts: 3, retryBaseDelayMs: 0 });
    router.register(codex); router.register(anthropic); router.register(openai);
    const outcome = await new ProviderCallRunner(router).run(intent(), options());
    expect(outcome.attempts.map(attempt => attempt.provider)).toEqual(['codex', 'anthropic', 'openai']);
  });

  it('does not impose a runner deadline on provider preparation', async () => {
    vi.useFakeTimers();
    const setup = deferred<void>(), codex = provider('codex');
    codex.prepareConfiguration = vi.fn(() => setup.promise);
    const router = new ModelRouter({ defaultProvider: 'codex' }); router.register(codex);
    const running = new ProviderCallRunner(router).run(
      { ...intent(), sideEffectClass: 'none' },
      { ...options(), attemptTimeoutMs: 10 },
    );
    await vi.advanceTimersByTimeAsync(11);
    expect(codex.call).not.toHaveBeenCalled();
    setup.resolve();
    expect(await running).toMatchObject({ kind: 'completed' });
  });

  it('starts the Codex adapter deadline before native preparation even outside runner setup', async () => {
    vi.useFakeTimers();
    const setup = deferred<void>(), codex = new CodexProvider();
    codex.prepareConfiguration = vi.fn(() => setup.promise);
    const context: ProviderRequestContext = { callId: 'synthetic-call', attemptId: 'synthetic-attempt', routeReason: 'synthetic',
      promptManifestId: 'synthetic-manifest', record: vi.fn() };
    const admission = new ProviderDispatchAdmission({ provider: 'codex', model: 'synthetic', callName: 'synthetic', context, maxRequests: 1, contextCapacityTrusted: false });
    context.dispatchAdmission = admission;
    const running = codex.call({ ...options(), attemptTimeoutMs: 10, providerRequestContext: context }).catch(error => error);
    await vi.advanceTimersByTimeAsync(11);
    expect(extractProviderFailure(await running)?.kind).toBe('deadline_exceeded');
    expect(context.record).not.toHaveBeenCalled();
    setup.resolve(); await admission.close();
  });

  it('validates and snapshots audit-scoped concurrency limits', () => {
    const limits = { codex: 2 };
    const router = new ModelRouter({ maxConcurrentAttemptsByProvider: limits });
    limits.codex = 99;
    router.getConfig().maxConcurrentAttemptsByProvider!.codex = 88;
    expect(router.getConfig().maxConcurrentAttemptsByProvider).toEqual({ codex: 2, kimi: 4 });
    expect(() => router.updateConfig({ maxConcurrentAttemptsByProvider: { kimi: 0 } })).toThrow('positive integers');
    expect(router.getConfig().maxConcurrentAttemptsByProvider).toEqual({ codex: 2, kimi: 4 });
  });

  it('starts fallback only after the primary provider promise has settled', async () => {
    const primary = deferred<ModelCallResult>(), codex = provider('codex'), kimi = provider('kimi');
    vi.mocked(codex.call).mockImplementationOnce(() => primary.promise);
    const router = new ModelRouter({ defaultProvider: 'codex', providerFallbackProvider: 'kimi' });
    router.register(codex); router.register(kimi);
    const running = new ProviderCallRunner(router).run(intent(), options());
    await flush();
    expect(kimi.call).not.toHaveBeenCalled();

    primary.reject(transient('codex', { retryableSameProvider: false }));
    expect(await running).toMatchObject({
      kind: 'completed',
      attempts: [
        { provider: 'codex', failure: { kind: 'transport' } },
        { provider: 'kimi', outcome: 'completed' },
      ],
    });
  });

  it('does not replay a failed non-idempotent provider invocation', async () => {
    const codex = provider('codex'), kimi = provider('kimi');
    vi.mocked(codex.call).mockRejectedValue(transient('codex', { retryableSameProvider: false }));
    const router = new ModelRouter({ defaultProvider: 'codex', providerFallbackProvider: 'kimi' });
    router.register(codex); router.register(kimi);
    expect(await new ProviderCallRunner(router).run(
      { ...intent(), sideEffectClass: 'non-idempotent' },
      options(),
    )).toMatchObject({ kind: 'failed', failure: { kind: 'transport' } });
    expect(kimi.call).not.toHaveBeenCalled();
  });

  it('uses a monotonic clock rather than wall-clock adjustments', () => {
    vi.useFakeTimers();
    const deadline = new ProviderAttemptDeadline(1000, undefined, new Error('synthetic timeout'));
    vi.setSystemTime(new Date('2040-01-01'));
    expect(deadline.remainingMs()).toBeLessThanOrEqual(1000);
    expect(deadline.remainingMs()).toBeGreaterThan(900);
    deadline.dispose();
  });
});
