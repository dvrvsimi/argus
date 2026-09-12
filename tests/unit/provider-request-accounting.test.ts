import { describe, expect, it } from 'vitest';

import { ModelRouter } from '../../src/providers/router.js';
import { ProviderCallRunner } from '../../src/providers/runner.js';
import {
  AttemptLedger,
  setAttemptLedger,
  clearAttemptLedger,
  summarizeAttemptLedger,
} from '../../src/providers/attempt-ledger.js';
import {
  observeProviderRequest,
  providerCorrelationAttributes,
} from '../../src/providers/transport-helpers.js';
import type {
  CallIntent,
  ModelCallOptions,
  ModelCallResult,
  ModelProvider,
} from '../../src/providers/types.js';
import { Tracer } from '../../src/trace/tracer.js';
import { attachProviderFailure, classifyProviderError } from '../../src/providers/outcomes.js';

function result(text = 'ok'): ModelCallResult {
  return {
    text,
    toolCalls: [],
    costUsd: 0.3,
    usage: { input_tokens: 30, output_tokens: 3 },
    durationMs: 1,
    stopReason: 'end_turn',
    sessionId: null,
    numTurns: 2,
  };
}

function options(overrides: Partial<ModelCallOptions> = {}): ModelCallOptions {
  return {
    prompt: 'synthetic prompt',
    systemPrompt: 'synthetic system',
    model: 'mock-model',
    callName: 'hunter_request_accounting',
    ...overrides,
  };
}

function intent(): CallIntent {
  return {
    role: 'hunter',
    providerMode: 'strict',
    requestedProvider: 'openai',
    requestedModel: 'mock-model',
    modelSource: 'explicit',
    requirements: {},
    sideEffectClass: 'none',
  };
}

function router(provider: ModelProvider, config: Record<string, unknown> = {}): ModelRouter {
  const value = new ModelRouter({
    defaultProvider: 'openai',
    retryBaseDelayMs: 0,
    retryMaxDelayMs: 0,
    ...config,
  });
  value.register(provider);
  return value;
}

function provider(
  call: ModelProvider['call'],
): ModelProvider {
  return {
    name: 'openai',
    supportsModel: (model) => model === 'mock-model',
    supportsEffort: () => true,
    supportsBuiltInTools: () => false,
    call,
  };
}

describe('provider request accounting', () => {
  it('nests every direct multi-turn request beneath the runner attempt', async () => {
    const ledger = new AttemptLedger();
    setAttemptLedger(ledger);
    const mock = provider(async (callOptions) => {
      await observeProviderRequest(
        callOptions,
        { operation: 'responses.create', visibility: 'direct' },
        async () => ({ id: 'resp_1', input: 10, output: 1 }),
        (wire) => ({
          providerRequestId: wire.id,
          usage: { input_tokens: wire.input, output_tokens: wire.output },
          costUsd: 0.1,
        }),
      );
      await observeProviderRequest(
        callOptions,
        { operation: 'responses.create', visibility: 'direct' },
        async () => ({ id: 'resp_2', input: 20, output: 2 }),
        (wire) => ({
          providerRequestId: wire.id,
          usage: { input_tokens: wire.input, output_tokens: wire.output },
          costUsd: 0.2,
        }),
      );
      return result();
    });

    const run = await new ProviderCallRunner(router(mock)).run(intent(), options());
    expect(run.kind).toBe('completed');
    const requests = run.attempts[0].requests!;
    expect(requests).toHaveLength(2);
    expect(requests.map((request) => request.providerRequestId))
      .toEqual(['resp_1', 'resp_2']);
    expect(requests.map((request) => request.costUsd))
      .toEqual([0.1, 0.2]);
    expect(new Set(requests.map((request) => request.callId)).size).toBe(1);
    expect(requests.every((request) =>
      request.attemptId === run.attempts[0].attemptId)).toBe(true);
    const summary = summarizeAttemptLedger(ledger);
    expect(summary).toMatchObject({
      requests: 2,
      directRequests: 2,
      opaqueSessions: 0,
      completedRequests: 2,
      unpricedRequests: 0,
    });
    expect(summary.knownRequestCostUsd).toBeCloseTo(0.3);
    clearAttemptLedger();
  });

  it('records an explicit opacity marker for an unobservable SDK session', async () => {
    const mock = provider(async (callOptions) => {
      await observeProviderRequest(
        callOptions,
        {
          operation: 'agent-sdk.query',
          visibility: 'opaque-sdk-session',
          opacityReason: 'SDK does not expose internal wire callbacks',
        },
        async () => undefined,
      );
      return result();
    });
    const run = await new ProviderCallRunner(router(mock)).run(intent(), options());
    const requests = run.attempts[0].requests!;
    expect(requests[0]).toMatchObject({
      operation: 'agent-sdk.query',
      visibility: 'opaque-sdk-session',
      outcome: 'completed',
      opacityReason: 'SDK does not expose internal wire callbacks',
    });
    expect(Object.isFrozen(requests)).toBe(true);
    expect(Object.isFrozen(requests[0])).toBe(true);
  });

  it('propagates cancellation into an active request and never retries it', async () => {
    const controller = new AbortController();
    let calls = 0;
    const mock = provider(async (callOptions) => {
      calls++;
      await observeProviderRequest(
        callOptions,
        { operation: 'responses.create', visibility: 'direct' },
        () => new Promise<never>((_resolve, reject) => {
          callOptions.signal?.addEventListener('abort', () => {
            reject(Object.assign(new Error('Bearer synthetic-secret-token'), {
              name: 'AbortError',
              request_id: 'req_cancelled_1',
            }));
          }, { once: true });
          controller.abort();
        }),
      );
      return result();
    });
    const run = await new ProviderCallRunner(router(mock, {
      maxAttemptsPerProvider: 3,
    })).run(intent(), options({ signal: controller.signal }));
    expect(run.kind).toBe('failed');
    expect(run.attempts[0].outcome).toBe('cancelled');
    expect(run.attempts[0].requests![0].outcome).toBe('cancelled');
    expect(run.attempts[0].requests![0].error).toBe('[redacted]');
    expect(run.attempts[0].requests![0].providerRequestId).toBe('req_cancelled_1');
    expect(calls).toBe(1);
  });

  it('uses injectable jitter and stops retry scheduling at the elapsed cap', async () => {
    let calls = 0;
    const delays: number[] = [];
    const mock = provider(async () => {
      calls++;
      if (calls < 2) {
        const error = new Error('429 rate limit');
        throw attachProviderFailure(error, { ...classifyProviderError(error, 'anthropic', 'synthetic'), terminationStage: 'before_output' });
      }
      return result();
    });
    const completed = await new ProviderCallRunner(
      router(mock, {
        maxAttemptsPerProvider: 2,
        retryBaseDelayMs: 100,
        retryMaxDelayMs: 1_000,
        retryMaxElapsedMs: 1_000,
        retryJitterRatio: 0.2,
      }),
      { random: () => 1, sleep: async (delay) => { delays.push(delay); } },
    ).run(intent(), options());
    expect(completed.kind).toBe('completed');
    expect(delays).toEqual([120]);

    calls = 0;
    const capped = await new ProviderCallRunner(router(mock, {
      maxAttemptsPerProvider: 2,
      retryBaseDelayMs: 100,
      retryMaxDelayMs: 1_000,
      retryMaxElapsedMs: 50,
      retryJitterRatio: 0,
    })).run(intent(), options());
    expect(capped.kind).toBe('failed');
    expect(calls).toBe(1);
    expect(capped.attempts[0].requests).toHaveLength(1);
    expect(capped.attempts[0].requests![0]).toMatchObject({
      visibility: 'unobserved-adapter-session',
      outcome: 'failed',
    });
    expect(capped.attempts[0].failure?.diagnostics?.retry_schedule).toBe('elapsed-cap');
  });

  it('correlates provider spans and redacts bounded error attributes', async () => {
    const tracer = new Tracer();
    const root = tracer.startSpan('audit', 'synthetic-audit');
    const mock = provider(async (callOptions, trace, parentSpanId) => {
      const span = trace!.startSpan('agent_call', callOptions.callName, parentSpanId);
      trace!.endSpan(span, {
        ...providerCorrelationAttributes(callOptions),
        error: `Authorization: Bearer synthetic-secret-token ${'x'.repeat(900)}`,
        api_key: 'synthetic-key',
      });
      throw new Error(`password=synthetic-password ${'z'.repeat(900)}`);
    });
    const run = await new ProviderCallRunner(router(mock)).run(
      intent(),
      options(),
      tracer,
      root,
    );
    expect(run.kind).toBe('failed');
    if (run.kind === 'failed') {
      expect(run.failure.message).not.toContain('synthetic-password');
      expect(run.failure.message.length).toBeLessThanOrEqual(501);
    }
    const span = tracer.getAllSpans().find((entry) => entry.type === 'agent_call')!;
    expect(span.attributes.call_id).toMatch(/^call_/u);
    expect(span.attributes.attempt_id).toMatch(/^call_.*_attempt_1$/u);
    expect(span.attributes.route_reason).toBe('explicit-provider');
    expect(span.attributes.api_key).toBe('[redacted]');
    expect(String(span.attributes.error)).not.toContain('synthetic-secret-token');
    expect(String(span.attributes.error).length).toBeLessThanOrEqual(501);
  });
});
