import { describe, expect, it, vi } from 'vitest';

import {
  inferKimiSurface,
  kimiRoleCeiling,
  loadKimiConfig,
  type KimiProviderConfig,
} from '../../src/providers/kimi-config.js';
import {
  classifyKimiError,
  isKimiRetryable,
  KimiContentFilterError,
  KimiProviderError,
} from '../../src/providers/kimi-errors.js';
import {
  applyKimiRepeatGuard,
  buildKimiAssistantMessage,
  estimateKimiCost,
  KimiLaneFilterCircuitBreaker,
  KimiProvider,
  mapKimiEffort,
  type KimiClientLike,
  type KimiRepeatTracker,
} from '../../src/providers/kimi.js';
import { extractProviderFailure } from '../../src/providers/outcomes.js';
import { ProviderCallRunner } from '../../src/providers/runner.js';
import { ModelRouter } from '../../src/providers/router.js';
import type {
  CallIntent,
  ModelCallOptions,
  ModelCallResult,
  ModelProvider,
  ToolDefinition,
} from '../../src/providers/types.js';

function env(values: Record<string, string | undefined>): NodeJS.ProcessEnv {
  return { ...values };
}

function config(overrides: Partial<KimiProviderConfig> = {}): KimiProviderConfig {
  return {
    surface: 'open-platform',
    apiKey: 'sentinel-key-never-log',
    baseUrl: 'https://api.moonshot.ai/v1',
    model: 'kimi-k3',
    maxCompletionTokens: 16_384,
    idleTimeoutMs: 100,
    absoluteTimeoutMs: 5_000,
    streaming: true,
    ...overrides,
  };
}

function options(overrides: Partial<ModelCallOptions> = {}): ModelCallOptions {
  return {
    prompt: 'inspect the bounded fixture',
    cacheableUserPrefix: 'stable audit prefix',
    systemPrompt: 'authorized defensive review',
    model: 'kimi-k3',
    callName: 'hunter_access_control',
    maxTurns: 3,
    effort: 'max',
    ...overrides,
  };
}

function stream(chunks: unknown[]): AsyncIterable<unknown> {
  return {
    async *[Symbol.asyncIterator]() {
      for (const chunk of chunks) yield chunk;
    },
  };
}

function streamingClient(responses: Array<AsyncIterable<unknown> | (() => AsyncIterable<unknown>)>) {
  const bodies: Record<string, unknown>[] = [];
  let index = 0;
  const client: KimiClientLike = {
    chat: {
      completions: {
        create: vi.fn(async (body: Record<string, unknown>) => {
          bodies.push(body);
          const response = responses[index++];
          if (!response) throw new Error('unexpected extra Kimi request');
          return typeof response === 'function' ? response() : response;
        }),
      },
    },
  };
  return { client, bodies };
}

describe('Kimi configuration', () => {
  it('selects and validates the Open Platform profile', () => {
    const source = env({ MOONSHOT_API_KEY: 'platform-key' });
    expect(inferKimiSurface(source)).toBe('open-platform');
    expect(loadKimiConfig('recon', source)).toMatchObject({
      surface: 'open-platform',
      baseUrl: 'https://api.moonshot.ai/v1',
      model: 'kimi-k3',
      maxCompletionTokens: 8_192,
      streaming: true,
    });
  });

  it('selects the membership profile only with a matching key/model/URL', () => {
    const source = env({
      KIMI_CODE_API_KEY: 'membership-key',
      ARGUS_KIMI_SURFACE: 'kimi-code',
      ARGUS_KIMI_MODEL: 'k3-256k',
    });
    expect(loadKimiConfig('hunter', source)).toMatchObject({
      surface: 'kimi-code',
      baseUrl: 'https://api.kimi.com/coding/v1',
      model: 'k3-256k',
    });
  });

  it('fails locally on missing credentials or cross-surface configuration', () => {
    expect(() => loadKimiConfig('hunter', env({}))).toThrow('MOONSHOT_API_KEY');
    expect(() => loadKimiConfig('hunter', env({
      KIMI_CODE_API_KEY: 'membership-key',
      ARGUS_KIMI_SURFACE: 'kimi-code',
      ARGUS_KIMI_BASE_URL: 'https://api.moonshot.ai/v1',
    }))).toThrow('KIMI_CODE_API_KEY requires');
    expect(() => loadKimiConfig('hunter', env({
      MOONSHOT_API_KEY: 'platform-key',
      ARGUS_KIMI_MODEL: 'k3',
    }))).toThrow("model 'k3' is incompatible");
  });

  it('uses bounded lane ceilings and rejects invalid timeout ordering', () => {
    expect(kimiRoleCeiling('recon')).toBe(8_192);
    expect(kimiRoleCeiling('adversarial_hunter')).toBe(32_768);
    expect(kimiRoleCeiling('poc_generation')).toBe(65_536);
    expect(() => loadKimiConfig('hunter', env({
      MOONSHOT_API_KEY: 'platform-key',
      ARGUS_KIMI_IDLE_TIMEOUT_MS: '1000',
      ARGUS_KIMI_ABSOLUTE_TIMEOUT_MS: '500',
    }))).toThrow('must be smaller');
  });

  it('reports availability only when the selected surface has its own credential', () => {
    const previousSurface = process.env.ARGUS_KIMI_SURFACE;
    const previousPlatformKey = process.env.MOONSHOT_API_KEY;
    const previousCodeKey = process.env.KIMI_CODE_API_KEY;
    try {
      process.env.ARGUS_KIMI_SURFACE = 'kimi-code';
      process.env.MOONSHOT_API_KEY = 'wrong-surface-key';
      delete process.env.KIMI_CODE_API_KEY;
      expect(new KimiProvider().isAvailable()).toBe(false);
      process.env.KIMI_CODE_API_KEY = 'matching-surface-key';
      expect(new KimiProvider().isAvailable()).toBe(true);
    } finally {
      if (previousSurface === undefined) delete process.env.ARGUS_KIMI_SURFACE;
      else process.env.ARGUS_KIMI_SURFACE = previousSurface;
      if (previousPlatformKey === undefined) delete process.env.MOONSHOT_API_KEY;
      else process.env.MOONSHOT_API_KEY = previousPlatformKey;
      if (previousCodeKey === undefined) delete process.env.KIMI_CODE_API_KEY;
      else process.env.KIMI_CODE_API_KEY = previousCodeKey;
    }
  });
});

describe('Kimi error, effort, cost, and loop guards', () => {
  it('preserves max effort and maps medium to high', () => {
    expect(mapKimiEffort('max')).toBe('max');
    expect(mapKimiEffort('xhigh')).toBe('max');
    expect(mapKimiEffort('medium')).toBe('high');
  });

  it('classifies filter/auth/quota/transient errors with the correct retry policy', () => {
    const filter = classifyKimiError({ status: 400, error: { type: 'content_filter' }, message: 'filtered' });
    expect(filter).toBeInstanceOf(KimiContentFilterError);
    expect(isKimiRetryable(filter)).toBe(false);
    expect(classifyKimiError({ status: 401, message: 'bad key' }).kind).toBe('auth');
    expect(classifyKimiError({ status: 429, message: 'membership quota exhausted' }).kind).toBe('quota_exhausted');
    expect(isKimiRetryable(classifyKimiError({ status: 429, message: 'rate limit' }))).toBe(true);
    expect(isKimiRetryable(classifyKimiError({ status: 503, message: 'unavailable' }))).toBe(true);
  });

  it('calculates the cached/uncached split and clamps cached tokens', () => {
    expect(estimateKimiCost('open-platform', {
      prompt: 1_000_000,
      completion: 1_000_000,
      cached: 500_000,
    })).toBeCloseTo(16.65);
    expect(estimateKimiCost('open-platform', {
      prompt: 100,
      completion: 0,
      cached: 500,
    })).toBeCloseTo(0.00003);
  });

  it('warns after three repeated calls and stops at five', () => {
    const tracker: KimiRepeatTracker = { signature: '', resultHash: '', consecutive: 0 };
    expect(applyKimiRepeatGuard(tracker, 'Read', { b: 2, a: 1 }, 'same').warning).toBe(false);
    expect(applyKimiRepeatGuard(tracker, 'Read', { a: 1, b: 2 }, 'same').warning).toBe(false);
    expect(applyKimiRepeatGuard(tracker, 'Read', { a: 1, b: 2 }, 'same')).toMatchObject({ warning: true });
    expect(applyKimiRepeatGuard(tracker, 'Read', { a: 1, b: 2 }, 'same')).toMatchObject({ warning: true });
    expect(() => applyKimiRepeatGuard(tracker, 'Read', { a: 1, b: 2 }, 'same')).toThrow('kimi_repeated_tool_call');
  });

  it('opens the audit-local lane breaker on consecutive filters or a sustained rate', () => {
    const consecutive = new KimiLaneFilterCircuitBreaker();
    consecutive.record('hunter', true);
    expect(consecutive.isOpen('hunter')).toBe(false);
    consecutive.record('hunter', true);
    expect(consecutive.isOpen('hunter')).toBe(true);

    const rate = new KimiLaneFilterCircuitBreaker(99, 0.5, 4);
    rate.record('recon', true);
    rate.record('recon', false);
    rate.record('recon', true);
    rate.record('recon', true);
    expect(rate.isOpen('recon')).toBe(true);
  });
});

describe('Kimi provider transport', () => {
  it('reassembles interleaved streamed tools and preserves thinking only in chat history', async () => {
    const tool: ToolDefinition = {
      name: 'Inspect',
      description: 'inspect a synthetic fixture',
      inputSchema: { type: 'object', properties: { a: { type: 'number' }, b: { type: 'number' } } },
      effect: 'read-only',
      handler: vi.fn(async () => ({ content: [{ type: 'text', text: 'bounded evidence' }] })),
    };
    const { client, bodies } = streamingClient([
      stream([
        { id: 'request-1', choices: [{ delta: { reasoning_content: 'exact ' } }] },
        { choices: [{ delta: { reasoning_content: 'thinking', tool_calls: [
          { index: 1, id: 'call-b', function: { name: 'Inspect', arguments: '{"b":2' } },
          { index: 0, id: 'call-a', function: { name: 'Inspect', arguments: '{"a":1' } },
        ] } }] },
        { choices: [{ delta: { tool_calls: [
          { index: 1, function: { arguments: ',"a":1}' } },
          { index: 0, function: { arguments: ',"b":2}' } },
        ] }, finish_reason: 'tool_calls' }], usage: {
          prompt_tokens: 100, completion_tokens: 20,
          prompt_tokens_details: { cached_tokens: 50 },
        } },
      ]),
      stream([
        { id: 'request-2', choices: [{ delta: { reasoning_content: 'private second turn' } }] },
        { choices: [{ delta: { content: '{"findings":[]}' }, finish_reason: 'stop' }], usage: {
          prompt_tokens: 130, completion_tokens: 10,
          prompt_tokens_details: { cached_tokens: 80 },
        } },
      ]),
    ]);
    const provider = new KimiProvider({
      loadConfig: () => config(),
      createClient: () => client,
    });
    const result = await provider.call(options({
      tools: [tool],
      outputSchema: { type: 'object', properties: { findings: { type: 'array' } }, required: ['findings'] },
    }));

    expect(result.text).toBe('{"findings":[]}');
    expect(result.text).not.toContain('thinking');
    expect(result.toolCalls).toHaveLength(2);
    expect(result.usage).toMatchObject({ input_tokens: 230, output_tokens: 30, cache_read_input_tokens: 130 });
    expect(bodies[0]).toMatchObject({
      model: 'kimi-k3',
      max_completion_tokens: 16_384,
      reasoning_effort: 'max',
      stream: true,
      response_format: { type: 'json_schema' },
    });
    expect(bodies[0]).not.toHaveProperty('temperature');
    const secondMessages = bodies[1].messages as Array<Record<string, unknown>>;
    const assistant = secondMessages.find((message) => message.role === 'assistant');
    expect(assistant?.reasoning_content).toBe('exact thinking');
    expect((assistant?.tool_calls as KimiToolCallShape[]).map((call) => call.id)).toEqual(['call-a', 'call-b']);
    expect(JSON.stringify(result.diagnostics)).not.toContain('exact thinking');
  });

  it('salvages completed turns when a later stream is filtered', async () => {
    const tool: ToolDefinition = {
      name: 'Inspect', description: 'inspect', inputSchema: { type: 'object' }, effect: 'read-only',
      handler: async () => ({ content: [{ type: 'text', text: 'evidence' }] }),
    };
    const filtered = async function* (): AsyncIterable<unknown> {
      throw { status: 400, error: { type: 'content_filter' }, message: 'filtered later turn' };
    };
    const { client } = streamingClient([
      stream([
        { choices: [{ delta: { reasoning_content: 'keep in history', tool_calls: [
          { index: 0, id: 'call-1', function: { name: 'Inspect', arguments: '{}' } },
        ] }, finish_reason: 'tool_calls' }], usage: { prompt_tokens: 10, completion_tokens: 5 } },
      ]),
      filtered,
    ]);
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    const result = await provider.call(options({ tools: [tool] }));
    expect(result.stopReason).toBe('content_filter');
    expect(result.toolCalls).toHaveLength(1);
    expect(result.diagnostics).toMatchObject({ filtered_at_turn: 2, requests_made: 2 });
  });

  it('throws a typed failure when the first turn is filtered', async () => {
    const { client } = streamingClient([stream([
      { choices: [{ delta: {}, finish_reason: 'content_filter' }] },
    ])]);
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    let caught: unknown;
    try {
      await provider.call(options());
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(KimiContentFilterError);
    expect(extractProviderFailure(caught)).toMatchObject({
      kind: 'content_filter', provider: 'kimi', retryableSameProvider: false,
    });
  });

  it('aborts a silent stream at the idle deadline', async () => {
    const silent: AsyncIterable<unknown> = {
      [Symbol.asyncIterator]() {
        return { next: () => new Promise(() => {}) };
      },
    };
    const { client } = streamingClient([silent]);
    const provider = new KimiProvider({
      loadConfig: () => config({ idleTimeoutMs: 5, absoluteTimeoutMs: 1_000 }),
      createClient: () => client,
    });
    await expect(provider.call(options())).rejects.toBeInstanceOf(KimiProviderError);
  });

  it('enforces the absolute deadline even when the transport ignores abort', async () => {
    const create = vi.fn(() => new Promise<unknown>(() => {}));
    const client: KimiClientLike = { chat: { completions: { create } } };
    const provider = new KimiProvider({
      loadConfig: () => config({ idleTimeoutMs: 100, absoluteTimeoutMs: 5 }),
      createClient: () => client,
    });
    await expect(provider.call(options())).rejects.toThrow('absolute timeout');
    expect(create).toHaveBeenCalledTimes(1);
  });

  it('fails a rejected strict schema without a schema-less retry', async () => {
    const create = vi.fn(async () => {
      throw { status: 400, error: { type: 'invalid_request_error', message: 'schema rejected' } };
    });
    const client: KimiClientLike = { chat: { completions: { create } } };
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    await expect(provider.call(options({
      outputSchema: { type: 'object', properties: { findings: { type: 'array' } } },
    }))).rejects.toThrow('schema rejected');
    expect(create).toHaveBeenCalledTimes(1);
  });

  it('records salvaged platform filtering as a failed runner outcome while returning partial work', async () => {
    const partial: ModelCallResult = {
      text: '{"findings":[]}', toolCalls: [], costUsd: 0,
      usage: { input_tokens: 10, output_tokens: 2 }, durationMs: 1,
      stopReason: 'content_filter', providerStatus: 'content_filter', sessionId: null,
      numTurns: 2, diagnostics: { filtered_at_turn: 2 },
    };
    const mock: ModelProvider = {
      name: 'kimi', supportsModel: (model) => model === 'kimi-k3',
      supportsEffort: () => true, supportsBuiltInTools: () => false,
      supportsStructuredOutput: () => true, supportsCustomTools: () => true,
      isAvailable: () => true, call: async () => partial,
    };
    const router = new ModelRouter({ defaultProvider: 'kimi', maxAttemptsPerProvider: 1 });
    router.register(mock);
    const intent: CallIntent = {
      role: 'hunter', providerMode: 'strict', requestedProvider: 'kimi',
      requestedModel: 'kimi-k3', modelSource: 'explicit', requirements: {}, sideEffectClass: 'none',
    };
    const run = await new ProviderCallRunner(router).runForResult(intent, options());
    expect(run.outcome).toMatchObject({ kind: 'failed', failure: { kind: 'content_filter' } });
    expect(run.result).toBe(partial);
  });

  it('fails over a first-turn filter once when provider fallback is explicitly enabled', async () => {
    const { client } = streamingClient([stream([
      { choices: [{ delta: {}, finish_reason: 'content_filter' }] },
    ])]);
    const primary = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    const fallbackResult = { ...optionsResult(), text: '{"findings":[]}' };
    const fallbackCall = vi.fn(async () => fallbackResult);
    const fallback: ModelProvider = {
      name: 'anthropic', supportsModel: (model) => model === 'claude-test',
      supportsEffort: () => true, supportsBuiltInTools: () => true,
      supportsStructuredOutput: () => true, supportsCustomTools: () => true,
      isAvailable: () => true, call: fallbackCall,
    };
    const router = new ModelRouter({
      defaultProvider: 'kimi', providerFallback: true, maxAttemptsPerProvider: 1,
    });
    router.register(primary);
    router.register(fallback);
    const intent: CallIntent = {
      role: 'hunter', providerMode: 'strict', requestedProvider: 'kimi',
      requestedModel: 'kimi-k3', modelSource: 'role-default',
      fallbackModels: { anthropic: 'claude-test' },
      requirements: {}, sideEffectClass: 'none',
    };
    const run = await new ProviderCallRunner(router).runForResult(intent, options());
    expect(run.outcome.kind).toBe('completed');
    expect(run.outcome.attempts.map((attempt) => attempt.provider)).toEqual(['kimi', 'anthropic']);
    expect(fallbackCall).toHaveBeenCalledTimes(1);
  });
});

function optionsResult(): ModelCallResult {
  return {
    text: '', toolCalls: [], costUsd: 0,
    usage: { input_tokens: 1, output_tokens: 1 }, durationMs: 1,
    stopReason: 'stop', providerStatus: 'stop', sessionId: null,
    numTurns: 1,
  };
}

interface KimiToolCallShape {
  id: string;
}

describe('preserved-thinking message shape', () => {
  it('keeps byte-identical reasoning content in the assistant protocol message', () => {
    const message = buildKimiAssistantMessage({
      reasoning: '  exact\nbytes  ', content: '', refusal: null,
      toolCalls: new Map(), finishReason: 'stop', usage: null, requestId: null,
    });
    expect(message.reasoning_content).toBe('  exact\nbytes  ');
    expect(message.content).toBeNull();
  });
});
